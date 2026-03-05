//! `mtls-sni-proxy` — High-performance mTLS proxy with SNI-based DNS routing.
//!
//! ## Architecture overview
//!
//! ```text
//!  ┌─────────────────────────────────────────────────────────┐
//!  │                    Proxy process                        │
//!  │                                                         │
//!  │  Thread 0  Thread 1  …  Thread N   (N = CPU count)     │
//!  │     │         │               │                         │
//!  │  accept    accept          accept   ← SO_REUSEPORT      │
//!  │  (epoll / io_uring SQE)            ← kernel load-bal.  │
//!  │     │         │               │                         │
//!  │   spawn     spawn           spawn   ← tokio task/conn   │
//!  │     │                                                    │
//!  │  LazyConfigAcceptor → peek SNI                          │
//!  │  DNS cache (DashMap, sharded)                           │
//!  │  connect backend → mTLS                                 │
//!  │  copy_bidirectional (zero alloc inner loop)             │
//!  └─────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Userspace networking
//!
//! Compile with `--features io-uring` for io_uring-backed accept and I/O
//! (Linux ≥5.1).  Without the feature the runtime uses epoll, which is still
//! extremely efficient for a TLS-terminating proxy.
//!
//! True kernel-bypass (DPDK/AF_XDP) is not applied at the TLS layer because
//! all decrypted bytes necessarily pass through the rustls state machine in
//! user space.  The `io-uring` feature path in `proxy::uring` demonstrates
//! SPLICE for a transparent (non-terminating) pass-through scenario.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

mod config;
mod dns;
mod proxy;
mod tls;

use config::Config;
use dns::Resolver;
use proxy::{handle_connection, ProxyState};
use tls::{spawn_cert_reloader, TlsManager};

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "mtls-sni-proxy",
    version,
    about = "High-performance mTLS proxy with SNI-based DNS routing"
)]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config.toml")]
    config: String,

    /// Log level (trace|debug|info|warn|error).
    /// Overridden by RUST_LOG env var.
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Print the parsed config and exit (useful for validation).
    #[arg(long)]
    check: bool,
}

// ─── entry point ─────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    // Install ring as the rustls crypto provider before any TLS calls.
    // Required when multiple providers are present (e.g. aws-lc-rs pulled in
    // by a transitive dependency alongside ring).
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok(); // ok() — ignore if already installed in tests

    let args = Args::parse();

    // Initialise tracing before anything else.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(&args.log_level)),
        )
        .with_target(false)
        .compact()
        .init();

    let cfg = Config::load(&args.config)?;

    if args.check {
        println!("{cfg:#?}");
        return Ok(());
    }

    let worker_threads = cfg
        .listener
        .worker_threads
        .unwrap_or_else(num_cpus);

    info!(
        addr = cfg.listener.addr,
        worker_threads,
        reuse_port = cfg.listener.reuse_port,
        "starting mtls-sni-proxy"
    );

    // Build tokio runtime with one thread per logical CPU.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .thread_name("proxy-worker")
        // Increase stack size slightly for TLS handshake frames.
        .thread_stack_size(4 * 1024 * 1024)
        .build()
        .context("Failed to build Tokio runtime")?
        .block_on(async_main(cfg))
}

async fn async_main(cfg: Config) -> Result<()> {
    // ── Build shared components ───────────────────────────────────────────
    let tls_mgr = TlsManager::new(&cfg.tls)?;
    let resolver = Resolver::new(cfg.dns.clone())?;

    let state = ProxyState::new(
        Arc::clone(&tls_mgr),
        Arc::clone(&resolver),
        cfg.proxy.clone(),
        cfg.static_routes.clone(),
    );

    // ── Optional metrics endpoint ─────────────────────────────────────────
    if let Some(metrics_addr) = &cfg.proxy.metrics_addr {
        let addr: SocketAddr = metrics_addr
            .parse()
            .with_context(|| format!("Invalid metrics address: {metrics_addr}"))?;
        metrics_exporter_prometheus::PrometheusBuilder::new()
            .with_http_listener(addr)
            .install()
            .context("Failed to install Prometheus exporter")?;
        info!(%addr, "Prometheus metrics endpoint listening");
    }

    // ── TLS hot-reload every 60 s ─────────────────────────────────────────
    spawn_cert_reloader(Arc::clone(&tls_mgr), cfg.tls.clone(), Duration::from_secs(60));

    // ── Build listeners (one per worker thread with SO_REUSEPORT) ─────────
    let worker_threads = cfg
        .listener
        .worker_threads
        .unwrap_or_else(num_cpus);
    let bind_addr: SocketAddr = cfg.listener.socket_addr()?;

    let listener_count = if cfg.listener.reuse_port {
        worker_threads
    } else {
        1
    };

    let mut listeners: Vec<TcpListener> = Vec::with_capacity(listener_count);
    for _ in 0..listener_count {
        let listener = build_listener(bind_addr, &cfg.listener)?;
        listeners.push(listener);
    }

    info!(
        addr = %bind_addr,
        listeners = listeners.len(),
        "listening for incoming connections"
    );

    // ── Spawn one accept-loop task per listener ───────────────────────────
    for listener in listeners {
        let s = Arc::clone(&state);
        tokio::spawn(accept_loop(listener, s));
    }

    // ── Signal handling ───────────────────────────────────────────────────
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                info!("SIGTERM received, shutting down");
                break;
            }
            _ = sigint.recv() => {
                info!("SIGINT received, shutting down");
                break;
            }
            _ = sighup.recv() => {
                info!("SIGHUP received — flushing DNS cache");
                resolver.flush_cache();
                // TLS reload is handled by the background reloader task.
            }
        }
    }

    info!("shutdown complete");
    Ok(())
}

// ─── accept loop ─────────────────────────────────────────────────────────────

async fn accept_loop(listener: TcpListener, state: Arc<ProxyState>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let s = Arc::clone(&state);
                // Each connection is an independent task — no blocking in hot path.
                tokio::spawn(async move {
                    handle_connection(stream, peer, s).await;
                });
            }
            Err(e) => {
                // Transient errors (EMFILE, ENFILE) warrant a brief pause.
                error!("accept error: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

// ─── socket construction ─────────────────────────────────────────────────────

fn build_listener(
    addr: SocketAddr,
    cfg: &config::ListenerConfig,
) -> Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("socket() failed")?;

    // Allow multiple sockets on the same port (one per thread).
    #[cfg(target_os = "linux")]
    if cfg.reuse_port {
        socket
            .set_reuse_port(true)
            .context("SO_REUSEPORT not supported")?;
    }
    socket.set_reuse_address(true)?;

    // Tune socket send/recv buffers for high throughput.
    let _ = socket.set_recv_buffer_size(256 * 1024);
    let _ = socket.set_send_buffer_size(256 * 1024);

    // TCP keepalive to detect dead peers without waiting for idle timeout.
    if cfg.tcp_keepalive_secs > 0 {
        let ka = TcpKeepalive::new()
            .with_time(Duration::from_secs(cfg.tcp_keepalive_secs))
            .with_interval(Duration::from_secs(10))
            .with_retries(3);
        let _ = socket.set_tcp_keepalive(&ka);
    }

    socket.set_nonblocking(true)?;
    socket.bind(&addr.into()).with_context(|| format!("bind({addr}) failed"))?;
    socket
        .listen(cfg.backlog)
        .with_context(|| format!("listen({addr}) failed"))?;

    TcpListener::from_std(socket.into())
        .context("from_std() failed")
}

// ─── helpers ─────────────────────────────────────────────────────────────────

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}
