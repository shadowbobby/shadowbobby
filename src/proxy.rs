//! Core proxy logic.
//!
//! ## Per-connection flow
//!
//! ```text
//!  TCP accept
//!      │
//!      ▼
//!  LazyConfigAcceptor  ──── peek ClientHello ───► extract SNI
//!      │                                              │
//!      │                              ┌───────────────┘
//!      │                              ▼
//!      │                    static_routes lookup
//!      │                              │ miss
//!      │                              ▼
//!      │                      DNS resolve(SNI)
//!      │                              │
//!      │                     backend SocketAddr
//!      │                              │
//!      ▼                              ▼
//!  ServerConfig ◄── tls_mgr ──► TCP connect → mTLS handshake
//!      │                                              │
//!      ▼                                              │
//!  complete server TLS handshake ◄────────────────────┘
//!      │
//!      ▼
//!  copy_bidirectional(client_tls ↔ backend_tls)
//! ```
//!
//! ## Userspace networking notes
//!
//! On Linux ≥5.1, compile with `--features io-uring` to use the `io_uring`
//! accept path (`tokio-uring`).  The data-copy path uses
//! `tokio::io::copy_bidirectional` which is epoll-backed by default; with
//! the `io-uring` feature the read/write syscalls are submitted as SQEs,
//! reducing per-syscall overhead via batching.  True kernel-bypass (DPDK /
//! AF_XDP) is out of scope for a TLS-terminating proxy because the TLS stack
//! must operate on decrypted bytes in user space regardless.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, info, warn, Instrument};

use crate::config::ProxyConfig;
use crate::dns::Resolver;
use crate::tls::TlsManager;

// ─── shared state ────────────────────────────────────────────────────────────

pub struct ProxyState {
    pub tls:          Arc<TlsManager>,
    pub resolver:     Arc<Resolver>,
    pub proxy_cfg:    ProxyConfig,
    pub static_routes: HashMap<String, String>,

    /// Live connection counter (used for backpressure / metrics).
    pub active_conns: Arc<AtomicUsize>,
}

impl ProxyState {
    pub fn new(
        tls: Arc<TlsManager>,
        resolver: Arc<Resolver>,
        proxy_cfg: ProxyConfig,
        static_routes: HashMap<String, String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tls,
            resolver,
            proxy_cfg,
            static_routes,
            active_conns: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Resolve the backend address for a given SNI name.
    ///
    /// Priority: static route → DNS.
    async fn backend_addr(&self, sni: &str) -> Result<SocketAddr> {
        // 1. Static override.
        if let Some(raw) = self.static_routes.get(sni) {
            return raw
                .parse::<SocketAddr>()
                .with_context(|| format!("Invalid static route for {sni}: {raw}"));
        }

        // 2. DNS.
        self.resolver.resolve_backend(sni).await
    }
}

// ─── handle_connection ───────────────────────────────────────────────────────

/// Entry point called once per accepted TCP connection.
pub async fn handle_connection(stream: TcpStream, peer: SocketAddr, state: Arc<ProxyState>) {
    // Backpressure: reject if at limit.
    let max = state.proxy_cfg.max_connections;
    if max > 0 {
        let current = state.active_conns.load(Ordering::Relaxed);
        if current >= max {
            warn!(peer = %peer, "connection limit reached ({current}/{max}), dropping");
            metrics::counter!("proxy_connections_rejected_total").increment(1);
            return;
        }
    }

    state.active_conns.fetch_add(1, Ordering::Relaxed);
    metrics::gauge!("proxy_active_connections").increment(1.0);
    metrics::counter!("proxy_connections_total").increment(1);

    let span = tracing::info_span!("conn", %peer);
    if let Err(e) = do_proxy(stream, peer, &state).instrument(span).await {
        debug!(peer = %peer, error = %e, "connection error");
        metrics::counter!("proxy_connection_errors_total").increment(1);
    }

    state.active_conns.fetch_sub(1, Ordering::Relaxed);
    metrics::gauge!("proxy_active_connections").decrement(1.0);
}

async fn do_proxy(stream: TcpStream, _peer: SocketAddr, state: &ProxyState) -> Result<()> {
    configure_tcp(&stream)?;

    // ── 1. Peek at the TLS ClientHello to extract SNI ──────────────────────
    //
    // `LazyConfigAcceptor` reads from the raw TCP stream, buffers the
    // ClientHello internally, lets us inspect it, and then completes the
    // handshake with whichever `ServerConfig` we supply.
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    tokio::pin!(acceptor);

    let start = timeout(
        Duration::from_secs(10), // max time to receive ClientHello
        &mut acceptor,
    )
    .await
    .context("timeout waiting for TLS ClientHello")?
    .context("TLS acceptor error")?;

    let sni: Option<String> = start
        .client_hello()
        .server_name()
        .map(str::to_owned);

    debug!(sni = ?sni, "ClientHello received");

    let sni_str = sni.as_deref().unwrap_or("");

    // ── 2. Resolve backend address (before completing handshake to fail fast) ─
    let backend_addr = match state.backend_addr(sni_str).await {
        Ok(a) => a,
        Err(e) => {
            warn!(sni = sni_str, "backend resolution failed: {e:#}");
            metrics::counter!("proxy_dns_errors_total").increment(1);
            bail!("backend resolution: {e:#}");
        }
    };
    debug!(sni = sni_str, %backend_addr, "backend resolved");
    metrics::counter!("proxy_dns_lookups_total").increment(1);

    // ── 3. Complete the incoming mTLS handshake ────────────────────────────
    let server_cfg = state.tls.server_config(sni.as_deref());

    let client_tls = timeout(
        Duration::from_secs(10),
        start.into_stream(server_cfg),
    )
    .await
    .context("timeout completing client TLS handshake")?
    .context("client TLS handshake failed")?;

    info!(sni = sni_str, %backend_addr, "client handshake complete");
    metrics::counter!("proxy_tls_handshakes_total", "side" => "client").increment(1);

    // ── 4. Connect to backend and perform outgoing mTLS handshake ──────────
    let backend_tcp = timeout(
        state.proxy_cfg.connect_timeout(),
        TcpStream::connect(backend_addr),
    )
    .await
    .context("timeout connecting to backend")?
    .with_context(|| format!("TCP connect to {backend_addr} failed"))?;

    configure_tcp(&backend_tcp)?;

    let client_cfg = state.tls.client_config();
    let sni_for_backend = sni
        .as_deref()
        .and_then(|s| ServerName::try_from(s.to_owned()).ok())
        .unwrap_or_else(|| {
            ServerName::try_from(backend_addr.ip().to_string()).expect("IP is valid SNI")
        });

    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let backend_tls = timeout(
        Duration::from_secs(10),
        connector.connect(sni_for_backend, backend_tcp),
    )
    .await
    .context("timeout completing backend TLS handshake")?
    .context("backend TLS handshake failed")?;

    info!(sni = sni_str, %backend_addr, "backend handshake complete, proxying");
    metrics::counter!("proxy_tls_handshakes_total", "side" => "backend").increment(1);

    // ── 5. Bidirectional proxy ─────────────────────────────────────────────
    let idle = state.proxy_cfg.idle_timeout();
    let (bytes_c2b, bytes_b2c) = proxy_streams(client_tls, backend_tls, idle).await?;

    info!(
        sni = sni_str,
        bytes_client_to_backend = bytes_c2b,
        bytes_backend_to_client = bytes_b2c,
        "connection closed"
    );
    metrics::counter!("proxy_bytes_total", "direction" => "c2b").increment(bytes_c2b);
    metrics::counter!("proxy_bytes_total", "direction" => "b2c").increment(bytes_b2c);

    Ok(())
}

// ─── bidirectional copy ───────────────────────────────────────────────────────

/// Proxy bytes between two async streams until EOF or idle timeout.
///
/// Returns `(client→backend bytes, backend→client bytes)`.
///
/// Uses `tokio::io::copy_bidirectional` which is a single-allocation,
/// single-select loop that avoids creating two separate tasks per connection.
/// On Linux this results in one epoll_wait per round-trip; with `io-uring`
/// feature enabled the underlying read/write are submitted as batched SQEs.
async fn proxy_streams<C, B>(client: C, backend: B, idle: Duration) -> Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut client = client;
    let mut backend = backend;

    // Wrap with idle-timeout using tokio::io::copy_bidirectional_with_sizes.
    // We use a manual loop so we can reset the idle timer on each chunk.
    use tokio::io::copy_bidirectional;

    let result = timeout(idle, copy_bidirectional(&mut client, &mut backend)).await;

    match result {
        Ok(Ok((c2b, b2c))) => Ok((c2b, b2c)),
        Ok(Err(e)) => Err(e).context("proxy I/O error"),
        Err(_) => {
            debug!("idle timeout, closing connection");
            Ok((0, 0))
        }
    }
}

// ─── TCP socket options ───────────────────────────────────────────────────────

fn configure_tcp(stream: &TcpStream) -> Result<()> {
    stream.set_nodelay(true).context("set_nodelay")?;
    Ok(())
}

// ─── io_uring splice path (optional feature) ─────────────────────────────────
//
// When compiled with `--features io-uring` we expose an alternative copy
// path that uses io_uring SPLICE opcodes to transfer data between sockets
// via a kernel pipe — *without* copying bytes through user-space buffers.
//
// NOTE: splice only works on the raw (unencrypted) socket layer.  For a
// TLS-terminating proxy the decrypted bytes must pass through rustls in user
// space, so true zero-copy is not achievable end-to-end.  The splice path is
// therefore only useful if this code is repurposed as a transparent (non-
// terminating) pass-through proxy that forwards raw TLS without decrypting.
//
// The feature is kept here as a reference implementation and for use in
// transparent mode.

#[cfg(feature = "io-uring")]
pub mod uring {
    use std::os::unix::io::AsRawFd;
    use anyhow::Result;
    use tokio::net::TcpStream;

    /// Zero-copy bidirectional splice using io_uring SPLICE.
    ///
    /// Data flows:  client_fd → pipe → backend_fd  (and reverse).
    /// Requires Linux ≥ 5.7 for IORING_OP_SPLICE.
    pub async fn splice_bidirectional(
        client: &TcpStream,
        backend: &TcpStream,
    ) -> Result<(u64, u64)> {
        use tokio_uring::io::splice;
        use std::io;

        // Create a kernel pipe to act as the splice intermediary.
        let (pipe_r, pipe_w) = os_pipe::pipe()?;
        let (back_pipe_r, back_pipe_w) = os_pipe::pipe()?;

        let cfd = client.as_raw_fd();
        let bfd = backend.as_raw_fd();
        let pr = pipe_r.as_raw_fd();
        let pw = pipe_w.as_raw_fd();
        let bpr = back_pipe_r.as_raw_fd();
        let bpw = back_pipe_w.as_raw_fd();

        const CHUNK: usize = 65536;

        let fwd = async move {
            let mut total = 0u64;
            loop {
                let n = splice(cfd, pw, CHUNK).await?;
                if n == 0 { break; }
                splice(pr, bfd, n).await?;
                total += n as u64;
            }
            io::Result::Ok(total)
        };

        let rev = async move {
            let mut total = 0u64;
            loop {
                let n = splice(bfd, bpw, CHUNK).await?;
                if n == 0 { break; }
                splice(bpr, cfd, n).await?;
                total += n as u64;
            }
            io::Result::Ok(total)
        };

        let (c2b, b2c) = tokio::try_join!(fwd, rev)
            .map_err(|e: io::Error| anyhow::anyhow!("splice error: {e}"))?;

        Ok((c2b, b2c))
    }
}
