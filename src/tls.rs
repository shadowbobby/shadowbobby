//! TLS configuration for both the incoming (server) side and the outgoing
//! (client) side of the proxy.
//!
//! The server side uses [`tokio_rustls::LazyConfigAcceptor`] so we can
//! inspect the SNI in the ClientHello *before* completing the handshake and
//! pick the right certificate / config on the fly.
//!
//! The client side always presents the proxy's own certificate for mutual TLS
//! toward backends.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pemfile::{certs, private_key};
use tracing::{debug, warn};

use crate::config::TlsConfig;

// ─── certificate loading helpers ─────────────────────────────────────────────

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path)
        .with_context(|| format!("Cannot read certificate file: {}", path.display()))?;
    let mut reader = Cursor::new(pem);
    certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to parse PEM certs from {}", path.display()))
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let pem = std::fs::read(path)
        .with_context(|| format!("Cannot read key file: {}", path.display()))?;
    let mut reader = Cursor::new(pem);
    private_key(&mut reader)
        .with_context(|| format!("Failed to parse PEM key from {}", path.display()))?
        .ok_or_else(|| anyhow::anyhow!("No private key found in {}", path.display()))
}

fn build_root_store(ca_path: &Path) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in load_certs(ca_path)? {
        store
            .add(cert)
            .with_context(|| format!("Invalid CA cert in {}", ca_path.display()))?;
    }
    Ok(store)
}

// ─── TlsManager ──────────────────────────────────────────────────────────────

/// Holds live TLS configs, hot-swappable via [`ArcSwap`].
pub struct TlsManager {
    /// SNI → ServerConfig map; key "" means "default / wildcard".
    inner: ArcSwap<Inner>,
}

struct Inner {
    /// Default server config (used when SNI is absent or no vhost matches).
    default_server: Arc<ServerConfig>,
    /// Per-SNI server configs for virtual-host certificates.
    vhost_servers: HashMap<String, Arc<ServerConfig>>,
    /// Client config used for all outgoing connections to backends.
    client: Arc<ClientConfig>,
}

impl TlsManager {
    /// Build from the `[tls]` config section.
    pub fn new(cfg: &TlsConfig) -> Result<Arc<Self>> {
        let inner = Self::build_inner(cfg)?;
        Ok(Arc::new(Self {
            inner: ArcSwap::from_pointee(inner),
        }))
    }

    fn build_inner(cfg: &TlsConfig) -> Result<Inner> {
        // Proxy cert + key (shared by default server and client).
        let proxy_certs = load_certs(&cfg.cert_file)?;
        let proxy_key = load_private_key(&cfg.key_file)?;

        // Build default server config.
        let client_ca_store = build_root_store(&cfg.client_ca_file)?;
        let default_server = build_server_config(
            proxy_certs.clone(),
            proxy_key.clone_key(),
            client_ca_store,
            cfg.require_client_auth,
            &cfg.min_tls_version,
        )?;

        // Build per-vhost server configs.
        let mut vhost_servers = HashMap::with_capacity(cfg.virtual_hosts.len());
        for (hostname, vh) in &cfg.virtual_hosts {
            let vhost_certs = load_certs(&vh.cert_file)?;
            let vhost_key = load_private_key(&vh.key_file)?;
            let vhost_ca_store = build_root_store(&cfg.client_ca_file)?;
            let sc = build_server_config(
                vhost_certs,
                vhost_key,
                vhost_ca_store,
                cfg.require_client_auth,
                &cfg.min_tls_version,
            )?;
            vhost_servers.insert(hostname.clone(), Arc::new(sc));
        }

        // Build client config (outgoing mTLS toward backends).
        let backend_ca_path = cfg
            .backend_ca_file
            .as_deref()
            .unwrap_or(&cfg.client_ca_file);
        let backend_ca_store = build_root_store(backend_ca_path)?;
        let client = build_client_config(proxy_certs, proxy_key, backend_ca_store)?;

        Ok(Inner {
            default_server: Arc::new(default_server),
            vhost_servers,
            client: Arc::new(client),
        })
    }

    /// Reload TLS material from disk without restarting the process.
    pub fn reload(&self, cfg: &TlsConfig) -> Result<()> {
        let inner = Self::build_inner(cfg)?;
        self.inner.store(Arc::new(inner));
        Ok(())
    }

    /// Return the [`ServerConfig`] for the given SNI hostname (or the default).
    pub fn server_config(&self, sni: Option<&str>) -> Arc<ServerConfig> {
        let guard = self.inner.load();
        if let Some(name) = sni {
            if let Some(sc) = guard.vhost_servers.get(name) {
                debug!(sni = name, "using vhost server config");
                return Arc::clone(sc);
            }
        }
        Arc::clone(&guard.default_server)
    }

    /// Return the client config for outgoing connections.
    pub fn client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.inner.load().client)
    }
}

// ─── builders ────────────────────────────────────────────────────────────────

fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca_store: RootCertStore,
    require_client_auth: bool,
    min_tls_version: &str,
) -> Result<ServerConfig> {
    let builder = if require_client_auth {
        let verifier = WebPkiClientVerifier::builder(Arc::new(ca_store))
            .build()
            .context("Failed to build client certificate verifier")?;
        ServerConfig::builder_with_protocol_versions(tls_versions(min_tls_version))
            .with_client_cert_verifier(verifier)
    } else {
        ServerConfig::builder_with_protocol_versions(tls_versions(min_tls_version))
            .with_no_client_auth()
    };

    let mut sc = builder
        .with_single_cert(certs, key)
        .context("Failed to configure server certificate")?;

    // Optimisations
    sc.send_half_rtt_data = true; // 0.5-RTT data for TLS 1.3
    sc.session_storage = rustls::server::ServerSessionMemoryCache::new(10_240);

    Ok(sc)
}

fn build_client_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca_store: RootCertStore,
) -> Result<ClientConfig> {
    let mut cc = ClientConfig::builder()
        .with_root_certificates(ca_store)
        .with_client_auth_cert(certs, key)
        .context("Failed to configure client certificate")?;

    // Enable TLS session resumption to avoid full handshakes on reconnect.
    cc.resumption = rustls::client::Resumption::in_memory_sessions(4096);
    cc.enable_sni = true;

    Ok(cc)
}

fn tls_versions(min: &str) -> &'static [&'static rustls::SupportedProtocolVersion] {
    static TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS12, &rustls::version::TLS13];
    static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    match min {
        "1.3" => TLS13_ONLY,
        _ => TLS12_AND_13,
    }
}

// ─── PrivateKeyDer helper ─────────────────────────────────────────────────────

/// Cheap clone for a `PrivateKeyDer` (moves the bytes).
#[allow(dead_code)]
trait CloneKey {
    fn clone_key(&self) -> PrivateKeyDer<'static>;
}

impl CloneKey for PrivateKeyDer<'static> {
    fn clone_key(&self) -> PrivateKeyDer<'static> {
        match self {
            PrivateKeyDer::Pkcs1(k) => PrivateKeyDer::Pkcs1(k.secret_pkcs1_der().to_vec().into()),
            PrivateKeyDer::Pkcs8(k) => PrivateKeyDer::Pkcs8(k.secret_pkcs8_der().to_vec().into()),
            PrivateKeyDer::Sec1(k) => PrivateKeyDer::Sec1(k.secret_sec1_der().to_vec().into()),
            _ => unreachable!("unexpected key type"),
        }
    }
}

// ─── HotReload watcher ───────────────────────────────────────────────────────

/// Spawns a background task that reloads TLS material when cert files change.
/// Uses simple mtime polling (no inotify dependency).
pub fn spawn_cert_reloader(tls_mgr: Arc<TlsManager>, cfg: TlsConfig, interval: Duration) {
    tokio::spawn(async move {
        let mut last_mtime = cert_mtime(&cfg);
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let mtime = cert_mtime(&cfg);
            if mtime != last_mtime {
                match tls_mgr.reload(&cfg) {
                    Ok(()) => {
                        last_mtime = mtime;
                        tracing::info!("TLS certificates hot-reloaded");
                    }
                    Err(e) => warn!("TLS hot-reload failed: {e:#}"),
                }
            }
        }
    });
}

fn cert_mtime(cfg: &TlsConfig) -> Option<std::time::SystemTime> {
    std::fs::metadata(&cfg.cert_file)
        .ok()
        .and_then(|m| m.modified().ok())
}
