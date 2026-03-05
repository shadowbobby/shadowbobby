#![allow(dead_code)] // public config fields are used by callers at runtime

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

/// Top-level configuration loaded from a TOML file.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub listener: ListenerConfig,
    pub tls: TlsConfig,
    pub dns: DnsConfig,
    pub proxy: ProxyConfig,

    /// Static hostname → backend addr overrides (bypass DNS).
    /// Key: SNI hostname, Value: "ip:port" or "host:port".
    #[serde(default)]
    pub static_routes: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerConfig {
    /// Address to bind, e.g. "0.0.0.0:443"
    pub addr: String,

    /// Number of worker threads.  Defaults to number of logical CPUs.
    pub worker_threads: Option<usize>,

    /// TCP accept backlog depth (default 4096).
    #[serde(default = "defaults::backlog")]
    pub backlog: i32,

    /// Enable SO_REUSEPORT so each worker thread has its own accept queue.
    #[serde(default = "defaults::yes")]
    pub reuse_port: bool,

    /// TCP keepalive – seconds (0 = disabled).
    #[serde(default = "defaults::keepalive")]
    pub tcp_keepalive_secs: u64,

    /// TCP_NODELAY (default true).
    #[serde(default = "defaults::yes")]
    pub tcp_nodelay: bool,
}

impl ListenerConfig {
    pub fn socket_addr(&self) -> Result<SocketAddr> {
        self.addr
            .parse()
            .with_context(|| format!("Invalid listener address: {}", self.addr))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    /// PEM file containing the proxy's own certificate chain.
    pub cert_file: PathBuf,

    /// PEM file containing the proxy's private key.
    pub key_file: PathBuf,

    /// PEM CA bundle used to verify *incoming* client certificates.
    pub client_ca_file: PathBuf,

    /// PEM CA bundle used to verify *backend* server certificates.
    /// Falls back to `client_ca_file` when absent.
    pub backend_ca_file: Option<PathBuf>,

    /// Require and verify client certificates (mutual TLS).
    #[serde(default = "defaults::yes")]
    pub require_client_auth: bool,

    /// Minimum TLS version accepted from clients: "1.2" | "1.3".
    #[serde(default = "defaults::tls_version")]
    pub min_tls_version: String,

    /// Optional: map of SNI hostname → { cert_file, key_file } for
    /// per-host certificates.  If empty the global cert is used for all hosts.
    #[serde(default)]
    pub virtual_hosts: HashMap<String, VirtualHostTls>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VirtualHostTls {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsConfig {
    /// Optional custom resolver address, e.g. "192.168.1.1:53".
    /// Defaults to the system resolver.
    pub resolver_addr: Option<String>,

    /// How long to cache DNS results regardless of TTL (0 = honour TTL).
    #[serde(default)]
    pub override_ttl_secs: u64,

    /// Minimum TTL to honour (prevents very short TTLs hammering DNS).
    #[serde(default = "defaults::min_ttl")]
    pub min_ttl_secs: u64,

    /// Maximum number of entries in the DNS cache.
    #[serde(default = "defaults::dns_cache_size")]
    pub cache_capacity: usize,

    /// Default port to connect to on the resolved backend.
    #[serde(default = "defaults::backend_port")]
    pub backend_port: u16,

    /// Optional prefix prepended to the SNI name before DNS lookup.
    /// E.g. prefix = "_mtls._tcp." turns "svc.internal" into
    /// "_mtls._tcp.svc.internal" (SRV-style).
    pub lookup_prefix: Option<String>,

    /// Optional suffix appended to the SNI name before DNS lookup.
    /// E.g. suffix = ".internal" turns "svc" into "svc.internal".
    pub lookup_suffix: Option<String>,
}

impl DnsConfig {
    /// Build the DNS hostname to query from an SNI name.
    pub fn build_lookup_name(&self, sni: &str) -> String {
        let prefix = self.lookup_prefix.as_deref().unwrap_or("");
        let suffix = self.lookup_suffix.as_deref().unwrap_or("");
        format!("{prefix}{sni}{suffix}")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyConfig {
    /// Timeout for establishing a connection to the backend (ms).
    #[serde(default = "defaults::connect_timeout_ms")]
    pub connect_timeout_ms: u64,

    /// Idle timeout: close connection if no data for this many seconds.
    #[serde(default = "defaults::idle_timeout_secs")]
    pub idle_timeout_secs: u64,

    /// I/O buffer size per direction (bytes).
    #[serde(default = "defaults::buffer_size")]
    pub buffer_size: usize,

    /// Maximum simultaneous connections (0 = unlimited).
    #[serde(default)]
    pub max_connections: usize,

    /// Address to expose Prometheus metrics on (e.g. "0.0.0.0:9090").
    /// Disabled when absent.
    pub metrics_addr: Option<String>,
}

impl ProxyConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }
}

mod defaults {
    pub fn yes() -> bool {
        true
    }
    pub fn backlog() -> i32 {
        4096
    }
    pub fn keepalive() -> u64 {
        60
    }
    pub fn tls_version() -> String {
        "1.2".to_string()
    }
    pub fn min_ttl() -> u64 {
        5
    }
    pub fn dns_cache_size() -> usize {
        8192
    }
    pub fn backend_port() -> u16 {
        443
    }
    pub fn connect_timeout_ms() -> u64 {
        5_000
    }
    pub fn idle_timeout_secs() -> u64 {
        300
    }
    pub fn buffer_size() -> usize {
        65_536 // 64 KiB — matches typical NIC MTU * 40
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Cannot read config file: {path}"))?;
        toml::from_str(&content).with_context(|| format!("Failed to parse config: {path}"))
    }
}
