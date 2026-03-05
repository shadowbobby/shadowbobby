//! Async DNS resolver with a TTL-aware LRU cache.
//!
//! Flow:
//!   1. Check in-memory [`DnsCache`] (keyed by lookup name).
//!   2. On cache miss (or TTL expiry) delegate to [`hickory_resolver`].
//!   3. Store result with `max(configured_min_ttl, record_ttl)`.
//!
//! The cache is sharded via [`dashmap`] so concurrent requests for *different*
//! names are entirely lock-free.  Concurrent requests for the *same* name that
//! both miss the cache will each launch their own DNS query (simple "thundering
//! herd" mitigation is left to the OS-level resolver cache / negative TTL).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use dashmap::DashMap;
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver as TokioResolver;
use tracing::{debug, trace};

use crate::config::DnsConfig;

// ─── Cache entry ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct CacheEntry {
    addrs: Vec<IpAddr>,
    expires: Instant,
}

impl CacheEntry {
    fn is_valid(&self) -> bool {
        Instant::now() < self.expires
    }
}

// ─── DnsCache ────────────────────────────────────────────────────────────────

struct DnsCache {
    map: DashMap<String, CacheEntry>,
    capacity: usize,
}

impl DnsCache {
    fn new(capacity: usize) -> Self {
        Self {
            map: DashMap::with_capacity(capacity),
            capacity,
        }
    }

    fn get(&self, name: &str) -> Option<Vec<IpAddr>> {
        let entry = self.map.get(name)?;
        if entry.is_valid() {
            trace!(name, "DNS cache hit");
            Some(entry.addrs.clone())
        } else {
            drop(entry);
            self.map.remove(name);
            trace!(name, "DNS cache expired");
            None
        }
    }

    fn insert(&self, name: String, addrs: Vec<IpAddr>, ttl: Duration) {
        // Evict one stale entry if over capacity (probabilistic / cheap).
        if self.map.len() >= self.capacity {
            let stale_key = self
                .map
                .iter()
                .find(|e| !e.is_valid())
                .map(|e| e.key().clone());
            if let Some(k) = stale_key {
                self.map.remove(&k);
            }
        }
        let entry = CacheEntry {
            addrs,
            expires: Instant::now() + ttl,
        };
        self.map.insert(name, entry);
    }
}

// ─── Resolver ────────────────────────────────────────────────────────────────

pub struct Resolver {
    inner: TokioResolver,
    cache: DnsCache,
    min_ttl: Duration,
    override_ttl: Option<Duration>,
    backend_port: u16,
    cfg: DnsConfig,
}

impl Resolver {
    pub fn new(cfg: DnsConfig) -> Result<Arc<Self>> {
        let (resolver_config, mut opts) = match &cfg.resolver_addr {
            Some(addr) => {
                let socket: SocketAddr = addr
                    .parse()
                    .with_context(|| format!("Invalid resolver address: {addr}"))?;
                let ns = NameServerConfig::new(socket, Protocol::Udp);
                (
                    ResolverConfig::from_parts(None, vec![], vec![ns]),
                    ResolverOpts::default(),
                )
            }
            None => hickory_resolver::system_conf::read_system_conf()
                .context("Failed to read system DNS config")?,
        };

        // Tune resolver for low-latency proxy use.
        opts.cache_size = 0; // We do our own caching.
        opts.use_hosts_file = true;
        opts.num_concurrent_reqs = 3;

        let inner = TokioResolver::tokio(resolver_config, opts);

        let min_ttl = Duration::from_secs(cfg.min_ttl_secs);
        let override_ttl = if cfg.override_ttl_secs > 0 {
            Some(Duration::from_secs(cfg.override_ttl_secs))
        } else {
            None
        };
        let backend_port = cfg.backend_port;
        let cache = DnsCache::new(cfg.cache_capacity);

        Ok(Arc::new(Self {
            inner,
            cache,
            min_ttl,
            override_ttl,
            backend_port,
            cfg,
        }))
    }

    /// Resolve `sni_name` to a backend [`SocketAddr`].
    ///
    /// The lookup name is built from the SNI by applying any configured
    /// prefix/suffix transformations in [`DnsConfig::build_lookup_name`].
    pub async fn resolve_backend(&self, sni_name: &str) -> Result<SocketAddr> {
        let lookup_name = self.cfg.build_lookup_name(sni_name);
        let addrs = self.resolve_addrs(&lookup_name).await?;

        // Pick the first address (future: round-robin / weighted).
        let ip = addrs
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("No addresses resolved for {lookup_name}"))?;

        Ok(SocketAddr::new(ip, self.backend_port))
    }

    /// Like [`resolve_backend`] but returns all resolved addresses.
    #[allow(dead_code)]
    pub async fn resolve_all_backends(&self, sni_name: &str) -> Result<Vec<SocketAddr>> {
        let lookup_name = self.cfg.build_lookup_name(sni_name);
        let addrs = self.resolve_addrs(&lookup_name).await?;
        if addrs.is_empty() {
            bail!("No addresses resolved for {lookup_name}");
        }
        Ok(addrs
            .into_iter()
            .map(|ip| SocketAddr::new(ip, self.backend_port))
            .collect())
    }

    async fn resolve_addrs(&self, name: &str) -> Result<Vec<IpAddr>> {
        // 1. Cache hit?
        if let Some(cached) = self.cache.get(name) {
            return Ok(cached);
        }

        // 2. DNS query.
        debug!(name, "DNS lookup");
        let lookup: hickory_resolver::lookup_ip::LookupIp = self
            .inner
            .lookup_ip(name)
            .await
            .with_context(|| format!("DNS lookup failed for {name}"))?;

        let record_ttl = Duration::from_secs(lookup.valid_until().elapsed().as_secs().max(1));
        let ttl = self
            .override_ttl
            .unwrap_or_else(|| record_ttl.max(self.min_ttl));

        let addrs: Vec<IpAddr> = lookup.iter().collect();
        debug!(name, ?addrs, ?ttl, "DNS resolved");

        self.cache.insert(name.to_owned(), addrs.clone(), ttl);

        Ok(addrs)
    }

    /// Flush all cached entries (e.g. on SIGHUP).
    pub fn flush_cache(&self) {
        self.cache.map.clear();
        tracing::info!("DNS cache flushed");
    }
}
