// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded DNS Cache with RFC 8767 Optimistic Stale-While-Revalidate and `Singleflight` coalescing.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;
use tokio::sync::broadcast;

use crate::DnsError;
use crate::wire::rewrite_response_wire;

/// Cache lookup key `(qname, qtype, qclass)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DnsCacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Configuration for [`OptimisticDnsCache`].
#[derive(Clone, Copy, Debug)]
pub struct DnsCacheConfig {
    pub max_entries: usize,
    /// RFC 8767 stale-while-revalidate window (`0` disables optimistic stale replies).
    pub optimistic_window: Duration,
    /// Short TTL (`e.g. 3s`) stamped onto stale optimistic replies while background refresh runs.
    pub optimistic_stale_reply_ttl: u32,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 16_384,
            optimistic_window: Duration::from_secs(86_400), // 24h RFC 8767 window
            optimistic_stale_reply_ttl: 3,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedDnsRecord {
    wire: Arc<[u8]>,
    answer_ips: Arc<[IpAddr]>,
    stored_at: Instant,
    fresh_until: Instant,
    optimistic_until: Instant,
    fixed_ttl: Option<u32>,
}

/// Snapshot entry exported to `/api/v1/dns/cache`.
#[derive(Clone, Debug)]
pub struct DnsCacheSnapshotEntry {
    pub qname: String,
    pub qtype: u16,
    pub ips: Vec<IpAddr>,
    pub remaining_ttl_secs: u64,
    pub is_stale_optimistic: bool,
}

/// Result of querying [`OptimisticDnsCache::get`].
#[derive(Clone, Debug)]
pub enum DnsCacheHit {
    /// Fresh cache hit (`now < fresh_until`).
    Fresh {
        wire: Vec<u8>,
        answer_ips: Arc<[IpAddr]>,
    },
    /// RFC 8767 Optimistic stale hit: return `wire` immediately and spawn an async refresh!
    StaleRefreshNeeded {
        wire: Vec<u8>,
        answer_ips: Arc<[IpAddr]>,
    },
}

struct CacheInner {
    map: FxHashMap<DnsCacheKey, CachedDnsRecord>,
    fifo: VecDeque<DnsCacheKey>,
}

type InflightResult = Result<Arc<[u8]>, String>;
type InflightMap = FxHashMap<DnsCacheKey, broadcast::Sender<InflightResult>>;

/// Thread-safe DNS cache with RFC 8767 optimistic stale replies and `Singleflight` upstream deduplication.
pub struct OptimisticDnsCache {
    cfg: DnsCacheConfig,
    inner: Mutex<CacheInner>,
    inflight: Mutex<InflightMap>,
}

impl OptimisticDnsCache {
    pub fn new(cfg: DnsCacheConfig) -> Self {
        Self {
            cfg,
            inner: Mutex::new(CacheInner {
                map: FxHashMap::default(),
                fifo: VecDeque::new(),
            }),
            inflight: Mutex::new(FxHashMap::default()),
        }
    }

    /// Looks up `key` at `now` and rewrites transaction ID + remaining TTL for `query_id`.
    pub fn get(&self, key: &DnsCacheKey, query_id: u16, now: Instant) -> Option<DnsCacheHit> {
        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        let rec = guard.map.get(key)?.clone();
        if now < rec.fresh_until {
            let elapsed = now.saturating_duration_since(rec.stored_at).as_secs() as u32;
            let wire = rewrite_response_wire(&rec.wire, query_id, rec.fixed_ttl, elapsed);
            return Some(DnsCacheHit::Fresh {
                wire,
                answer_ips: rec.answer_ips,
            });
        }
        if !self.cfg.optimistic_window.is_zero() && now < rec.optimistic_until {
            let wire = rewrite_response_wire(
                &rec.wire,
                query_id,
                Some(self.cfg.optimistic_stale_reply_ttl),
                0,
            );
            return Some(DnsCacheHit::StaleRefreshNeeded {
                wire,
                answer_ips: rec.answer_ips,
            });
        }
        guard.map.remove(key);
        None
    }

    /// Inserts a validated response wire message into the cache.
    pub fn insert(
        &self,
        key: DnsCacheKey,
        wire: &[u8],
        answer_ips: Vec<IpAddr>,
        ttl_secs: u32,
        fixed_ttl: Option<u32>,
        now: Instant,
    ) {
        let effective_ttl = fixed_ttl.unwrap_or(ttl_secs);
        if effective_ttl == 0 && self.cfg.optimistic_window.is_zero() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        while guard.map.len() >= self.cfg.max_entries {
            let Some(oldest) = guard.fifo.pop_front() else {
                guard.map.clear();
                break;
            };
            guard.map.remove(&oldest);
        }
        let fresh_dur = Duration::from_secs(u64::from(effective_ttl));
        let fresh_until = now + fresh_dur;
        let optimistic_until = fresh_until + self.cfg.optimistic_window;
        if !guard.map.contains_key(&key) {
            guard.fifo.push_back(key.clone());
        }
        guard.map.insert(
            key,
            CachedDnsRecord {
                wire: Arc::from(wire),
                answer_ips: Arc::from(answer_ips),
                stored_at: now,
                fresh_until,
                optimistic_until,
                fixed_ttl,
            },
        );
    }

    /// Returns a snapshot of live/optimistic cached entries for `/api/v1/dns/cache`.
    pub fn snapshot(&self, now: Instant) -> Vec<DnsCacheSnapshotEntry> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(guard.map.len());
        for (k, v) in &guard.map {
            if now >= v.optimistic_until {
                continue;
            }
            let is_stale = now >= v.fresh_until;
            let rem = if is_stale {
                0
            } else {
                v.fresh_until.saturating_duration_since(now).as_secs()
            };
            out.push(DnsCacheSnapshotEntry {
                qname: k.qname.clone(),
                qtype: k.qtype,
                ips: v.answer_ips.to_vec(),
                remaining_ttl_secs: rem,
                is_stale_optimistic: is_stale,
            });
        }
        out
    }

    /// Coalesces concurrent upstream lookups for the same [`DnsCacheKey`] into a single network flight.
    pub async fn singleflight<F, Fut>(&self, key: DnsCacheKey, work: F) -> Result<Arc<[u8]>, DnsError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, DnsError>>,
    {
        enum Role {
            Leader(broadcast::Sender<Result<Arc<[u8]>, String>>),
            Follower(broadcast::Receiver<Result<Arc<[u8]>, String>>),
        }

        let role = {
            let mut guard = self
                .inflight
                .lock()
                .map_err(|_| DnsError::Transport("singleflight mutex poisoned".to_owned()))?;
            if let Some(tx) = guard.get(&key) {
                Role::Follower(tx.subscribe())
            } else {
                let (tx, _) = broadcast::channel(1);
                guard.insert(key.clone(), tx.clone());
                Role::Leader(tx)
            }
        };

        match role {
            Role::Follower(mut rx) => match rx.recv().await {
                Ok(Ok(shared)) => Ok(shared),
                Ok(Err(msg)) => Err(DnsError::Transport(msg)),
                Err(_) => Err(DnsError::Transport(
                    "singleflight leader dropped before completing".to_owned(),
                )),
            },
            Role::Leader(tx) => {
                let res = work().await;
                if let Ok(mut guard) = self.inflight.lock() {
                    guard.remove(&key);
                }
                match res {
                    Ok(vec_bytes) => {
                        let shared: Arc<[u8]> = Arc::from(vec_bytes);
                        let _ = tx.send(Ok(Arc::clone(&shared)));
                        Ok(shared)
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.to_string()));
                        Err(err)
                    }
                }
            }
        }
    }
}
