//! Admission for on-demand probes that share a physical proxy ingress.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use honk_config::node::Node;
use honk_config::types::NodeProtocol;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::URLTEST_MAX_CONCURRENT;

const PEER_CONCURRENCY: usize = 4;
const ANYTLS_CONCURRENCY: usize = 2;
const ANYTLS_INTERVAL: Duration = Duration::from_millis(400);

#[derive(Clone)]
pub struct ProbePeer {
    host: String,
    ip: Option<IpAddr>,
    anytls: bool,
}

impl ProbePeer {
    pub fn new(entry: &Node, resolved_ingress: Option<IpAddr>) -> Self {
        let host = entry.host().trim_end_matches('.').trim_matches(['[', ']']);
        let host = host.parse::<IpAddr>().map_or_else(
            |_| host.to_ascii_lowercase(),
            |ip| ip.to_canonical().to_string(),
        );
        Self {
            host,
            ip: resolved_ingress.map(|ip| ip.to_canonical()),
            anytls: entry.protocol() == NodeProtocol::AnyTLS,
        }
    }
}

struct PeerBucket {
    all: Arc<Semaphore>,
    anytls: Arc<Semaphore>,
    last_start: tokio::sync::Mutex<Option<Instant>>,
}

impl Default for PeerBucket {
    fn default() -> Self {
        Self {
            all: Arc::new(Semaphore::new(PEER_CONCURRENCY)),
            anytls: Arc::new(Semaphore::new(ANYTLS_CONCURRENCY)),
            last_start: tokio::sync::Mutex::new(None),
        }
    }
}

#[derive(Default)]
struct PeerBuckets {
    peers: HashMap<String, Arc<PeerBucket>>,
    last_prune: Option<Instant>,
}

pub struct ProbePeerLimiter {
    global: Arc<Semaphore>,
    buckets: parking_lot::Mutex<PeerBuckets>,
}

pub struct ProbePeerPermit {
    _global: OwnedSemaphorePermit,
    _peers: Vec<OwnedSemaphorePermit>,
}

impl ProbePeerLimiter {
    fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(URLTEST_MAX_CONCURRENT)),
            buckets: parking_lot::Mutex::default(),
        }
    }

    pub fn shared() -> &'static Self {
        static LIMITER: LazyLock<ProbePeerLimiter> = LazyLock::new(ProbePeerLimiter::new);
        &LIMITER
    }

    fn peer_buckets(&self, peer: &ProbePeer) -> Vec<Arc<PeerBucket>> {
        let ip = peer.ip.map(|address| address.to_string());
        let mut keys: Vec<_> = [Some(peer.host.as_str()), ip.as_deref()]
            .into_iter()
            .flatten()
            .filter(|key| !key.is_empty())
            .collect();
        // A host and its resolved IP are both admission keys. A total order
        // keeps overlapping key sets from waiting on one another cyclically.
        keys.sort_unstable();
        keys.dedup();

        let mut buckets = self.buckets.lock();
        let now = Instant::now();
        if buckets
            .last_prune
            .is_none_or(|previous| now.saturating_duration_since(previous) >= ANYTLS_INTERVAL)
        {
            buckets.last_prune = Some(now);
            buckets.peers.retain(|_, bucket| {
                Arc::strong_count(bucket) > 1
                    || bucket.all.available_permits() < PEER_CONCURRENCY
                    || bucket.last_start.try_lock().is_ok_and(|start| {
                        start.is_some_and(|start| {
                            now.saturating_duration_since(start) < ANYTLS_INTERVAL
                        })
                    })
            });
        }
        keys.into_iter()
            .map(|key| Arc::clone(buckets.peers.entry(key.to_owned()).or_default()))
            .collect()
    }

    pub async fn acquire(&self, peer: &ProbePeer) -> ProbePeerPermit {
        let buckets = self.peer_buckets(peer);
        let mut permits = Vec::with_capacity(buckets.len() * (1 + usize::from(peer.anytls)));
        if peer.anytls {
            for bucket in &buckets {
                permits.push(acquire(&bucket.anytls).await);
            }
        }
        for bucket in &buckets {
            permits.push(acquire(&bucket.all).await);
        }

        let mut starts = Vec::new();
        if peer.anytls {
            for bucket in &buckets {
                starts.push(bucket.last_start.lock().await);
            }
            if let Some(latest) = starts.iter().filter_map(|start| **start).max() {
                tokio::time::sleep_until(latest + ANYTLS_INTERVAL).await;
            }
        }

        let global = acquire(&self.global).await;
        let now = Instant::now();
        for mut start in starts {
            *start = Some(now);
        }
        ProbePeerPermit {
            _global: global,
            _peers: permits,
        }
    }
}

async fn acquire(semaphore: &Arc<Semaphore>) -> OwnedSemaphorePermit {
    Arc::clone(semaphore)
        .acquire_owned()
        .await
        .expect("probe limit is never closed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn anytls_attempts_share_ip_and_pace_without_charging_queue_time() {
        let limiter = ProbePeerLimiter::new();
        let ip = "192.0.2.1".parse().unwrap();
        let epoch = Instant::now();
        let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
        let inflight = std::sync::atomic::AtomicUsize::new(0);
        let trips = (0..20).map(|index| {
            let send = send.clone();
            let limiter = &limiter;
            let inflight = &inflight;
            async move {
                let peer = ProbePeer {
                    host: format!("alias-{index}.example"),
                    ip: Some(ip),
                    anytls: true,
                };
                let _permit = limiter.acquire(&peer).await;
                use std::sync::atomic::Ordering::Relaxed;
                assert!(inflight.fetch_add(1, Relaxed) < 2);
                let started = Instant::now();
                tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::time::sleep(Duration::from_secs(1)),
                )
                .await
                .unwrap();
                inflight.fetch_sub(1, Relaxed);
                send.send((started, started.elapsed())).unwrap();
            }
        });
        futures_util::future::join_all(trips).await;
        let mut starts = Vec::new();
        while let Ok((started, measured)) = receive.try_recv() {
            starts.push(started);
            assert_eq!(measured, Duration::from_secs(1));
        }
        starts.sort_unstable();
        assert_eq!(starts.len(), 20);
        assert!(
            starts
                .windows(2)
                .all(|window| window[1] - window[0] >= ANYTLS_INTERVAL)
        );
        assert!(starts[19] - epoch > Duration::from_secs(5));
    }
}
