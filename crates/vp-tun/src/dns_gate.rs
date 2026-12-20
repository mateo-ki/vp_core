//! Per-TUN admission, coalescing and short-lived transport failure cache.
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Duration, Instant, timeout_at};

pub(super) static DNS_LIMIT: AtomicUsize = AtomicUsize::new(64);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static QUERIES: AtomicU64 = AtomicU64::new(0);
static TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static MERGED: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static LAST_MS: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
const TTL: Duration = Duration::from_secs(5);
const CAP: usize = 512;
const TIMEOUT: Duration = Duration::from_millis(2500);

pub fn set_dns_concurrency(n: usize) {
    DNS_LIMIT.store(if n == 0 { 64 } else { n.min(4096) }, Relaxed);
}
pub fn clear_dns_fail_cache() {
    EPOCH.fetch_add(1, Relaxed);
}

pub struct DnsMetrics {
    pub inflight: usize,
    pub queries: u64,
    pub timeouts: u64,
    pub coalesced: u64,
    pub fail_cache_hits: u64,
    pub rejected: u64,
    pub last_ms: u64,
}
pub fn dns_metrics() -> DnsMetrics {
    DnsMetrics {
        inflight: ACTIVE.load(Relaxed),
        queries: QUERIES.load(Relaxed),
        timeouts: TIMEOUTS.load(Relaxed),
        coalesced: MERGED.load(Relaxed),
        fail_cache_hits: HITS.load(Relaxed),
        rejected: REJECTED.load(Relaxed),
        last_ms: LAST_MS.load(Relaxed),
    }
}

pub(super) struct Ticket {
    pub deadline: Instant,
    _slot: OwnedSemaphorePermit,
    _memory: vp_common::BudgetPermit,
}
pub(super) struct Reply {
    pub deadline: Instant,
    pub bytes: Vec<u8>,
    pub _ticket: Ticket,
}

pub(super) fn servfail(query: &[u8]) -> Vec<u8> {
    let mut r = vp_dns::wire::build_empty_response(query);
    r[3] = 0x82;
    r
}

// Only the transaction ID can differ: flags, class and EDNS options matter.
type Key = (u64, Arc<[u8]>);
type Answer = Option<Arc<[u8]>>;
#[derive(Default)]
struct State {
    pending: HashMap<Key, watch::Receiver<Answer>>,
    failures: HashMap<Key, (Instant, Arc<[u8]>, vp_common::BudgetPermit)>,
    sweeping: bool,
}
pub(super) struct DnsGate {
    slots: Arc<Semaphore>,
    active: Semaphore,
    state: Mutex<State>,
}

struct Leader<'a> {
    gate: &'a DnsGate,
    key: Key,
    tx: watch::Sender<Answer>,
}
impl Drop for Leader<'_> {
    fn drop(&mut self) {
        // Remove before dropping the only sender. Cancellation wakes all followers.
        self.gate.state.lock().unwrap().pending.remove(&self.key);
    }
}
struct Running;
impl Drop for Running {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Relaxed);
    }
}

impl DnsGate {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::new(Semaphore::new(limit * 2)),
            active: Semaphore::new(limit),
            state: Mutex::default(),
        })
    }
    pub fn admit(&self) -> Option<Ticket> {
        QUERIES.fetch_add(1, Relaxed);
        let deadline = Instant::now() + TIMEOUT;
        let slot = self.slots.clone().try_acquire_owned().ok();
        let ticket = slot.and_then(|slot| {
            Some(Ticket {
                deadline,
                _slot: slot,
                _memory: vp_common::budget::try_acquire(vp_common::ResourceKind::Dns, 8192)?,
            })
        });
        if ticket.is_none() {
            REJECTED.fetch_add(1, Relaxed);
        }
        ticket
    }

    fn remember(self: &Arc<Self>, key: Key, bytes: Arc<[u8]>) {
        // Never synthesize a cached response for NXDOMAIN, NODATA or REFUSED.
        if bytes.len() < 12 || bytes[3] & 15 != 2 || key.0 != EPOCH.load(Relaxed) {
            return;
        }
        let mut s = self.state.lock().unwrap();
        if s.failures.len() >= CAP {
            return;
        }
        let Some(mem) = vp_common::budget::try_acquire(
            vp_common::ResourceKind::Dns,
            key.1.len() + bytes.len() + 128,
        ) else {
            return;
        };
        s.failures.insert(key, (Instant::now() + TTL, bytes, mem));
        if s.sweeping {
            return;
        }
        s.sweeping = true;
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let next = {
                    let Some(g) = weak.upgrade() else { break };
                    let mut state = g.state.lock().unwrap();
                    let now = Instant::now();
                    state
                        .failures
                        .retain(|k, (until, _, _)| *until > now && k.0 == EPOCH.load(Relaxed));
                    let Some(next) = state.failures.values().map(|e| e.0).min() else {
                        state.sweeping = false;
                        break;
                    };
                    next
                };
                tokio::time::sleep_until(next).await;
            }
        });
    }

    #[cfg(test)]
    pub async fn answer(
        self: &Arc<Self>,
        query: &[u8],
        deadline: Instant,
        resolve: impl std::future::Future<Output = Vec<u8>>,
    ) -> Vec<u8> {
        self.answer_with_cache(query, deadline, true, resolve).await
    }

    pub async fn answer_with_cache(
        self: &Arc<Self>,
        query: &[u8],
        deadline: Instant,
        cache: bool,
        resolve: impl std::future::Future<Output = Vec<u8>>,
    ) -> Vec<u8> {
        let started = Instant::now();
        let key = (EPOCH.load(Relaxed), Arc::<[u8]>::from(&query[2..]));
        let lookup = async {
            let role = {
                let mut s = self.state.lock().unwrap();
                if cache
                    && let Some((until, bytes, _)) = s.failures.get(&key)
                    && *until > Instant::now()
                {
                    HITS.fetch_add(1, Relaxed);
                    return Some(bytes.clone());
                }
                if let Some(rx) = s.pending.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    s.pending.insert(key.clone(), rx);
                    Ok(Leader {
                        gate: self,
                        key: key.clone(),
                        tx,
                    })
                }
            };
            match role {
                Ok(leader) => {
                    let _permit = self.active.acquire().await.ok()?;
                    ACTIVE.fetch_add(1, Relaxed);
                    let _running = Running;
                    let bytes = Arc::<[u8]>::from(resolve.await);
                    if cache {
                        self.remember(key.clone(), bytes.clone());
                    }
                    leader.tx.send_replace(Some(bytes.clone()));
                    Some(bytes)
                }
                Err(mut rx) => {
                    MERGED.fetch_add(1, Relaxed);
                    rx.changed().await.ok()?;
                    rx.borrow_and_update().clone()
                }
            }
        };
        let result = timeout_at(deadline, lookup).await;
        LAST_MS.store(started.elapsed().as_millis() as u64, Relaxed);
        match result {
            Ok(Some(bytes)) if bytes.len() >= 12 && key.0 == EPOCH.load(Relaxed) => {
                let mut r = bytes.to_vec();
                r[..2].copy_from_slice(&query[..2]);
                r
            }
            Err(_) => {
                TIMEOUTS.fetch_add(1, Relaxed);
                servfail(query)
            }
            _ => servfail(query),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vp_dns::wire::{QType, build_empty_response, build_query};
    fn query(id: u16) -> Vec<u8> {
        build_query(id, "absent.test", QType::A)
    }

    #[tokio::test]
    async fn queue_is_bounded_and_wait_counts_toward_deadline() {
        let g = DnsGate::new(1);
        let a = g.admit().unwrap();
        let _b = g.admit().unwrap();
        assert!(g.admit().is_none());
        drop(a);
        assert!(g.admit().is_some());
        let _lock = g.active.acquire().await.unwrap();
        let q = query(1);
        let r = g
            .answer(&q, Instant::now() + Duration::from_millis(20), async {
                panic!()
            })
            .await;
        assert_eq!(r, servfail(&q));
        assert!(g.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test]
    async fn concurrent_requests_share_work_and_restore_ids() {
        let g = DnsGate::new(1);
        let (a, b) = (query(1), query(2));
        let deadline = Instant::now() + TIMEOUT;
        let (first, second) = tokio::join!(biased;
            g.answer(&a,deadline,async { tokio::task::yield_now().await;build_empty_response(&a) }),
            g.answer(&b,deadline,async {panic!("duplicate resolution")}));
        assert_eq!(first, build_empty_response(&a));
        assert_eq!(second, build_empty_response(&b));
        assert!(g.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test]
    async fn cancelled_leader_releases_followers_and_permit() {
        let g = DnsGate::new(1);
        let q = query(3);
        let deadline = Instant::now() + TIMEOUT;
        let leader = g.answer(&q, deadline, std::future::pending());
        let follower = g.answer(&q, deadline, async { panic!() });
        let mut leader = Box::pin(leader);
        tokio::pin!(follower);
        tokio::select! {biased;
            _ = &mut leader => panic!(),
            _ = &mut follower => panic!(),
            _ = tokio::task::yield_now() => {}
        }
        drop(leader);
        assert_eq!(
            timeout_at(Instant::now() + Duration::from_millis(100), follower)
                .await
                .unwrap(),
            servfail(&q)
        );
        assert_eq!(g.active.available_permits(), 1);
        assert!(g.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test]
    async fn only_servfail_cached_and_variants_are_distinct() {
        let g = DnsGate::new(1);
        let q = query(1);
        for code in [3, 5, 0, 2] {
            let mut r = build_empty_response(&q);
            r[3] |= code;
            assert_eq!(
                g.answer(&q, Instant::now() + TIMEOUT, async { r.clone() })
                    .await,
                r
            );
        }
        let mut other = query(2);
        assert_eq!(
            g.answer(&other, Instant::now() + TIMEOUT, async { panic!() })
                .await,
            servfail(&other)
        );
        // Disabling cache bypasses even a SERVFAIL stored by the old config.
        assert_eq!(
            g.answer_with_cache(&other, Instant::now() + TIMEOUT, false, async {
                build_empty_response(&other)
            })
            .await,
            build_empty_response(&other)
        );
        other[2] ^= 1;
        assert_eq!(
            g.answer(&other, Instant::now() + TIMEOUT, async {
                build_empty_response(&other)
            })
            .await,
            build_empty_response(&other)
        );
        for i in 0..CAP + 10 {
            let key = (EPOCH.load(Relaxed), Arc::from(i.to_be_bytes().as_slice()));
            g.remember(key, servfail(&q).into());
        }
        assert_eq!(g.state.lock().unwrap().failures.len(), CAP);
        tokio::time::sleep(TTL + Duration::from_millis(100)).await;
        assert!(g.state.lock().unwrap().failures.is_empty());
    }
}
