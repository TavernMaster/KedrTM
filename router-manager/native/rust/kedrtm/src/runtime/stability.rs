#[cfg(test)]
mod tests;

use super::socks::Target;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const CAPACITY: usize = 2048;
const LIFETIME: Duration = Duration::from_secs(30 * 60);
const CHECK_INTERVAL: Duration = Duration::from_secs(30);

// A compatible hot reload reuses the Targets object and its scope. Replacing
// the chain gives its candidate indices a fresh identity, even after rollback.
#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub(super) struct Scope(u64);

impl Scope {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    pub fn key(self, target: &Target) -> Key {
        let host = || target.domain().trim_end_matches('.').to_ascii_lowercase();
        let address = match target {
            Target::Domain(_, port) => Target::Domain(host(), *port),
            Target::Pinned(ip, _) => Target::Pinned(*ip, host()),
            Target::Address(_) => target.clone(),
        };
        Key(self, address)
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) struct Key(Scope, Target);

#[derive(Default, Clone)]
pub(super) struct Priorities {
    winner: Option<usize>,
    // Untried proxies retain rule order. Failed ones go to the back, oldest first.
    failed: Vec<(usize, Instant)>,
    changed: Option<Instant>,
}

impl Priorities {
    pub fn rank(&self, index: usize) -> (u8, usize) {
        if self.winner == Some(index) {
            (0, 0)
        } else if let Some(position) = self.failed.iter().position(|&(i, _)| i == index) {
            (2, position)
        } else {
            (1, index)
        }
    }

    fn record(&mut self, index: usize, failed: bool, started: Instant, now: Instant) {
        // An older stream must not dislodge a newer winner. A racing reserve
        // may have started before the first failure was recorded.
        if self.changed.is_some_and(|at| started < at) {
            let late_reply =
                !failed && self.winner.is_none() && self.failed.last() == Some(&(index, started));
            if !late_reply
                && (self.winner.is_some_and(|winner| winner != index)
                    || self.failed.iter().any(|&(i, _)| i == index))
            {
                return;
            }
        }
        if failed {
            if self.winner == Some(index) {
                self.winner = None;
            }
            self.failed.retain(|&(i, _)| i != index);
            self.failed.push((index, started));
        } else if self.winner != Some(index) {
            self.failed.retain(|&(i, _)| i != index);
            self.winner = Some(index);
        }
        self.changed = Some(now);
    }
}

#[derive(Default)]
struct Entry {
    priorities: Priorities,
    quic_disabled_until: Option<Instant>,
    checked: Option<Instant>,
}

impl Entry {
    fn updated(&self) -> Option<Instant> {
        self.checked.max(self.priorities.changed)
    }
}

pub(super) struct Table {
    entries: Mutex<HashMap<Key, Entry>>,
    pub checks: Semaphore,
}

impl Table {
    pub fn new() -> Self {
        Self {
            entries: Mutex::default(),
            checks: Semaphore::new(4),
        }
    }

    fn update(&self, key: &Key, change: impl FnOnce(&mut Entry)) {
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= CAPACITY
            && !entries.contains_key(key)
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.updated())
                .map(|(k, _)| k.clone())
        {
            entries.remove(&oldest);
        }
        change(entries.entry(key.clone()).or_default());
    }

    pub fn priorities(&self, key: &Key) -> Option<Priorities> {
        let entries = self.entries.lock().unwrap();
        let order = &entries.get(key)?.priorities;
        (order.changed?.elapsed() < LIFETIME).then(|| order.clone())
    }

    pub fn outcome(&self, key: &Key, index: usize, failed: bool, started: Instant) {
        // Successful connections alone must not pin a rotating subscription.
        if !failed {
            if let Some(entry) = self.entries.lock().unwrap().get_mut(key)
                && entry
                    .priorities
                    .changed
                    .is_some_and(|at| at.elapsed() < LIFETIME)
            {
                entry
                    .priorities
                    .record(index, false, started, Instant::now());
            }
            return;
        }
        self.update(key, |entry| {
            let order = &mut entry.priorities;
            if order.changed.is_some_and(|at| at.elapsed() >= LIFETIME) {
                *order = Priorities::default();
            }
            order.record(index, failed, started, Instant::now());
        });
    }

    pub fn blocked(&self, key: &Key) -> bool {
        self.entries
            .lock()
            .unwrap()
            .get(key)
            .and_then(|entry| entry.quic_disabled_until)
            .is_some_and(|until| until > Instant::now())
    }

    pub fn begin_check(&self, key: &Key, sent: Instant) -> Option<Instant> {
        let mut ticket = None;
        self.update(key, |entry| {
            if entry
                .checked
                .is_none_or(|at| at < sent && at.elapsed() >= CHECK_INTERVAL)
                && entry
                    .quic_disabled_until
                    .is_none_or(|until| until <= Instant::now())
            {
                ticket = Some(Instant::now());
                entry.checked = ticket;
            }
        });
        ticket
    }

    pub fn h2_confirmed(&self, key: &Key, ticket: Instant) {
        if let Some(entry) = self.entries.lock().unwrap().get_mut(key)
            && entry.checked == Some(ticket)
        {
            entry.quic_disabled_until = Some(Instant::now() + LIFETIME);
        }
    }

    pub fn quic_reply(&self, key: &Key) {
        // A late reply also invalidates a concurrent HTTP/2 probe.
        if let Some(entry) = self.entries.lock().unwrap().get_mut(key) {
            entry.checked = Some(Instant::now());
            entry.quic_disabled_until = None;
        }
    }
}
