/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

// Timed greylisting shares LocalStore's entries, TTL sweep and eviction.
// Its admission is bounded and must never trigger eviction of other consumers.
use super::{
    LocalStore,
    entry::{Entry, EntryKey},
};
use papaya::{Compute, Operation};
use std::sync::atomic::Ordering;

const CAPACITY_DIVISOR: usize = 16;
const MAX_NEW_PER_SECOND: usize = 256;

#[derive(Default)]
pub(super) struct Admission {
    second: u64,
    count: usize,
}

impl LocalStore {
    pub fn check_greylist(
        &self,
        key: Vec<u8>,
        now_ms: u64,
        expiry_secs: u64,
        retry_after_ms: u64,
    ) -> trc::Result<bool> {
        if now_ms == 0
            || retry_after_ms == 0
            || expiry_secs.saturating_mul(1000) < retry_after_ms.saturating_add(1000)
        {
            return Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("Invalid timed greylist parameters"));
        }
        let now = now_ms / 1000;
        let entries = self.entries.pin();
        if let Some(entry) = entries.get(key.as_slice()) {
            if !self.kill_expired(entry, now) {
                return entry.greylist_retry(now_ms, retry_after_ms).ok_or_else(|| {
                    trc::StoreEvent::DataCorruption
                        .into_err()
                        .details("Unexpected timed greylist entry type")
                });
            }
        }

        self.reserve_greylist(now)?;
        let expires = Entry::expiry_at(now, expiry_secs);
        match entries.compute(EntryKey::from(key), |current| match current {
            Some((_, entry)) if !self.kill_expired(entry, now) => Operation::Abort(()),
            _ => Operation::Insert(Entry::greylist(now_ms, expires)),
        }) {
            Compute::Inserted(..) => {}
            Compute::Updated { old: (_, previous), .. } => self.kill(previous),
            Compute::Aborted(_) | Compute::Removed(..) => self.release_greylist_reservation(),
        }
        // A concurrent insert/eviction cannot cause an early pass.
        Ok(false)
    }

    fn reserve_greylist(&self, now: u64) -> trc::Result<()> {
        self.sweep_if_due(now);
        let capacity = (self.max_entries / CAPACITY_DIVISOR).max(1);
        let max_new = capacity.min(MAX_NEW_PER_SECOND);
        let mut admission = self.greylist_admission.lock();
        // A backwards clock does not reopen the admission window.
        if now > admission.second {
            admission.second = now;
            admission.count = 0;
        }
        if admission.count >= max_new {
            return Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("Timed greylist new-key rate exceeded"));
        }
        if self
            .state
            .greylist_len
            .try_update(Ordering::AcqRel, Ordering::Acquire, |len| {
                (len < capacity).then_some(len + 1)
            })
            .is_err()
        {
            return Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("Timed greylist capacity reached"));
        }
        if self
            .state
            .len
            .try_update(Ordering::AcqRel, Ordering::Acquire, |len| {
                (len < self.max_entries).then_some(len + 1)
            })
            .is_err()
        {
            self.state.greylist_len.fetch_sub(1, Ordering::AcqRel);
            return Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("In-memory store full; timed greylist admission refused"));
        }
        admission.count += 1;
        Ok(())
    }

    fn release_greylist_reservation(&self) {
        self.state.greylist_len.fetch_sub(1, Ordering::AcqRel);
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    const TTL: u64 = 86400;
    const RETRY: u64 = 40000;
    const FIRST: u64 = 1800000000000;

    fn check(store: &LocalStore, key: &[u8], time: u64) -> trc::Result<bool> {
        store.check_greylist(key.to_vec(), time, TTL, RETRY)
    }

    #[test]
    fn pending_confirmed_fixed_ttl_and_current_policy() {
        let s = LocalStore::new(64);
        assert!(!check(&s, b"a", FIRST).unwrap());
        assert!(!check(&s, b"a", FIRST + RETRY - 1).unwrap());
        assert!(check(&s, b"a", FIRST + RETRY).unwrap());
        assert!(!s.check_greylist(b"a".to_vec(), FIRST + RETRY, TTL, RETRY * 2).unwrap());
        assert!(!check(&s, b"a", FIRST - 1).unwrap());
        assert!(check(&s, b"a", FIRST + TTL * 1000 - 1).unwrap());
        assert!(!check(&s, b"a", FIRST + TTL * 1000).unwrap());
        assert_eq!(s.state.greylist_len.load(Ordering::Acquire), 1);
    }

    #[test]
    fn bounded_admission_and_native_eviction_priority() {
        let s = LocalStore::new(32); // two Greylist entries
        assert!(!check(&s, b"pending", FIRST).unwrap());
        assert!(!check(&s, b"confirmed", FIRST).unwrap());
        assert!(check(&s, b"confirmed", FIRST + RETRY).unwrap());
        assert!(check(&s, b"overflow", FIRST + RETRY).is_err());
        for i in 0..30 {
            s.key_incr(vec![i], 1, Some(TTL), FIRST / 1000).unwrap();
        }
        // Native admission makes room using the same eviction sweep.
        s.key_incr(b"native".to_vec(), 1, Some(TTL), FIRST / 1000).unwrap();
        assert!(!s.key_exists(b"pending", FIRST / 1000));
        // Native eviction batch size here is 2, so both Greylist entries are evicted
        // before any counter. Independent priority is asserted in entry_scores below.
        assert!(!s.key_exists(b"confirmed", FIRST / 1000));
        for i in 0..30 {
            assert!(s.key_exists(&[i], FIRST / 1000));
        }
        assert_eq!(s.state.greylist_len.load(Ordering::Acquire), 0);
        assert!(check(&s, b"overflow", FIRST + RETRY + 1000).is_ok());
    }

    #[test]
    fn entry_scores_and_quota_release() {
        let pending = Entry::greylist(FIRST, FIRST / 1000 + TTL);
        let confirmed = Entry::greylist(FIRST, FIRST / 1000 + TTL);
        assert_eq!(confirmed.greylist_retry(FIRST + RETRY, RETRY), Some(true));
        let counter = Entry::counter(1, FIRST / 1000 + TTL);
        let value = Entry::value(vec![], FIRST / 1000 + TTL);
        assert!(pending.eviction_score() < confirmed.eviction_score());
        assert!(confirmed.eviction_score() < counter.eviction_score());
        assert!(counter.eviction_score() < value.eviction_score());
        assert!(Entry::lease(1, FIRST / 1000 + TTL).eviction_score().is_none());
        let s = LocalStore::new(16);
        assert!(!check(&s, b"a", FIRST).unwrap());
        assert!(check(&s, b"b", FIRST + 1000).is_err());
        assert!(s.key_delete(b"a", FIRST / 1000 + 1));
        assert!(!check(&s, b"b", FIRST + 1000).unwrap());
        s.key_delete_prefix(b"b");
        assert_eq!(s.len(), 0);
        assert_eq!(s.state.greylist_len.load(Ordering::Acquire), 0);
    }

    #[test]
    fn full_native_store_is_not_evicted_by_greylist() {
        let s = LocalStore::new(16);
        for i in 0..16 {
            s.key_incr(vec![i], 1, Some(TTL), FIRST / 1000).unwrap();
        }
        assert!(check(&s, b"a", FIRST).is_err());
        assert_eq!(s.len(), 16);
        assert_eq!(s.state.greylist_len.load(Ordering::Acquire), 0);
        assert!((0..16).all(|i| s.key_exists(&[i], FIRST / 1000)));
    }

    #[test]
    fn parallel_first_seen_and_bounded_admission() {
        let s = Arc::new(LocalStore::new(64));
        let start = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8).map(|_| {
            let s = s.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                // Admission races may temporarily fail; no first call may pass.
                assert!(!matches!(check(&s, b"a", FIRST), Ok(true)));
            })
        }).collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(s.len(), 1);
        assert_eq!(s.state.greylist_len.load(Ordering::Acquire), 1);
        assert!(check(&s, b"a", FIRST + RETRY).unwrap());
    }

    #[test]
    fn distinct_keys_cannot_exceed_quota_concurrently() {
        let s = Arc::new(LocalStore::new(64));
        let start = Arc::new(Barrier::new(16));
        let handles: Vec<_> = (0u8..16)
            .map(|i| {
                let s = s.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    check(&s, &[i], FIRST)
                })
            })
            .collect();
        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|r| matches!(r, Ok(false)))
            .count();
        assert_eq!(admitted, 4);
        assert_eq!(s.len(), 4);
        assert_eq!(s.state.greylist_len.load(Ordering::Acquire), 4);
    }

    #[test]
    fn rate_limit_survives_deletion_and_clock_rollback() {
        let s = LocalStore::new(16);
        assert!(!check(&s, b"a", FIRST).unwrap());
        assert!(s.key_delete(b"a", FIRST / 1000));
        assert!(check(&s, b"b", FIRST).is_err());
        assert!(check(&s, b"b", FIRST - 1000).is_err());
        assert!(!check(&s, b"b", FIRST + 1000).unwrap());
    }
}
