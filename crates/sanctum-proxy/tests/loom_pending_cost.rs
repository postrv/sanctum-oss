//! Loom concurrency tests for `PendingCostGuard`.
//!
//! `PendingCostGuard` uses `AtomicU64` with `fetch_add` on creation and
//! guaranteed single `fetch_sub` either on `defuse()` (after actual usage
//! is recorded) or on `Drop` (for early error / cancellation paths).

#![cfg(loom)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

/// Mirror of `PendingCostGuard` from `handler.rs`, adapted for loom.
struct PendingCostGuard {
    counter: Arc<AtomicU64>,
    amount: u64,
    released: bool,
}

impl PendingCostGuard {
    fn new(counter: &Arc<AtomicU64>, amount: u64) -> Self {
        counter.fetch_add(amount, Ordering::SeqCst);
        Self {
            counter: Arc::clone(counter),
            amount,
            released: false,
        }
    }

    /// Release the pending reservation once and mark released so Drop is a no-op.
    fn defuse(mut self) {
        self.release_once();
    }

    fn release_once(&mut self) {
        if !self.released {
            self.released = true;
            self.counter.fetch_sub(self.amount, Ordering::SeqCst);
        }
    }
}

impl Drop for PendingCostGuard {
    fn drop(&mut self) {
        self.release_once();
    }
}

/// Two threads create and drop guards concurrently; the counter must return to zero.
#[test]
fn test_guard_counter_returns_to_zero() {
    loom::model(|| {
        let counter = Arc::new(AtomicU64::new(0));

        let c1 = Arc::clone(&counter);
        let t1 = thread::spawn(move || {
            let _guard = PendingCostGuard::new(&c1, 100);
        });

        let c2 = Arc::clone(&counter);
        let t2 = thread::spawn(move || {
            let guard = PendingCostGuard::new(&c2, 100);
            guard.defuse();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(counter.load(Ordering::SeqCst), 0);
    });
}

/// Defusing a guard decrements exactly once (never leaks, never double-decrements).
#[test]
fn test_guard_defuse_decrements_once() {
    loom::model(|| {
        let counter = Arc::new(AtomicU64::new(0));

        let guard = PendingCostGuard::new(&counter, 42);
        guard.defuse();

        assert_eq!(counter.load(Ordering::SeqCst), 0);
    });
}

/// Multiple guards per thread all return counter to zero cleanly.
#[test]
fn test_multiple_guards_per_thread() {
    loom::model(|| {
        let counter = Arc::new(AtomicU64::new(0));

        let c1 = Arc::clone(&counter);
        let t1 = thread::spawn(move || {
            let _g1 = PendingCostGuard::new(&c1, 10);
            let g2 = PendingCostGuard::new(&c1, 20);
            g2.defuse();
        });

        let c2 = Arc::clone(&counter);
        let t2 = thread::spawn(move || {
            let _g = PendingCostGuard::new(&c2, 30);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(counter.load(Ordering::SeqCst), 0);
    });
}
