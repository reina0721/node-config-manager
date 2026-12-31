use nodectl_contracts::ports::PolicyReconcilerPort;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

/// Outcome of evaluating a single policy-reconciliation tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// First observed fingerprint recorded as startup baseline (no reload).
    BaselineInitialized,
    /// Eligible client fingerprint unchanged since last baseline/reconciliation.
    Unchanged,
    /// Fingerprint changed, but skipped because a previous reconciliation is still in flight.
    InFlightSkipped,
    /// Fingerprint changed, but deferred until the debounce window elapses.
    Debounced,
    /// Reconciliation ran and succeeded; baseline advanced to the new fingerprint.
    Reconciled,
    /// Reconciliation was skipped cleanly (e.g. deploy lock busy) or failed transiently;
    /// baseline was NOT advanced so the next tick will retry.
    DeferredRetry,
}

/// Decision returned by `PolicyReconcileTracker::evaluate_tick` so callers can dispatch
/// the blocking reconciliation onto an isolated background bulkhead without blocking the
/// stats poller loop.
pub enum ReconcileDecision {
    NoAction(ReconcileOutcome),
    Dispatch(ReconcilePermit),
}

#[derive(Default)]
struct TrackerState {
    last_fingerprint: Option<String>,
    last_reconciled_at: Option<u64>,
}

/// RAII single-flight permit guaranteeing `in_flight` is always cleared on drop,
/// even if background task admission is rejected or the worker unwinds.
pub struct ReconcilePermit {
    tracker: Arc<PolicyReconcileTracker>,
    target_fingerprint: String,
    observed_at: u64,
}

impl ReconcilePermit {
    /// Execute the coalesced reconciliation against `reconciler`, advancing the tracker
    /// baseline iff `reconcile_policy_evictions()` returns `Ok(true)`.
    pub fn execute(self, reconciler: &dyn PolicyReconcilerPort) -> ReconcileOutcome {
        match reconciler.reconcile_policy_evictions() {
            Ok(true) => {
                self.tracker
                    .commit_reconciled(self.target_fingerprint.clone(), self.observed_at);
                ReconcileOutcome::Reconciled
            }
            Ok(false) | Err(_) => ReconcileOutcome::DeferredRetry,
        }
    }
}

impl Drop for ReconcilePermit {
    fn drop(&mut self) {
        self.tracker.in_flight.store(false, Ordering::SeqCst);
    }
}

/// Debounced, single-flight coalesced state tracker for closed-loop quota & expiry
/// data-plane reconciliation.
pub struct PolicyReconcileTracker {
    min_interval_secs: u64,
    in_flight: AtomicBool,
    state: Mutex<TrackerState>,
}

impl PolicyReconcileTracker {
    pub fn new(min_interval_secs: u64) -> Self {
        Self {
            min_interval_secs,
            in_flight: AtomicBool::new(false),
            state: Mutex::new(TrackerState::default()),
        }
    }

    /// Evaluate the current eligible-client fingerprint at `now_unix`.
    ///
    /// - On first successful observation, initializes the baseline without triggering a reload.
    /// - When unchanged, returns `NoAction(Unchanged)`.
    /// - When changed, enforces debounce and single-flight gating before returning `Dispatch(permit)`.
    pub fn evaluate_tick(
        self: &Arc<Self>,
        reconciler: &dyn PolicyReconcilerPort,
        now_unix: u64,
    ) -> ReconcileDecision {
        let Ok(observed) = reconciler.eligible_active_fingerprint(now_unix) else {
            return ReconcileDecision::NoAction(ReconcileOutcome::DeferredRetry);
        };

        let Ok(mut guard) = self.state.lock() else {
            return ReconcileDecision::NoAction(ReconcileOutcome::DeferredRetry);
        };

        match &guard.last_fingerprint {
            None => {
                guard.last_fingerprint = Some(observed);
                ReconcileDecision::NoAction(ReconcileOutcome::BaselineInitialized)
            }
            Some(prev) if prev == &observed => {
                ReconcileDecision::NoAction(ReconcileOutcome::Unchanged)
            }
            Some(_) => {
                if self.min_interval_secs > 0
                    && guard
                        .last_reconciled_at
                        .is_some_and(|last| now_unix.saturating_sub(last) < self.min_interval_secs)
                {
                    return ReconcileDecision::NoAction(ReconcileOutcome::Debounced);
                }
                if self
                    .in_flight
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    return ReconcileDecision::NoAction(ReconcileOutcome::InFlightSkipped);
                }
                ReconcileDecision::Dispatch(ReconcilePermit {
                    tracker: Arc::clone(self),
                    target_fingerprint: observed,
                    observed_at: now_unix,
                })
            }
        }
    }

    /// Synchronous convenience wrapper executing evaluation and actuation inline (used in tests).
    #[cfg(test)]
    fn tick_sync(
        self: &Arc<Self>,
        reconciler: &dyn PolicyReconcilerPort,
        now_unix: u64,
    ) -> ReconcileOutcome {
        match self.evaluate_tick(reconciler, now_unix) {
            ReconcileDecision::NoAction(outcome) => outcome,
            ReconcileDecision::Dispatch(permit) => permit.execute(reconciler),
        }
    }

    fn commit_reconciled(&self, fingerprint: String, now_unix: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.last_fingerprint = Some(fingerprint);
            guard.last_reconciled_at = Some(now_unix);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_kernel::{DomainError, ErrorCode};
    use std::sync::atomic::AtomicUsize;

    struct MockPolicyReconciler {
        fingerprint: Mutex<String>,
        reconcile_result: Mutex<Result<bool, ErrorCode>>,
        reconcile_calls: AtomicUsize,
    }

    impl MockPolicyReconciler {
        fn new(initial_fp: &str) -> Self {
            Self {
                fingerprint: Mutex::new(initial_fp.to_owned()),
                reconcile_result: Mutex::new(Ok(true)),
                reconcile_calls: AtomicUsize::new(0),
            }
        }

        fn set_fingerprint(&self, fp: &str) {
            *self.fingerprint.lock().unwrap() = fp.to_owned();
        }

        fn set_reconcile_result(&self, res: Result<bool, ErrorCode>) {
            *self.reconcile_result.lock().unwrap() = res;
        }

        fn calls(&self) -> usize {
            self.reconcile_calls.load(Ordering::SeqCst)
        }
    }

    impl PolicyReconcilerPort for MockPolicyReconciler {
        fn eligible_active_fingerprint(&self, _now_unix: u64) -> Result<String, DomainError> {
            Ok(self.fingerprint.lock().unwrap().clone())
        }

        fn reconcile_policy_evictions(&self) -> Result<bool, DomainError> {
            self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
            match *self.reconcile_result.lock().unwrap() {
                Ok(v) => Ok(v),
                Err(code) => Err(DomainError::new(code, "simulated reconcile failure")),
            }
        }
    }

    #[test]
    fn startup_baseline_does_not_reload_and_change_triggers_exactly_once() {
        let tracker = Arc::new(PolicyReconcileTracker::new(0));
        let mock = MockPolicyReconciler::new("fp-eligible-a-b");

        // Tick 1 (startup): initializes baseline without spurious reload.
        assert_eq!(
            tracker.tick_sync(&mock, 1_000),
            ReconcileOutcome::BaselineInitialized
        );
        assert_eq!(mock.calls(), 0);

        // Tick 2: identical fingerprint -> no reload.
        assert_eq!(tracker.tick_sync(&mock, 1_015), ReconcileOutcome::Unchanged);
        assert_eq!(mock.calls(), 0);

        // Tick 3: account crosses quota_bytes -> fingerprint changes -> triggers exactly once.
        mock.set_fingerprint("fp-eligible-b");
        assert_eq!(
            tracker.tick_sync(&mock, 1_030),
            ReconcileOutcome::Reconciled
        );
        assert_eq!(mock.calls(), 1);

        // Tick 4 & 5: subsequent identical ticks do NOT re-trigger.
        assert_eq!(tracker.tick_sync(&mock, 1_045), ReconcileOutcome::Unchanged);
        assert_eq!(tracker.tick_sync(&mock, 1_060), ReconcileOutcome::Unchanged);
        assert_eq!(mock.calls(), 1);
    }

    #[test]
    fn lock_busy_or_transient_error_skips_cleanly_and_retries_on_next_tick() {
        let tracker = Arc::new(PolicyReconcileTracker::new(0));
        let mock = MockPolicyReconciler::new("fp-v1");

        assert_eq!(
            tracker.tick_sync(&mock, 2_000),
            ReconcileOutcome::BaselineInitialized
        );

        // Fingerprint changes while deploy lock is busy -> returns DeferredRetry, does NOT advance baseline.
        mock.set_fingerprint("fp-v2");
        mock.set_reconcile_result(Ok(false));
        assert_eq!(
            tracker.tick_sync(&mock, 2_015),
            ReconcileOutcome::DeferredRetry
        );
        assert_eq!(mock.calls(), 1);

        // Transient error on next tick -> still retries cleanly without panicking.
        mock.set_reconcile_result(Err(ErrorCode::Busy));
        assert_eq!(
            tracker.tick_sync(&mock, 2_030),
            ReconcileOutcome::DeferredRetry
        );
        assert_eq!(mock.calls(), 2);

        // Lock released -> succeeds and converges.
        mock.set_reconcile_result(Ok(true));
        assert_eq!(
            tracker.tick_sync(&mock, 2_045),
            ReconcileOutcome::Reconciled
        );
        assert_eq!(mock.calls(), 3);

        // Subsequent tick is unchanged.
        assert_eq!(tracker.tick_sync(&mock, 2_060), ReconcileOutcome::Unchanged);
        assert_eq!(mock.calls(), 3);
    }

    #[test]
    fn single_flight_gate_and_debounce_coalesce_overlapping_changes() {
        let tracker = Arc::new(PolicyReconcileTracker::new(15));
        let mock = MockPolicyReconciler::new("fp-1");

        assert_eq!(
            tracker.tick_sync(&mock, 3_000),
            ReconcileOutcome::BaselineInitialized
        );

        // First change dispatches a permit; while permit is held in flight, concurrent ticks skip.
        mock.set_fingerprint("fp-2");
        let permit = match tracker.evaluate_tick(&mock, 3_015) {
            ReconcileDecision::Dispatch(p) => p,
            ReconcileDecision::NoAction(other) => panic!("expected Dispatch, got {other:?}"),
        };
        assert!(matches!(
            tracker.evaluate_tick(&mock, 3_020),
            ReconcileDecision::NoAction(ReconcileOutcome::InFlightSkipped)
        ));

        // Executing the permit clears in_flight and commits fp-2 at t=3015.
        assert_eq!(permit.execute(&mock), ReconcileOutcome::Reconciled);
        assert_eq!(mock.calls(), 1);

        // Immediate second change within 15s debounce window is deferred until t=3030.
        mock.set_fingerprint("fp-3");
        assert_eq!(tracker.tick_sync(&mock, 3_025), ReconcileOutcome::Debounced);
        assert_eq!(mock.calls(), 1);

        // Once debounce window elapses, reconciliation fires once and converges.
        assert_eq!(
            tracker.tick_sync(&mock, 3_030),
            ReconcileOutcome::Reconciled
        );
        assert_eq!(mock.calls(), 2);
        assert_eq!(tracker.tick_sync(&mock, 3_045), ReconcileOutcome::Unchanged);
        assert_eq!(mock.calls(), 2);
    }
}
