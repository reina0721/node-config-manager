use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// Synchronous + runtime-agnostic quiescent shutdown coordinator.
///
/// Enforces the strict three-phase teardown invariant:
/// 1. Halt new admission (`begin_quiesce`);
/// 2. Wait for all admitted in-flight operations to drain (`in_flight() == 0`);
/// 3. Release underlying resources in reverse order.
#[derive(Clone, Debug)]
pub struct ShutdownCoordinator {
    quiescing: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
}

impl Default for ShutdownCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownCoordinator {
    pub fn new() -> Self {
        Self {
            quiescing: Arc::new(AtomicBool::new(false)),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn is_quiescing(&self) -> bool {
        self.quiescing.load(Ordering::Acquire)
    }

    pub fn begin_quiesce(&self) {
        self.quiescing.store(true, Ordering::Release);
    }

    pub fn try_admit(&self) -> Option<InFlightGuard> {
        if self.is_quiescing() {
            return None;
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.is_quiescing() {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(InFlightGuard {
            in_flight: Arc::clone(&self.in_flight),
        })
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }
}

pub struct InFlightGuard {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_new_admission_after_quiesce_while_tracking_in_flight() {
        let coord = ShutdownCoordinator::new();
        let guard = coord.try_admit().expect("admitted before quiesce");
        assert_eq!(coord.in_flight(), 1);
        coord.begin_quiesce();
        assert!(coord.try_admit().is_none());
        assert_eq!(coord.in_flight(), 1);
        drop(guard);
        assert_eq!(coord.in_flight(), 0);
    }
}
