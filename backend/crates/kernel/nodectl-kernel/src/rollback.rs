use crate::error::{DomainError, ErrorCode};

type UndoAction = Box<dyn FnOnce() -> Result<(), DomainError> + Send>;
type IncompleteHook = Box<dyn FnOnce(&str) + Send>;

/// Deterministic LIFO rollback ledger with RAII `Drop` safeguard (P0-2/P0-3 invariant).
///
/// On explicit `.rollback()` OR when dropped before `.commit()` (e.g. early `?` return or panic),
/// executes **every** remaining undo action in strict reverse registration order rather than
/// short-circuiting on the first undo error, aggregating any incomplete teardown.
#[must_use = "RollbackLedger must be committed or explicitly rolled back"]
#[derive(Default)]
pub struct RollbackLedger {
    steps: Vec<(String, UndoAction)>,
    committed: bool,
    on_incomplete: Option<IncompleteHook>,
}

impl RollbackLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(
        &mut self,
        label: impl Into<String>,
        undo: impl FnOnce() -> Result<(), DomainError> + Send + 'static,
    ) {
        self.steps.push((label.into(), Box::new(undo)));
    }

    /// Optional hook invoked if a `Drop`-triggered rollback encounters any undo failures.
    pub fn set_on_incomplete(&mut self, hook: impl FnOnce(&str) + Send + 'static) {
        self.on_incomplete = Some(Box::new(hook));
    }

    pub fn is_committed(&self) -> bool {
        self.committed
    }

    pub fn commit(&mut self) {
        self.committed = true;
        self.steps.clear();
        self.on_incomplete = None;
    }

    pub fn rollback(&mut self) -> Result<(), DomainError> {
        if self.committed {
            return Ok(());
        }
        let mut failures = Vec::new();
        while let Some((label, action)) = self.steps.pop() {
            if let Err(err) = action() {
                failures.push(format!("{label}: {err}"));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            let summary = format!("incomplete rollback: {}", failures.join("; "));
            if let Some(hook) = self.on_incomplete.take() {
                hook(&summary);
            }
            Err(DomainError::new(ErrorCode::RollbackIncomplete, summary))
        }
    }
}

impl Drop for RollbackLedger {
    fn drop(&mut self) {
        if !self.committed && !self.steps.is_empty() {
            // RAII safeguard: execute remaining undo actions when scope exits before commit.
            let _ = self.rollback();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn executes_all_undo_steps_in_reverse_even_when_one_fails() {
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let mut ledger = RollbackLedger::new();

        let l1 = Arc::clone(&log);
        ledger.push("step1", move || {
            l1.lock().unwrap().push("undo1");
            Ok(())
        });
        let l2 = Arc::clone(&log);
        ledger.push("step2", move || {
            l2.lock().unwrap().push("undo2-fail");
            Err(DomainError::new(ErrorCode::RuntimeFailed, "boom"))
        });
        let l3 = Arc::clone(&log);
        ledger.push("step3", move || {
            l3.lock().unwrap().push("undo3");
            Ok(())
        });

        let err = ledger.rollback().unwrap_err();
        assert_eq!(err.code, ErrorCode::RollbackIncomplete);
        assert_eq!(*log.lock().unwrap(), vec!["undo3", "undo2-fail", "undo1"]);
    }

    #[test]
    fn drop_automatically_rolls_back_when_exiting_before_commit() {
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let l1 = Arc::clone(&log);
        let l2 = Arc::clone(&log);
        let res: Result<(), DomainError> = {
            let mut ledger = RollbackLedger::new();
            ledger.push("s1", move || {
                l1.lock().unwrap().push("u1");
                Ok(())
            });
            ledger.push("s2", move || {
                l2.lock().unwrap().push("u2");
                Ok(())
            });
            Err(DomainError::new(ErrorCode::RuntimeFailed, "early exit"))
        };
        assert!(res.is_err());
        assert_eq!(*log.lock().unwrap(), vec!["u2", "u1"]);
    }
}
