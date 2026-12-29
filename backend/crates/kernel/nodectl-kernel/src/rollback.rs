use crate::error::{DomainError, ErrorCode};

type UndoAction = Box<dyn FnOnce() -> Result<(), DomainError> + Send>;

/// Deterministic LIFO rollback ledger (P0-2/P0-3 invariant).
///
/// On failure, executes **every** remaining undo action in strict reverse registration order
/// rather than short-circuiting on the first undo error, aggregating any incomplete teardown.
#[derive(Default)]
pub struct RollbackLedger {
    steps: Vec<(String, UndoAction)>,
    committed: bool,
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

    pub fn commit(&mut self) {
        self.committed = true;
        self.steps.clear();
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
            Err(DomainError::new(
                ErrorCode::RollbackIncomplete,
                format!("incomplete rollback: {}", failures.join("; ")),
            ))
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
}
