use nodectl_contracts::{
    ValidatedConfig,
    ports::SystemdPort,
    spi::{HealthCheck, LifecycleContributor, RenewHookContributor},
};
use nodectl_kernel::{
    DomainError, ErrorCode, RollbackLedger,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use nodectl_sys_store::ReleaseStore;
use serde::{Deserialize, Serialize};
use std::{marker::PhantomData, path::PathBuf, sync::Arc};

/// Typestate markers enforcing strict transactional progression at compile time:
/// `Prepared -> Checked -> Applied -> Committed`.
pub struct Prepared;
pub struct Checked;
pub struct Applied;
pub struct Committed;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceClient {
    pub binary: PathBuf,
    pub sha256: String,
    pub version: String,
    pub probe_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckReceipt {
    pub release: String,
    pub reference: ReferenceClient,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionJournal {
    pub release: String,
    pub previous: Option<String>,
    pub phase: String,
}

/// Compile-time typestate transaction coordinator.
///
/// Impossible to call `apply()` without first obtaining a verified `Transaction<Checked>`,
/// and impossible to call `commit()` before `apply()` + post-apply health checks succeed.
pub struct Transaction<State> {
    release_id: String,
    previous_id: Option<String>,
    validated: ValidatedConfig,
    ledger: RollbackLedger,
    checks: Vec<HealthCheck>,
    _state: PhantomData<State>,
}

impl Transaction<Prepared> {
    pub fn prepare(
        release_id: String,
        previous_id: Option<String>,
        validated: ValidatedConfig,
    ) -> Self {
        Self {
            release_id,
            previous_id,
            validated,
            ledger: RollbackLedger::new(),
            checks: Vec::new(),
            _state: PhantomData,
        }
    }

    pub fn preflight_and_check(
        self,
        store: &ReleaseStore,
        reference: ReferenceClient,
        contributors: &[Arc<dyn LifecycleContributor>],
    ) -> Result<Transaction<Checked>, DomainError> {
        for contributor in contributors {
            contributor.preflight(self.validated.config())?;
        }
        let checks_dir = store.state_dir.join("checks");
        private_dir(&checks_dir)?;
        let receipt = CheckReceipt {
            release: self.release_id.clone(),
            reference,
        };
        let bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode check receipt").with_source(e)
        })?;
        atomic_write(&checks_dir.join(&self.release_id), &bytes)?;

        Ok(Transaction {
            release_id: self.release_id,
            previous_id: self.previous_id,
            validated: self.validated,
            ledger: self.ledger,
            checks: self.checks,
            _state: PhantomData,
        })
    }
}

impl Transaction<Checked> {
    pub fn apply(
        mut self,
        store: &ReleaseStore,
        systemd: &dyn SystemdPort,
        contributors: &[Arc<dyn LifecycleContributor>],
    ) -> Result<Transaction<Applied>, DomainError> {
        let receipt_path = store.state_dir.join("checks").join(&self.release_id);
        check_private(&receipt_path, false)?;

        let journal_path = store.state_dir.join("transaction.json");
        let journal = TransactionJournal {
            release: self.release_id.clone(),
            previous: self.previous_id.clone(),
            phase: "applying".into(),
        };
        let jbytes = serde_json::to_vec_pretty(&journal).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode transaction.json").with_source(e)
        })?;
        atomic_write(&journal_path, &jbytes)?;

        let prev_for_undo = self.previous_id.clone();
        let store_clone = store.clone();
        self.ledger.push("restore-current-pointer", move || {
            store_clone.set_pointer("current", prev_for_undo.as_deref())
        });

        if let Err(err) = systemd.daemon_reload() {
            let _ = self.ledger.rollback();
            return Err(err);
        }

        let mut health_checks = Vec::new();
        for contributor in contributors {
            match contributor.post_apply_health(self.validated.config()) {
                Ok(mut list) => health_checks.append(&mut list),
                Err(err) => {
                    self.ledger.rollback()?;
                    return Err(err);
                }
            }
        }
        if let Some(failed) = health_checks.iter().find(|h| !h.ok) {
            self.ledger.rollback()?;
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "health check failed for {}: {}",
                    failed.component, failed.summary
                ),
            ));
        }

        Ok(Transaction {
            release_id: self.release_id,
            previous_id: self.previous_id,
            validated: self.validated,
            ledger: self.ledger,
            checks: health_checks,
            _state: PhantomData,
        })
    }
}

impl Transaction<Applied> {
    pub fn commit(mut self, store: &ReleaseStore) -> Result<Transaction<Committed>, DomainError> {
        if let Some(prev) = &self.previous_id {
            store.set_pointer("previous", Some(prev))?;
        }
        store.set_pointer("current", Some(&self.release_id))?;
        let success_dir = store.state_dir.join("success");
        private_dir(&success_dir)?;
        atomic_write(&success_dir.join(&self.release_id), b"ok\n")?;
        let journal_path = store.state_dir.join("transaction.json");
        if journal_path.exists() {
            std::fs::remove_file(&journal_path)
                .map_err(|e| DomainError::io("clear transaction.json", e))?;
        }
        self.ledger.commit();
        Ok(Transaction {
            release_id: self.release_id,
            previous_id: self.previous_id,
            validated: self.validated,
            ledger: self.ledger,
            checks: self.checks,
            _state: PhantomData,
        })
    }
}

impl Transaction<Committed> {
    pub fn release_id(&self) -> &str {
        &self.release_id
    }

    pub fn checks(&self) -> &[HealthCheck] {
        &self.checks
    }
}

pub fn run_renew_hooks(
    config: &nodectl_contracts::Config,
    hooks: &[Arc<dyn RenewHookContributor>],
) -> Result<(), DomainError> {
    for hook in hooks {
        hook.on_certificate_renewed(config)?;
    }
    Ok(())
}
