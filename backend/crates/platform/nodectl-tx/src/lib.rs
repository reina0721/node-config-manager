#![forbid(unsafe_code)]

//! Quadrant 2 pure typestate transaction lifecycle engine.
//!
//! Zero HTTP/Axum dependencies: drives `Transaction<Prepared -> Checked -> Applied -> Committed>`,
//! automatic pre-apply `BackupStore` snapshots, all-unit systemd activation/rollback,
//! `recover_interrupted`, and `run_renew_hooks`.

pub mod transaction;

pub use transaction::{
    Applied, ApplyHooks, ArtifactImpactPlan, Checked, Committed, ImpactAction, Prepared,
    RecoveryReport, ReferenceClient, Transaction, collect_release_artifacts,
    compute_artifact_impact_plan, discover_release_units, is_bootstrap_admin_holding_443,
    optional_unit_missing_reason, reconcile_host_to_release, recover_interrupted, run_renew_hooks,
    topo_sort_units,
};
