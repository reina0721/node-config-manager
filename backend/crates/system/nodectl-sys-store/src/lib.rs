#![forbid(unsafe_code)]

//! Quadrant 1 content-addressed release store, config/secrets persistence, audit log, and backups.
//!
//! Strictly depends only on `nodectl-kernel` and `nodectl-contracts` (never upward on `nodectl-render`).

pub mod audit_log;
pub mod backup_store;
pub mod release_store;

pub use audit_log::{AuditEntry, AuditLog};
pub use backup_store::{BackupSnapshot, BackupStore};
pub use release_store::{
    Manifest, ReleaseStore, canonical_artifact_mode, compute_merkle_tree_digest,
    compute_merkle_tree_digest_from_hashes,
};
