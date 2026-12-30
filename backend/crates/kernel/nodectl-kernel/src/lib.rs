#![forbid(unsafe_code)]

//! Pure deterministic microkernel primitives for `nodectl`.
//!
//! Zero business semantics, zero HTTP servers, zero systemd/process execution,
//! and zero hardcoded deployment presets.

pub mod digest;
pub mod error;
pub mod fs_atomic;
pub mod graph;
pub mod host;
pub mod lifecycle;
pub mod lock;
pub mod redact;
pub mod rollback;
pub mod versions_lock;

pub use digest::{digest_bytes, digest_file, hmac_sha256};
pub use error::{DomainError, ErrorCode, FieldError, StatusHint};
pub use host::{HostDiagnostics, HostMode, HostUnit, KernelHost, ResourceLedger};
pub use lifecycle::ShutdownCoordinator;
pub use redact::redact_text;
pub use rollback::RollbackLedger;
pub use versions_lock::{VersionsLock, versions_lock};
