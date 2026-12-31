//! Quadrant 1 host system abstraction for `nodectl`.
//!
//! Isolates all OS subprocess execution, `libc` syscalls, `systemd` calls,
//! `/proc` telemetry, pinned artifact verification, and public static asset publishing
//! cleanly below `platform/*` and `domains/*`.

pub mod archive;
pub mod artifacts;
pub mod cn_route;
pub mod diagnostics;
pub mod exec;
pub mod http_client;
pub mod network;
pub mod provision;
#[cfg(feature = "pre-release-rescue")]
pub mod rescue;
pub mod self_update;
pub mod static_pub;
pub mod systemd;
pub mod telemetry;
pub mod web_provision;
pub mod xray_stats;

pub use diagnostics::HostDiagnosticsRunner;
pub use exec::{HostProcessRunner, LeaseGuard, linux_root, trusted_binary};
pub use network::HostNetworkDetector;
pub use provision::HostProvisioner;
pub use self_update::HostSelfUpdater;
pub use systemd::HostSystemd;
pub use telemetry::HostMeter;
pub use xray_stats::HostTrafficMeter;
