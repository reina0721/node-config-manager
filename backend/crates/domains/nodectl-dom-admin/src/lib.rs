#![forbid(unsafe_code)]

//! Quadrant 3 autonomous system-shell & operations domain.
//!
//! Owns session lifecycle, overview health aggregation, service/job/audit/version views,
//! and live microkernel architecture diagnostics. All other business domains (`deploy`,
//! `fleet`, `proxy-access`, `share`, `catalogue`, `egress`) own and mount their own routes
//! independently via `nodectl_http::DomainHttpContributor`.

pub mod dto;
pub mod http;

pub use dto::ArchitectureDiagnosticsResponse;
pub use http::{AdminShellApiDoc, AdminShellHttpContributor};

use nodectl_contracts::{DomainDescriptor, DomainModule};

#[derive(Clone, Copy, Debug, Default)]
pub struct AdminShellDomain;

impl AdminShellDomain {
    pub const fn new() -> Self {
        Self
    }
}

impl DomainModule for AdminShellDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.admin",
            depends_on: &["sys.store"],
            owned_state_paths: &[
                "admin/account.json",
                "admin/credential.json",
                "admin/setup-claim.json",
                "admin/jobs.json",
                "admin/audit.log",
                "admin/version-switch.json",
                "admin/update-stage",
            ],
            managed_systemd_units: &["nodectl-admin"],
            config_sections: &[],
        }
    }
}
