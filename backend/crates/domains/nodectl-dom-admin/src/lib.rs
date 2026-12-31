#![forbid(unsafe_code)]

//! Quadrant 3 autonomous system-shell & operations domain.
//!
//! Owns session lifecycle, overview health aggregation, service/job/audit/version views,
//! and live microkernel architecture diagnostics. All other business domains (`deploy`,
//! `fleet`, `proxy-access`, `share`, `catalogue`, `egress`) own and mount their own routes
//! independently via `nodectl_http::DomainHttpContributor`.

pub mod dto;
pub mod http;
pub mod reconciler;
pub mod telemetry;

pub use dto::{ArchitectureDiagnosticsResponse, TelemetryHistoryResponse, TelemetryHistorySample};
pub use http::{AdminShellApiDoc, AdminShellHttpContributor};

use nodectl_contracts::{DomainDescriptor, DomainModule, DowngradeFloorContributor};
use nodectl_kernel::DomainError;
use std::{
    path::Path,
    sync::{Arc, Mutex, atomic::AtomicBool},
};
use telemetry::TelemetryHistory;

/// Effective downgrade floor tuple: `(min_semver, owner_domain_id, rationale)`.
pub type EffectiveDowngradeFloor = ((u32, u32, u32), &'static str, &'static str);

#[derive(Clone, Default)]
pub struct AdminShellDomain {
    downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
    pub(crate) telemetry_history: Arc<Mutex<TelemetryHistory>>,
    pub(crate) telemetry_started: Arc<AtomicBool>,
    pub(crate) xray_stats_started: Arc<AtomicBool>,
}

impl AdminShellDomain {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_downgrade_floors(
        downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
    ) -> Self {
        Self {
            downgrade_floors,
            telemetry_history: Arc::new(Mutex::new(TelemetryHistory::default())),
            telemetry_started: Arc::new(AtomicBool::new(false)),
            xray_stats_started: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Compute the highest minimum compatible downgrade version across all registered
    /// `DowngradeFloorContributor`s along with its owning domain ID and rationale.
    pub fn effective_downgrade_floor(
        &self,
        state_dir: &Path,
    ) -> Result<EffectiveDowngradeFloor, DomainError> {
        let mut floor = (0u32, 6u32, 5u32);
        let mut owner: &'static str = "dom.admin";
        let mut reason: &'static str = "baseline nodectl state format floor";
        for contributor in &self.downgrade_floors {
            if let Some(candidate) = contributor.minimum_version(state_dir)?
                && candidate > floor
            {
                floor = candidate;
                owner = contributor.id();
                reason = contributor.reason();
            }
        }
        Ok((floor, owner, reason))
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
                "admin/auth-policy.json",
                "admin/sessions.json",
                "admin/setup-claim.json",
                "admin/jobs.json",
                "admin/audit.log",
                "admin/version-switch.json",
                "admin/self-update-result.json",
                "admin/update-stage",
                "admin/telemetry-history.json",
                "admin/traffic-stats.json",
            ],
            managed_systemd_units: &["nodectl-admin"],
            config_sections: &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestFloor {
        id: &'static str,
        min: Option<(u32, u32, u32)>,
        why: &'static str,
    }

    impl DowngradeFloorContributor for TestFloor {
        fn id(&self) -> &'static str {
            self.id
        }
        fn minimum_version(
            &self,
            _state_dir: &Path,
        ) -> Result<Option<(u32, u32, u32)>, DomainError> {
            Ok(self.min)
        }
        fn reason(&self) -> &'static str {
            self.why
        }
    }

    #[test]
    fn effective_downgrade_floor_selects_highest_contributor_version() {
        let dir = std::env::temp_dir().join("nodectl-dom-admin-floor-test");
        let dom = AdminShellDomain::with_downgrade_floors(vec![
            Arc::new(TestFloor {
                id: "dom.proxy_access",
                min: Some((0, 7, 0)),
                why: "proxy-access v2 state",
            }),
            Arc::new(TestFloor {
                id: "dom.fleet",
                min: Some((0, 19, 0)),
                why: "fleet federation grants",
            }),
        ]);
        let (ver, owner, why) = dom.effective_downgrade_floor(&dir).unwrap();
        assert_eq!(ver, (0, 19, 0));
        assert_eq!(owner, "dom.fleet");
        assert_eq!(why, "fleet federation grants");
    }
}
