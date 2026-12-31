use crate::{
    config::{Config, ValidatedConfig},
    policy::SafetyPolicy,
};
use nodectl_kernel::DomainError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};
use utoipa::ToSchema;

/// Static architectural metadata declared by every autonomous `DomainModule`.
///
/// Serves as the single source of truth for topological boot order (`depends_on`),
/// single-writer state path ownership (`owned_state_paths`), managed systemd service
/// allowlists (`managed_systemd_units`), and live architecture diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainDescriptor {
    pub id: &'static str,
    pub depends_on: &'static [&'static str],
    pub owned_state_paths: &'static [&'static str],
    pub managed_systemd_units: &'static [&'static str],
    pub config_sections: &'static [&'static str],
}

/// Owned serializable snapshot of `DomainDescriptor` for live runtime & OpenAPI diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DomainDescriptorSnapshot {
    pub id: String,
    pub depends_on: Vec<String>,
    pub owned_state_paths: Vec<String>,
    pub managed_systemd_units: Vec<String>,
    pub config_sections: Vec<String>,
    pub http_routes: Vec<String>,
}

impl DomainDescriptor {
    pub fn snapshot(&self, http_routes: Vec<String>) -> DomainDescriptorSnapshot {
        DomainDescriptorSnapshot {
            id: self.id.to_owned(),
            depends_on: self.depends_on.iter().map(|s| (*s).to_owned()).collect(),
            owned_state_paths: self
                .owned_state_paths
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            managed_systemd_units: self
                .managed_systemd_units
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            config_sections: self
                .config_sections
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            http_routes,
        }
    }
}

/// Unified Rust-native microkernel module SPI implemented by every domain/integration unit.
///
/// Registering a `DomainModule` in `nodectl-assemble` automatically collects all of its
/// render, lifecycle, health, downgrade-floor, renew-hook, and runtime-adapter capabilities
/// so no hook can ever be forgotten or left unwired.
pub trait DomainModule: Send + Sync {
    fn descriptor(&self) -> DomainDescriptor;

    fn render(&self) -> Option<Arc<dyn RenderContributor>> {
        None
    }

    fn lifecycle(&self) -> Option<Arc<dyn LifecycleContributor>> {
        None
    }

    fn health(&self) -> Option<Arc<dyn HealthContributor>> {
        None
    }

    fn downgrade_floor(&self) -> Option<Arc<dyn DowngradeFloorContributor>> {
        None
    }

    fn renew_hook(&self) -> Option<Arc<dyn RenewHookContributor>> {
        None
    }

    fn runtime_adapters(&self) -> Vec<Arc<dyn RuntimeAdapter>> {
        Vec::new()
    }
}

/// Context passed to every `RenderContributor` during deterministic snapshot synthesis.
pub struct RenderContext<'a> {
    pub validated: &'a ValidatedConfig,
    pub template_version: &'a str,
}

#[derive(Default, Debug, Clone)]
pub struct NginxFragments {
    pub http_limits: Vec<String>,
    pub share_route: Option<String>,
    pub server_locations: Vec<String>,
    pub transport_routes: Vec<String>,
    pub extra_servers: Vec<String>,
    /// Server-block templates rendered by `nodectl-render` with full template variables
    /// (`DOMAIN_LISTEN`, `DOMAIN_CERT`, `ALT_SVC`, `TRANSPORT_ROUTES`, etc.).
    pub extra_server_templates: Vec<String>,
    /// Hostnames excluded from the primary server block's `DOMAINS` list (e.g. when a
    /// companion domain mounts a dedicated virtual host for `reality_domain`).
    pub exclude_primary_domains: Vec<String>,
    /// Force query-free `node_safe` access logging and `error_log /dev/null;` so signed
    /// download URLs never leak into Nginx logs.
    pub force_safe_log_format: bool,
    pub xray_unit_deps: Vec<String>,
    pub xray_unit_env: Vec<String>,
}

/// Extension SPI implemented by autonomous domain crates that contribute Nginx, Xray, or release files.
pub trait RenderContributor: Send + Sync {
    fn id(&self) -> &'static str;

    fn contribute_nginx(
        &self,
        _ctx: &RenderContext<'_>,
        _out: &mut NginxFragments,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    fn contribute_xray(
        &self,
        _ctx: &RenderContext<'_>,
        _xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    fn contribute_files(
        &self,
        _ctx: &RenderContext<'_>,
        _files: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthCheck {
    pub component: String,
    pub ok: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

impl HealthCheck {
    pub fn new(component: impl Into<String>, ok: bool, summary: impl Into<String>) -> Self {
        Self {
            component: component.into(),
            ok,
            summary: summary.into(),
            check_id: None,
            params: BTreeMap::new(),
        }
    }

    pub fn with_check_id(mut self, check_id: impl Into<String>) -> Self {
        self.check_id = Some(check_id.into());
        self
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(key.into(), value.into());
        self
    }
}

pub trait HealthContributor: Send + Sync {
    fn id(&self) -> &'static str;
    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError>;
}

pub trait LifecycleContributor: Send + Sync {
    fn id(&self) -> &'static str;
    fn preflight(&self, _config: &Config) -> Result<(), DomainError> {
        Ok(())
    }
    fn post_apply_health(&self, _config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        Ok(Vec::new())
    }
}

/// Extension SPI letting each domain declare its own minimum compatible downgrade version.
pub trait DowngradeFloorContributor: Send + Sync {
    fn id(&self) -> &'static str;
    fn minimum_version(
        &self,
        state_dir: &std::path::Path,
    ) -> Result<Option<(u32, u32, u32)>, DomainError>;
    fn reason(&self) -> &'static str {
        "persisted domain state requires a newer minimum nodectl version"
    }
}

/// Extension SPI letting `dom-admin` hook into `nodectl renew-hook` without cyclic `host -> admin_install`.
pub trait RenewHookContributor: Send + Sync {
    fn id(&self) -> &'static str;
    fn on_certificate_renewed(&self, config: &Config) -> Result<(), DomainError>;
}

/// Extension SPI for optional patched proxy runtimes (`sing-box`, `mtg-multi`, `xray-amneziawg`, `xray-masque`).
pub trait RuntimeAdapter: Send + Sync {
    fn name(&self) -> &'static str;
    fn is_active(&self, config: &Config) -> bool;
    fn verify_binary(&self) -> Result<(), DomainError>;
}

fn default_true() -> bool {
    true
}

/// Operator inputs supplied when materializing a preset into a concrete `Config`.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PresetSeed {
    pub domain: String,
    pub reality_domain: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    #[serde(default)]
    pub enable_warp: bool,
    #[serde(default)]
    pub enable_cn_warp: bool,
    #[serde(default)]
    pub enable_web_services: bool,
    #[serde(default = "default_true")]
    pub enable_distribution: bool,
    #[serde(default)]
    pub enable_shared_console: bool,
    #[serde(default)]
    pub enable_vless_encryption: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PresetDescriptor {
    pub id: String,
    pub display_name: String,
    pub summary: String,
    pub default_active: bool,
    pub policy: SafetyPolicy,
    pub wizard_defaults: WizardDefaults,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct WizardDefaults {
    pub primary_prefix: String,
    pub reality_prefix: String,
    pub http_port: u16,
    pub https_port: u16,
    pub reality_port: u16,
    pub xhttp_weight: u32,
    pub ws_weight: u32,
    pub reality_weight: u32,
    #[serde(default)]
    pub enable_warp: bool,
    #[serde(default)]
    pub enable_cn_warp: bool,
    #[serde(default)]
    pub enable_web_services: bool,
    #[serde(default = "default_true")]
    pub enable_distribution: bool,
    #[serde(default = "default_true")]
    pub enable_vless_encryption: bool,
    #[serde(default = "default_true")]
    pub enable_shared_console: bool,
}

/// First-class deployment preset provider (`nodectl-preset-dmit` implements this cleanly outside the kernel).
pub trait PresetProvider: Send + Sync {
    fn descriptor(&self) -> PresetDescriptor;
    fn wizard_defaults(&self) -> WizardDefaults;
    fn default_safety_policy(&self) -> SafetyPolicy;
    fn materialize(&self, seed: &PresetSeed) -> Config;
}
