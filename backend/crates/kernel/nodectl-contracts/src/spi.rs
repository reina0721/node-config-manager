use crate::{
    config::{Config, ValidatedConfig},
    policy::SafetyPolicy,
};
use nodectl_kernel::DomainError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use utoipa::ToSchema;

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
}

/// First-class deployment preset provider (`nodectl-preset-dmit` implements this cleanly outside the kernel).
pub trait PresetProvider: Send + Sync {
    fn descriptor(&self) -> PresetDescriptor;
    fn wizard_defaults(&self) -> WizardDefaults;
    fn default_safety_policy(&self) -> SafetyPolicy;
    fn materialize(&self, seed: &PresetSeed) -> Config;
}
