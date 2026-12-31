use nodectl_contracts::{
    FieldDiff,
    api_dto::TlsCertInfo,
    edge::{EdgeConfig, EdgeEdit, Effective443RouteMap, RouteConflict},
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NginxCertificatesSummary {
    pub domain_cert_dir: String,
    pub domain_cert_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_cert_info: Option<TlsCertInfo>,
    pub ip_cert_dir: String,
    pub ip_cert_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_cert_info: Option<TlsCertInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NginxOverviewResponse {
    pub revision: String,
    pub template_version: String,
    pub http_port: u16,
    pub https_port: u16,
    pub http2: bool,
    pub http3: bool,
    pub alt_svc_max_age: u32,
    pub shared_console: bool,
    pub distribution_enabled: bool,
    pub web_services_enabled: bool,
    pub nginx_service_active: bool,
    pub domain: String,
    pub reality_domain: String,
    pub aliases: Vec<String>,
    pub edge: EdgeConfig,
    pub route_map: Effective443RouteMap,
    pub certificates: NginxCertificatesSummary,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NginxSitesCommitRequest {
    #[serde(default)]
    pub base_revision: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    /// Between 1 and 32 atomic edits applied sequentially against the materialized `EdgeConfig`.
    pub edits: Vec<EdgeEdit>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NginxSitesCommitResponse {
    pub dry_run: bool,
    pub revision: String,
    pub edge: EdgeConfig,
    pub route_map: Effective443RouteMap,
    pub changes: Vec<FieldDiff>,
    pub diff: String,
    pub impact_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, IntoParams, ToSchema)]
pub struct NginxRenderedQuery {
    #[serde(default)]
    pub site_id: Option<Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NginxRenderedResponse {
    pub release: String,
    pub template_version: String,
    pub nginx_conf: String,
    pub line_count: usize,
    pub sha256: String,
    pub redacted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NginxTestRequest {
    /// Optional candidate `EdgeConfig` to test before committing; `None` tests the active persisted config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_edge: Option<EdgeConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NginxTestResponse {
    pub ok: bool,
    /// `"active"` or `"draft"`.
    pub source: String,
    pub skipped: bool,
    pub nginx_binary: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub summary: String,
    pub stdout: String,
    pub stderr: String,
    pub conflicts: Vec<RouteConflict>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NginxReloadResponse {
    pub ok: bool,
    pub skipped: bool,
    pub preflight_ok: bool,
    pub reloaded: bool,
    pub duration_ms: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
}
