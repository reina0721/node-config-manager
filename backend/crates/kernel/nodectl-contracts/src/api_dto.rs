use crate::{
    catalogue::CatalogueEdit,
    config::Config,
    egress::Network,
    lifecycle::{JobStep, NodePhase, TlsBootstrapMode},
    policy::{FieldDiff, SafetyPolicy},
    spi::{HealthCheck, PresetDescriptor},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiFieldError {
    pub field: String,
    pub code: String,
    pub message: String,
}

/// Standard structured API error envelope.
///
/// `error` carries the stable `ErrorCode::as_str()` value mapped by `console/` i18n;
/// `params` provides structured interpolation tokens; `message` carries an English
/// machine diagnostic summary (never hardcoded Chinese UI prose).
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorResponse {
    pub error: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_errors: Vec<ApiFieldError>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TaskResponse {
    pub job: String,
}

pub use crate::auth::{
    AuthPolicy, DEFAULT_REMEMBER_IDLE_SECS, DEFAULT_REMEMBER_LIFETIME_SECS,
    DEFAULT_SESSION_IDLE_SECS, DEFAULT_SESSION_LIFETIME_SECS, DEFAULT_SUDO_TTL_SECS,
    MAX_SUDO_TTL_SECS, MIN_SUDO_TTL_SECS, SessionInfo, SudoMode,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct LoginRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginResponse {
    pub csrf: String,
    pub expires_in: u64,
    pub idle_timeout: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SessionResponse {
    pub csrf: String,
    pub expires_in: u64,
    pub idle_timeout: u64,
    pub unlocked: bool,
    pub unlock_expires_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_mode: Option<SudoMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_ttl_secs: Option<u64>,
    #[serde(default)]
    pub totp_enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct UnlockRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct UnlockResponse {
    pub unlock: String,
    pub expires_in: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TelemetrySample {
    pub cpu_percent: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub net_rx_bytes_per_sec: u64,
    pub net_tx_bytes_per_sec: u64,
    pub uptime_seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceInfo {
    pub name: String,
    pub active: bool,
    pub active_state: String,
    pub sub_state: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OverviewResponse {
    pub version: String,
    pub preset: String,
    pub deployed_release: Option<String>,
    pub healthy: bool,
    pub telemetry: TelemetrySample,
    pub services: Vec<ServiceInfo>,
    pub checks: Vec<HealthCheck>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigResponse {
    pub revision: String,
    pub preset: String,
    pub policy: SafetyPolicy,
    pub config: Config,
    pub capabilities: Value,
    #[serde(default)]
    pub catalog: Vec<ConfigSectionMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PresetsResponse {
    pub default_preset: String,
    pub presets: Vec<PresetDescriptor>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigPreviewRequest {
    pub config: Config,
    #[serde(default)]
    pub unlock: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigPreviewResponse {
    pub plan: String,
    pub revision: String,
    pub changes: Vec<FieldDiff>,
    pub diff: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CataloguePreviewRequest {
    #[serde(default)]
    pub base: Option<String>,
    #[serde(flatten)]
    pub edit: CatalogueEdit,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigCheckRequest {
    pub plan: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigApplyRequest {
    pub plan: String,
    pub confirm: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RoutingMatchRequest {
    pub inbound: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub ip: String,
    pub port: u16,
    pub network: Network,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub user: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RoutingMatchResponse {
    pub matched_rule: Option<Uuid>,
    pub rule_name: Option<String>,
    pub outbound: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OutboundTestRequest {
    pub id: Uuid,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct JobStatusResponse {
    pub id: String,
    pub kind: String,
    pub started: u64,
    pub finished: Option<u64>,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub message: Option<String>,
    pub result: Option<Value>,
    #[serde(default)]
    pub steps: Vec<JobStep>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetGrantRequest {
    pub name: String,
    pub scope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetRegisterRequest {
    pub name: String,
    pub hostname: String,
    pub address: String,
    pub port: u16,
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetRemoveRequest {
    pub id: Uuid,
    pub grant: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetCopyResourceRef {
    pub kind: String,
    pub id: Uuid,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetCopyPreviewRequest {
    pub source: String,
    pub target: String,
    pub source_base: String,
    pub target_base: String,
    pub request: Uuid,
    pub resources: Vec<FleetCopyResourceRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OperationsRequest {
    pub operation: String,
    pub confirm: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BackupPreviewRequest {
    pub snapshot: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CredentialsRequest {
    pub action: String,
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessActionRequest {
    pub action: String,
    #[serde(default)]
    pub id: Option<Uuid>,
    #[serde(default)]
    pub request: Option<Uuid>,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PanelStatusResponse {
    pub administrator_configured: bool,
    pub session_lifetime: u64,
    pub session_idle_timeout: u64,
    pub subscription_enabled: bool,
    pub subscription_access: Value,
    pub browser_access: bool,
    pub browser_ttl: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default)]
    pub auth_policy: AuthPolicy,
    #[serde(default)]
    pub active_sessions: usize,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default)]
    pub totp_recovery_remaining: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct XraySnapshotResponse {
    pub release: String,
    pub configuration: Value,
    pub encrypted: bool,
    pub browser_access: bool,
    pub managed_routing: bool,
    #[serde(default)]
    pub redacted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct GenericPayloadResponse {
    pub data: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SetupClaimRequest {
    pub claim: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SetupStatusResponse {
    pub phase: NodePhase,
    pub configured: bool,
    pub current_domain: Option<String>,
    pub current_release: Option<String>,
    pub default_preset: String,
    pub presets: Vec<PresetDescriptor>,
    pub detected_ipv4: Vec<String>,
    pub detected_ipv6: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct SetupInitRequest {
    pub domain: String,
    #[serde(default)]
    pub admin_username: Option<String>,
    #[serde(default)]
    pub admin_password: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub reality_domain: Option<String>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub cloudflare_token: Option<String>,
    #[serde(default)]
    pub acme_email: Option<String>,
    #[serde(default)]
    pub tls_mode: TlsBootstrapMode,
    #[serde(default)]
    pub enable_warp: Option<bool>,
    #[serde(default)]
    pub enable_cn_warp: Option<bool>,
    #[serde(default)]
    pub enable_web_services: Option<bool>,
    #[serde(default)]
    pub enable_vless_encryption: Option<bool>,
    #[serde(default)]
    pub enable_distribution: Option<bool>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub https_port: Option<u16>,
    #[serde(default)]
    pub reality_port: Option<u16>,
    #[serde(default)]
    pub execute: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SetupInitResponse {
    pub preset: String,
    pub digest: String,
    pub executed: bool,
    pub release_id: Option<String>,
    pub config: Config,
    pub dns_token_saved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_url: Option<String>,
    #[serde(default)]
    pub cutover_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ChangePasswordRequest {
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    pub new_password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DnsUpdateRequest {
    #[serde(default)]
    pub cloudflare_token: Option<String>,
    #[serde(default)]
    pub acme_email: Option<String>,
    #[serde(default)]
    pub provision: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct DnsVerifyRequest {
    #[serde(default)]
    pub cloudflare_token: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub reality_domain: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsDomainZoneCheck {
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    pub accessible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub current_a_records: Vec<String>,
    #[serde(default)]
    pub current_aaaa_records: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsVerifyResponse {
    pub valid: bool,
    pub token_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<String>,
    #[serde(default)]
    pub domains: Vec<DnsDomainZoneCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TlsCertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    #[serde(default)]
    pub sans: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsPreflightCheck {
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct DnsProvisionRequest {
    #[serde(default)]
    pub cloudflare_token: Option<String>,
    #[serde(default)]
    pub acme_email: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DnsStatusData {
    pub domain: String,
    pub reality_domain: String,
    pub cloudflare_token_configured: bool,
    pub acme_email_configured: bool,
    pub tls_cert_present: bool,
    #[serde(default)]
    pub acme_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_info: Option<TlsCertInfo>,
    #[serde(default)]
    pub preflight: Vec<DnsPreflightCheck>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DnsStatusResponse {
    pub data: DnsStatusData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DnsUpdateData {
    pub saved: bool,
    pub provisioned: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DnsUpdateResponse {
    pub data: DnsUpdateData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NodeInboundSummary {
    pub tag: String,
    pub protocol: String,
    pub port: u16,
    pub weight: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NodesData {
    pub domain: String,
    pub reality_domain: String,
    pub ipv4: String,
    pub ipv6: String,
    pub inbounds: Vec<NodeInboundSummary>,
    pub export_formats: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NodesResponse {
    pub data: NodesData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NetworkPortsData {
    pub http: u16,
    pub https: u16,
    pub reality: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NetworkData {
    pub ipv4: String,
    pub ipv6: String,
    pub ports: Option<NetworkPortsData>,
    pub warp_enabled: bool,
    pub cn_warp_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct NetworkResponse {
    pub data: NetworkData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct VersionsData {
    pub nodectl: String,
    pub current_release: Option<String>,
    pub previous_release: Option<String>,
    pub components: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct VersionsResponse {
    pub data: VersionsData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OperationsListData {
    pub current_release: Option<String>,
    pub previous_release: Option<String>,
    pub supported_operations: Vec<String>,
    pub jobs: Vec<JobStatusResponse>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OperationsListResponse {
    pub data: OperationsListData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetLocalNode {
    pub id: String,
    pub version: String,
    pub domain: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetData {
    pub local: FleetLocalNode,
    pub peers: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetResponse {
    pub data: FleetData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessData {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub state: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessResponse {
    pub data: ProxyAccessData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigFieldMeta {
    pub path: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub protected: bool,
    pub reload_impact: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigSectionMeta {
    pub id: String,
    pub category: String,
    pub icon: String,
    pub optional_block: bool,
    pub fields: Vec<ConfigFieldMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigRevisionItem {
    pub id: String,
    pub current: bool,
    pub previous: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigRevisionsResponse {
    pub revisions: Vec<ConfigRevisionItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigRollbackRequest {
    pub release: String,
    pub confirm: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct AuditLogEntry {
    pub timestamp: u64,
    pub actor: String,
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct AuditLogsResponse {
    pub entries: Vec<AuditLogEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceLogsResponse {
    pub unit: String,
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CredentialsInventoryItem {
    pub key: String,
    pub kind: String,
    pub configured: bool,
    pub rotatable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CredentialsInventoryResponse {
    pub items: Vec<CredentialsInventoryItem>,
}
