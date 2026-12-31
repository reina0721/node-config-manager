use nodectl_contracts::{
    DomainDescriptorSnapshot,
    auth::SessionInfo,
    ports::{
        DiagnosticBundleReport, DiagnosticLogEvent, DiagnosticLogReport, DiagnosticProbeKind,
        DiagnosticProbeResult, DiagnosticSuiteReport, ReleaseSummary, SafeAdminAction,
        SafeAdminActionResult, UpdateCheckReport,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;

pub type DiagnosticLogResponse = DiagnosticLogReport;
pub type DiagnosticProbeResultDto = DiagnosticProbeResult;
pub type DiagnosticSuiteResponse = DiagnosticSuiteReport;
pub type DiagnosticBundleResponse = DiagnosticBundleReport;
pub type DiagnosticLogEventDto = DiagnosticLogEvent;
pub type SafeAdminActionResultDto = SafeAdminActionResult;

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ServiceLogsQuery {
    #[serde(default)]
    pub lines: Option<usize>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DiagnosticLogsQuery {
    pub source: String,
    #[serde(default)]
    pub lines: Option<usize>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DiagnosticLogsStreamQuery {
    pub source: String,
    #[serde(default)]
    pub lines: Option<usize>,
    #[serde(default)]
    pub once: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DiagnosticBundleQuery {
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DiagnosticRunRequest {
    pub probe: DiagnosticProbeKind,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DiagnosticActionRequest {
    pub action: SafeAdminAction,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ArchitectureDiagnosticsResponse {
    pub version: String,
    pub host_state: String,
    pub topo_order: Vec<String>,
    pub managed_systemd_units: Vec<String>,
    pub modules: Vec<DomainDescriptorSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ReleaseSummaryDto {
    pub tag: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub url: String,
}

impl From<ReleaseSummary> for ReleaseSummaryDto {
    fn from(value: ReleaseSummary) -> Self {
        Self {
            tag: value.tag,
            version: value.version,
            published_at: value.published_at,
            notes: value.notes,
            url: value.url,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct UpdateCheckResponse {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub checked_at: u64,
    pub source: String,
    pub release_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub recent_releases: Vec<ReleaseSummaryDto>,
}

impl From<UpdateCheckReport> for UpdateCheckResponse {
    fn from(value: UpdateCheckReport) -> Self {
        Self {
            current_version: value.current_version,
            latest_version: value.latest_version,
            latest_tag: value.latest_tag,
            update_available: value.update_available,
            checked_at: value.checked_at,
            source: value.source,
            release_url: value.release_url,
            published_at: value.published_at,
            notes: value.notes,
            recent_releases: value.recent_releases.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UpdateCheckQuery {
    #[serde(default)]
    pub force: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct SelfUpdateRequest {
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub force_downgrade_confirmed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SelfUpdateResultDto {
    pub outcome: String,
    pub ok: bool,
    pub rolled_back: bool,
    pub doctor_ok: bool,
    pub from_version: String,
    pub to_version: String,
    pub target_tag: String,
    pub finished_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SelfUpdateLastResultResponse {
    pub has_result: bool,
    #[serde(default)]
    pub result: Option<SelfUpdateResultDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TelemetryHistorySample {
    pub ts_unix: u64,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub swap_pct: f64,
    pub disk_pct: f64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub tcp_conns: u64,
    pub udp_conns: u64,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TelemetryHistoryQuery {
    #[serde(default)]
    pub range: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TelemetryHistoryResponse {
    pub interval_secs: u64,
    pub samples: Vec<TelemetryHistorySample>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TrafficCounterDto {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DeviceTrafficCounterDto {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_active_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TrafficStatsResponse {
    pub inbounds: BTreeMap<String, TrafficCounterDto>,
    pub outbounds: BTreeMap<String, TrafficCounterDto>,
    pub devices: BTreeMap<String, DeviceTrafficCounterDto>,
    pub online_devices: u32,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub reset_period: String,
    pub last_reset_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct TrafficStatsResetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_devices: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub otpauth_uri: String,
    pub qr_svg: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TotpEnableRequest {
    pub code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TotpEnableResponse {
    pub enabled: bool,
    pub recovery_codes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct TotpDisableResponse {
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub ok: bool,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SessionsListResponse {
    pub sessions: Vec<SessionInfo>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_prefix: Option<String>,
    #[serde(default)]
    pub all_other: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionResponse {
    pub revoked: usize,
}
