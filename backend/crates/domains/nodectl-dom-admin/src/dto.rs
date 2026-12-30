use nodectl_contracts::{
    DomainDescriptorSnapshot,
    ports::{
        DiagnosticLogReport, DiagnosticProbeKind, DiagnosticProbeResult, DiagnosticSuiteReport,
        ReleaseSummary, UpdateCheckReport,
    },
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub type DiagnosticLogResponse = DiagnosticLogReport;
pub type DiagnosticProbeResultDto = DiagnosticProbeResult;
pub type DiagnosticSuiteResponse = DiagnosticSuiteReport;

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

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DiagnosticRunRequest {
    pub probe: DiagnosticProbeKind,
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
}
