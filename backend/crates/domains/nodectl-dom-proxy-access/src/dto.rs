use nodectl_contracts::ports::{ClientResetCycle, ProxyAuthMode};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccountSummary {
    pub id: Uuid,
    pub username: String,
    #[serde(default)]
    pub auth_mode: ProxyAuthMode,
    pub uuid: Uuid,
    pub password: String,
    pub sub_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_ip: Option<u32>,
    #[serde(default)]
    pub start_after_first_use: bool,
    #[serde(default)]
    pub reset_cycle: ClientResetCycle,
    pub disabled: bool,
    pub device_limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub used_up_bytes: u64,
    #[serde(default)]
    pub used_down_bytes: u64,
    #[serde(default)]
    pub online_devices: u32,
    #[serde(default)]
    pub effective_status: String,
    #[serde(default)]
    pub inbounds: Vec<Uuid>,
    #[serde(default)]
    pub groups: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_links: Vec<String>,
    pub device_count: usize,
    pub active_sessions: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyDeviceSummary {
    pub id: Uuid,
    pub account_id: Uuid,
    pub label: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_expires_at: Option<u64>,
    #[serde(default)]
    pub used_up_bytes: u64,
    #[serde(default)]
    pub used_down_bytes: u64,
    #[serde(default)]
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_active_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessData {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub accounts: Vec<ProxyAccountSummary>,
    pub devices: Vec<ProxyDeviceSummary>,
    pub active_session_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessResponse {
    pub data: ProxyAccessData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BatchAccountInput {
    pub username: String,
    #[serde(default)]
    pub auth_mode: ProxyAuthMode,
    #[serde(default = "default_device_limit")]
    pub device_limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_ip: Option<u32>,
    #[serde(default)]
    pub start_after_first_use: bool,
    #[serde(default)]
    pub reset_cycle: ClientResetCycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub inbounds: Vec<Uuid>,
    #[serde(default)]
    pub groups: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_links: Vec<String>,
}

fn default_device_limit() -> u32 {
    2
}

/// Strongly-typed action request for `POST /proxy-access`.
/// Backward-compatible with flat `{ action, payload }` callers as well as typed fields.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessActionRequest {
    pub action: String,
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessActionResult {
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_count: Option<usize>,
    pub state: ProxyAccessData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessActionResponse {
    pub data: ProxyAccessActionResult,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessExportData {
    pub subscription_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
    pub accounts: Vec<BatchAccountInput>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ProxyAccessExportResponse {
    pub data: ProxyAccessExportData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DeviceLinksData {
    pub id: Uuid,
    pub account_id: Uuid,
    pub label: String,
    #[serde(default)]
    pub auth_mode: ProxyAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_id: Option<String>,
    pub url: String,
    #[serde(default)]
    pub base64_url: String,
    pub mihomo_url: String,
    pub mihomo_weighted_url: String,
    #[serde(default)]
    pub singbox_url: String,
    pub xray_url: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DeviceLinksResponse {
    pub data: DeviceLinksData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DeviceProfileData {
    pub device_id: Uuid,
    pub format: String,
    pub filename: String,
    pub content_type: String,
    pub content: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct DeviceProfileResponse {
    pub data: DeviceProfileData,
}
