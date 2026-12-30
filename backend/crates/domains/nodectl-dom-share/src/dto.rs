use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareStatusData {
    pub enabled_in_config: bool,
    pub configured: bool,
    pub revoked: bool,
    pub endpoint_url: String,
    pub socket_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareStatusResponse {
    pub data: ShareStatusData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareRotateData {
    pub token: String,
    pub endpoint_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareRotateResponse {
    pub data: ShareRotateData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareRevokeData {
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareRevokeResponse {
    pub data: ShareRevokeData,
}
