use nodectl_contracts::ports::PeerScope;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetLocalNode {
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetGrantSummary {
    pub id: Uuid,
    pub name: String,
    pub scope: PeerScope,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetPeerSummary {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub address: String,
    pub port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetData {
    pub local: FleetLocalNode,
    pub peers: Vec<FleetPeerSummary>,
    #[serde(default)]
    pub grants: Vec<FleetGrantSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetResponse {
    pub data: FleetData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetGrantRequest {
    pub name: String,
    #[serde(default = "default_read_scope")]
    pub scope: PeerScope,
}

fn default_read_scope() -> PeerScope {
    PeerScope::Read
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetGrantCreatedData {
    pub id: Uuid,
    pub name: String,
    pub scope: PeerScope,
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetGrantCreatedResponse {
    pub data: FleetGrantCreatedData,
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
pub struct FleetRegisterData {
    pub id: Uuid,
    pub registered: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetRegisterResponse {
    pub data: FleetRegisterData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetRemoveRequest {
    pub id: Uuid,
    #[serde(default)]
    pub grant: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetRemoveData {
    pub id: Uuid,
    pub removed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetRemoveResponse {
    pub data: FleetRemoveData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetProbeData {
    pub id: Uuid,
    pub reachable: bool,
    pub status: u16,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct FleetProbeResponse {
    pub data: FleetProbeData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PeerOverviewResponse {
    pub version: String,
    pub domain: Option<String>,
    pub current_release: Option<String>,
    pub scope: PeerScope,
}
