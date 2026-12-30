use nodectl_contracts::egress::Network;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RoutingMatchRequest {
    pub inbound: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub ip: String,
    pub port: u16,
    pub network: Network,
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
pub struct OutboundProbeResult {
    pub id: Uuid,
    pub address: String,
    pub port: u16,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}
