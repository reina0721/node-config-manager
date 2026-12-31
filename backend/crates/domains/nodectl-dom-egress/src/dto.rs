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

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EgressProbeTarget {
    /// `"direct"` | `"warp"` | `"cn-warp"`
    Builtin { tag: String },
    /// Custom upstream UUID in `config.management.upstreams`
    Upstream { id: Uuid },
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressProbeRequest {
    pub target: EgressProbeTarget,
    /// Optional probe host for built-in targets (allowlisted: `"1.1.1.1"`, `"www.gstatic.com"`, `"cp.cloudflare.com"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_host: Option<String>,
    /// Optional probe port for built-in targets (`80` or `443`, default `443`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct EgressProbeResponse {
    pub target_label: String,
    pub protocol: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub probed_at: u64,
}
