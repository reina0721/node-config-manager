use nodectl_contracts::{
    FieldDiff,
    catalogue::{
        Catalogue, CatalogueEdit, Host, HostSecurity, Listener, Protocol, ProtocolCapabilityEntry,
        Security, Transport,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CataloguePreviewRequest {
    #[serde(default)]
    pub base: Option<String>,
    #[serde(flatten)]
    pub edit: CatalogueEdit,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientExportData {
    pub format: String,
    pub filename: String,
    pub content_type: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientExportResponse {
    pub data: ClientExportData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CopyClosurePreviewSummary {
    pub resolved_inbounds: Vec<Uuid>,
    pub diff: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BuiltinInboundView {
    /// `"xhttp"` | `"ws"` | `"reality"`
    pub id: String,
    pub remark: String,
    pub protocol: Protocol,
    pub transport: Transport,
    pub security: Security,
    pub listener: Listener,
    pub port: u16,
    pub path: String,
    pub sni: String,
    pub weight_percent: u32,
    pub vless_encryption: bool,
    pub xhttp_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    pub sniffing: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BuiltinOutboundView {
    /// `"direct"` | `"block"` | `"warp"` | `"cn-warp"`
    pub tag: String,
    pub kind: String,
    pub enabled: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SwrrSlotShare {
    pub name: String,
    pub slots: usize,
    pub period: usize,
    pub share_bps: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CatalogueOverviewResponse {
    pub revision: String,
    pub domain: String,
    pub reality_domain: String,
    pub ipv4: String,
    pub ipv6: String,
    pub http3_enabled: bool,
    pub vless_encrypted: bool,
    /// True when `management.hosts` is empty and exports synthesize implicit Hosts from `clients.*`.
    pub using_implicit_hosts: bool,
    pub builtin_inbounds: Vec<BuiltinInboundView>,
    pub implicit_hosts: Vec<Host>,
    #[serde(serialize_with = "serialize_catalogue_full")]
    pub catalogue: Catalogue,
    /// Upstream UUIDs that currently have an encrypted credential stored in `secrets.json` (never exposes secret values).
    pub configured_upstream_credentials: Vec<Uuid>,
    pub builtin_outbounds: Vec<BuiltinOutboundView>,
    pub swrr_schedule: Vec<SwrrSlotShare>,
}

fn serialize_catalogue_full<S>(cat: &Catalogue, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;
    let mut state = serializer.serialize_struct("Catalogue", 7)?;
    state.serialize_field("inbounds", &cat.inbounds)?;
    state.serialize_field("hosts", &cat.hosts)?;
    state.serialize_field("groups", &cat.groups)?;
    state.serialize_field("upstreams", &cat.upstreams)?;
    state.serialize_field("rules", &cat.rules)?;
    state.serialize_field("sub_sort_mode", &cat.sub_sort_mode)?;
    state.serialize_field("materialized_builtins", &cat.materialized_builtins)?;
    state.end()
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct InboundStackCapability {
    pub protocol: Protocol,
    pub transport: Transport,
    pub security: Security,
    pub listener: Listener,
    pub runtime: String,
    pub formats: Vec<String>,
    pub allowed_host_securities: Vec<HostSecurity>,
    pub supports_share_uri: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CatalogueCapabilitiesResponse {
    pub combinations: Vec<InboundStackCapability>,
    pub protocols: Vec<ProtocolCapabilityEntry>,
    pub fingerprints: Vec<String>,
    pub reality_fingerprints: Vec<String>,
    pub alpns: Vec<String>,
    pub uri_schemes: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct SeedDefaultHostsRequest {
    #[serde(default)]
    pub base_revision: Option<String>,
    /// When `true`, resets deterministic seeded Host entries to current `Config` defaults while preserving custom Hosts.
    #[serde(default)]
    pub overwrite: bool,
    /// When `true`, executes full transactional commit immediately; when `false`, returns preview + materialized Hosts without mutating disk.
    #[serde(default)]
    pub commit: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SeedDefaultHostsResponse {
    pub already_seeded: bool,
    pub created_ids: Vec<Uuid>,
    pub updated_ids: Vec<Uuid>,
    pub skipped_ids: Vec<Uuid>,
    pub hosts: BTreeMap<Uuid, Host>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    pub revision: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct ShareLinksRequest {
    /// Optional filter of Host UUIDs; empty means all enabled Hosts (or implicit default Hosts when `management.hosts` is empty).
    #[serde(default)]
    pub host_ids: Vec<Uuid>,
    /// Optional filter of Inbound targets (`"xhttp"`, `"ws"`, `"reality"`, or `<uuid>`); empty means all.
    #[serde(default)]
    pub inbounds: Vec<String>,
    /// Optional filter by Group UUID (resolves union of group's hosts + inbounds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
    /// Optional `proxy-access` device UUID; `None` uses node-level default credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    /// When `true`, renders deterministic SVG QR code per link (max 64 links).
    #[serde(default)]
    pub include_qr: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareLinkItem {
    pub host_id: Option<Uuid>,
    pub inbound: String,
    pub remark: String,
    pub scheme: String,
    pub address: String,
    pub port: u16,
    pub security: Security,
    pub transport: Transport,
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareLinksResponse {
    pub client_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    pub subscription_url: Option<String>,
    /// Base64-encoded newline-joined URI bundle compatible with v2rayN / Shadowrocket subscription import.
    pub bundle_base64: String,
    pub links: Vec<ShareLinkItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CatalogueAppliedResource {
    pub kind: String,
    pub id: Uuid,
    pub deleted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CatalogueCommitRequest {
    #[serde(default)]
    pub base_revision: Option<String>,
    /// Atomic batch of 1..=32 `CatalogueEdit` operations.
    pub edits: Vec<CatalogueEdit>,
    /// When `true`, validates, evaluates policy, and computes impact actions without writing to disk or spawning a job.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub unlock: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CatalogueCommitResponse {
    pub dry_run: bool,
    pub revision: String,
    pub resources: Vec<CatalogueAppliedResource>,
    pub changes: Vec<FieldDiff>,
    pub diff: String,
    /// Machine action tokens: `"noop"` | `"symlink_flip"` | `"reload:<unit>"` | `"restart:<unit>"` | `"stop_orphan:<unit>"`.
    pub impact_actions: Vec<String>,
    /// Background `JobRunner` ID when `dry_run == false` (poll via existing `GET /jobs/{job}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeygenKind {
    X25519,
    VlessEncryption,
    Ss2022Aes128,
    Ss2022Aes256,
    Wireguard,
    ShortId,
    Uuid,
    Mldsa65,
    Ech,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct KeygenRequest {
    pub kind: KeygenKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct KeygenResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_verify: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_server_keys: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_config_list: Option<String>,
}
