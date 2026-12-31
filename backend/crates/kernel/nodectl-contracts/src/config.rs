use crate::{catalogue::Catalogue, edge::EdgeConfig, egress::Credential, policy::SafetyPolicy};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nodectl_kernel::{DomainError, ErrorCode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use utoipa::ToSchema;
use uuid::Uuid;

macro_rules! model {
    ($name:ident { $($(#[$attr:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $($(#[$attr])* pub $field: $ty),* }
    };
}

model!(Config {
    schema_version: u32,
    node: Node,
    ports: Ports,
    transport: Transport,
    tls: Tls,
    website: Website,
    runtime: Runtime,
    clients: Clients,
    warp: Warp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vless: Option<Vless>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    distribution: Option<Distribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cn_warp: Option<CnWarp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_services: Option<WebServices>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    management: Option<Catalogue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_portal: Option<AuthPortal>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    shared_console: bool,
    /// Optional identifier of the preset that initialized this configuration (e.g. `"dmit"`, `"generic"`).
    /// Omitted when `None` to preserve bit-for-bit compatibility with historical v1-v5 snapshot digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preset: Option<String>,
    /// Optional operator-customizable safety policy overriding preset defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<SafetyPolicy>,
    /// Optional declarative Nginx edge virtual hosts & routes (template v8+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edge: Option<EdgeConfig>,
    /// Optional Xray runtime tuning overrides (log level, routing strategy, DNS, stats).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xray: Option<XrayRuntimeConfig>,
});

fn default_true_bool() -> bool {
    true
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum XrayLogLevel {
    Debug,
    Info,
    #[default]
    Warning,
    Error,
    None,
}

impl XrayLogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::None => "none",
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
pub enum XrayDomainStrategy {
    AsIs,
    #[default]
    IPIfNonMatch,
    IPOnDemand,
}

impl XrayDomainStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsIs => "AsIs",
            Self::IPIfNonMatch => "IPIfNonMatch",
            Self::IPOnDemand => "IPOnDemand",
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum XrayDomainMatcher {
    #[default]
    Hybrid,
    Linear,
}

impl XrayDomainMatcher {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::Linear => "linear",
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
pub enum XrayDnsQueryStrategy {
    #[default]
    UseIP,
    UseIPv4,
    UseIPv6,
    UseSystem,
}

impl XrayDnsQueryStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseIP => "UseIP",
            Self::UseIPv4 => "UseIPv4",
            Self::UseIPv6 => "UseIPv6",
            Self::UseSystem => "UseSystem",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum XrayMaskAddress {
    Quarter,
    Half,
    Full,
}

impl XrayMaskAddress {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarter => "quarter",
            Self::Half => "half",
            Self::Full => "full",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayLogConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loglevel: Option<XrayLogLevel>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns_log: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask_address: Option<XrayMaskAddress>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayPolicyConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn_idle: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_only: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downlink_only: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_size: Option<u32>,
    #[serde(default = "default_true_bool")]
    pub stats_inbound_uplink: bool,
    #[serde(default = "default_true_bool")]
    pub stats_inbound_downlink: bool,
    #[serde(default = "default_true_bool")]
    pub stats_outbound_uplink: bool,
    #[serde(default = "default_true_bool")]
    pub stats_outbound_downlink: bool,
}

impl Default for XrayPolicyConfig {
    fn default() -> Self {
        Self {
            handshake: None,
            conn_idle: None,
            uplink_only: None,
            downlink_only: None,
            buffer_size: None,
            stats_inbound_uplink: true,
            stats_inbound_downlink: true,
            stats_outbound_uplink: true,
            stats_outbound_downlink: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct XrayFakeDnsPool {
    pub ip_pool: String,
    pub pool_size: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayFakeDnsConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<XrayFakeDnsPool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayObservatoryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_interval: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable_concurrency: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct XrayDnsServer {
    /// IP (`1.1.1.1`), DoH (`https://1.1.1.1/dns-query`), DoT (`tls://1.1.1.1`), or `"localhost"`.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expect_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub final_query: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unexpected_ips: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayDnsConfig {
    pub enabled: bool,
    #[serde(default)]
    pub query_strategy: XrayDnsQueryStrategy,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_cache: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_fallback: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_fallback_if_match: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<XrayDnsServer>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable_parallel_query: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_system_hosts: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub serve_stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve_expired_ttl: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayRuntimeConfig {
    #[serde(default)]
    pub log_level: XrayLogLevel,
    #[serde(default)]
    pub domain_strategy: XrayDomainStrategy,
    #[serde(default)]
    pub domain_matcher: XrayDomainMatcher,
    #[serde(default = "default_true_bool")]
    pub stats_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<XrayDnsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<XrayLogConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<XrayPolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fakedns: Option<XrayFakeDnsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observatory: Option<XrayObservatoryConfig>,
}

impl Default for XrayRuntimeConfig {
    fn default() -> Self {
        Self {
            log_level: XrayLogLevel::default(),
            domain_strategy: XrayDomainStrategy::default(),
            domain_matcher: XrayDomainMatcher::default(),
            stats_enabled: true,
            dns: None,
            log: None,
            policy: None,
            fakedns: None,
            observatory: None,
        }
    }
}

fn valid_go_duration(s: &str) -> bool {
    let Some(digits) = s
        .strip_suffix("ms")
        .or_else(|| s.strip_suffix('s'))
        .or_else(|| s.strip_suffix('m'))
        .or_else(|| s.strip_suffix('h'))
    else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|v| v > 0)
}

pub fn validate_xray_runtime(c: &Config) -> Result<(), DomainError> {
    let Some(xray) = &c.xray else {
        return Ok(());
    };
    if let Some(log) = &xray.log {
        let log_prefix = format!("{}/", c.runtime.log_root.trim_end_matches('/'));
        for (field, val) in [("access", &log.access), ("error", &log.error)] {
            if let Some(p) = val
                && !p.is_empty()
                && p != "none"
                && !(abs_path(p) && p.starts_with(&log_prefix) && p.ends_with(".log"))
            {
                return Err(DomainError::validation(format!(
                    "xray.log.{field} must be empty, \"none\", or a .log file strictly under runtime.log_root"
                )));
            }
        }
    }
    if let Some(policy) = &xray.policy
        && let Some(buf) = policy.buffer_size
        && buf > 65536
    {
        return Err(DomainError::validation(
            "xray.policy.buffer_size must be <= 65536 KB",
        ));
    }
    if let Some(fakedns) = &xray.fakedns {
        if fakedns.pools.len() > 8 {
            return Err(DomainError::validation(
                "xray.fakedns.pools exceeds maximum of 8",
            ));
        }
        for pool in &fakedns.pools {
            let trimmed = pool.ip_pool.trim();
            let Some((addr, prefix)) = trimmed
                .contains('/')
                .then(|| crate::egress::read_cidr(trimmed))
                .flatten()
            else {
                return Err(DomainError::validation(
                    "xray.fakedns pool ip_pool must be a valid CIDR",
                ));
            };
            let max_pool_size: u64 = match addr {
                IpAddr::V4(_) => (1u64 << (32 - prefix)).min(65535),
                IpAddr::V6(_) => {
                    if prefix >= 112 {
                        (1u64 << (128 - prefix)).min(65535)
                    } else {
                        65535
                    }
                }
            };
            if pool.pool_size == 0 || u64::from(pool.pool_size) > max_pool_size {
                return Err(DomainError::validation(
                    "xray.fakedns pool_size must be in 1..=65535 and within CIDR capacity",
                ));
            }
        }
    }
    if let Some(obs) = &xray.observatory {
        if let Some(url) = &obs.probe_url {
            let trimmed = url.trim();
            if !trimmed.is_empty()
                && (!(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
                    || trimmed.len() > 256
                    || trimmed
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control()))
            {
                return Err(DomainError::validation(
                    "invalid xray.observatory.probe_url",
                ));
            }
        }
        if let Some(iv) = &obs.probe_interval {
            let trimmed = iv.trim();
            if !trimmed.is_empty() && (trimmed.len() > 32 || !valid_go_duration(trimmed)) {
                return Err(DomainError::validation(
                    "invalid xray.observatory.probe_interval",
                ));
            }
        }
    }
    if let Some(dns) = &xray.dns {
        if dns.servers.len() > 32 {
            return Err(DomainError::validation(
                "xray.dns.servers exceeds maximum of 32",
            ));
        }
        if dns.hosts.len() > 128 {
            return Err(DomainError::validation(
                "xray.dns.hosts exceeds maximum of 128",
            ));
        }
        if let Some(tag) = &dns.tag
            && (tag.is_empty()
                || tag.len() > 64
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
        {
            return Err(DomainError::validation("invalid xray.dns.tag"));
        }
        if let Some(client_ip) = &dns.client_ip {
            let trimmed = client_ip.trim();
            if !trimmed.is_empty() && trimmed.parse::<IpAddr>().is_err() {
                return Err(DomainError::validation("invalid xray.dns.client_ip"));
            }
        }
        for srv in &dns.servers {
            let addr = srv.address.trim();
            if addr.is_empty()
                || addr.len() > 256
                || addr.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(DomainError::validation("invalid xray.dns.server address"));
            }
            if srv.port == Some(0) {
                return Err(DomainError::validation(
                    "xray.dns.server port must be nonzero",
                ));
            }
        }
        for (k, v) in &dns.hosts {
            if k.trim().is_empty()
                || k.len() > 256
                || k.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                || v.trim().is_empty()
                || v.len() > 256
                || v.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(DomainError::validation("invalid xray.dns.hosts entry"));
            }
        }
    }
    Ok(())
}

model!(AuthPortal {
    root_domain: String,
    prefix: String,
});

model!(CnWarp {
    enabled: bool,
    interface: String,
    config_file: String,
    routing_table: u32,
    rule_priority: u32,
    socket_mark: u32,
    geodata_dir: String,
});

model!(WebServices {
    enabled: bool,
    librespeed_port: u16,
    openlist_port: u16,
    openlist_data_dir: String,
    openlist_files_dir: String,
    download_size_mib: u32,
});

impl CnWarp {
    pub fn default_managed(enabled: bool) -> Self {
        Self {
            enabled,
            interface: "warp-cn".into(),
            config_file: "/etc/usque-cn/config.json".into(),
            routing_table: 5271,
            rule_priority: 15271,
            socket_mark: 5271,
            geodata_dir: "/var/lib/nodectl-geodata/202612290344".into(),
        }
    }
}

impl WebServices {
    pub fn default_managed(enabled: bool) -> Self {
        Self {
            enabled,
            librespeed_port: 8989,
            openlist_port: 5244,
            openlist_data_dir: "/var/lib/nodectl-openlist".into(),
            openlist_files_dir: "/var/lib/nodectl-openlist-files".into(),
            download_size_mib: 256,
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum SubDefaultFormat {
    #[default]
    Auto,
    MihomoWeighted,
    Mihomo,
    Singbox,
    Base64,
    Xray,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Distribution {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_format: Option<SubDefaultFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
}
model!(Vless { encryption: bool });
model!(Node {
    domain: String,
    aliases: Vec<String>,
    reality_domain: String,
    ipv4: String,
    ipv6: String,
});
model!(Ports {
    http: u16,
    https: u16,
    reality: u16,
});
model!(Transport {
    xhttp: Xhttp,
    ws: Ws,
    reality: Reality,
});
model!(Xhttp {
    path: String,
    mode: String,
    socket: String,
});
model!(Ws {
    path: String,
    socket: String,
});
model!(Reality {
    path: String,
    mode: String,
});
model!(Tls {
    protocols: Vec<String>,
    http2: bool,
    http3: bool,
    alt_svc_max_age: u32,
    domain_cert_dir: String,
    ip_cert_dir: String,
});

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Website {
    pub root: String,
    #[serde(default)]
    pub reserved_paths: Vec<String>,
}

model!(Runtime {
    xray_binary: String,
    nginx_binary: String,
    usque_binary: String,
    xray_user: String,
    nginx_user: String,
    log_root: String,
});
model!(Clients {
    xhttp_weight: u32,
    ws_weight: u32,
    reality_weight: u32,
    fingerprint_weights: BTreeMap<String, u32>,
});
model!(Warp {
    enabled: bool,
    config_file: String,
    take_over_default_route: bool,
});

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundSecret {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_encryption: Option<EncryptionPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_server_keys: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Secrets {
    pub xhttp_uuid: String,
    pub ws_uuid: String,
    pub reality_uuid: String,
    pub reality_private_key: String,
    pub reality_short_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_seed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vless: Option<EncryptionSecrets>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub upstreams: BTreeMap<Uuid, Credential>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inbounds: BTreeMap<Uuid, InboundSecret>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EncryptionPair {
    pub decryption: String,
    pub encryption: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSecrets {
    pub xhttp: EncryptionPair,
    pub ws: EncryptionPair,
    pub reality: EncryptionPair,
}

impl EncryptionSecrets {
    pub fn pair(&self, kind: &str) -> Option<&EncryptionPair> {
        match kind {
            "xhttp" => Some(&self.xhttp),
            "ws" => Some(&self.ws),
            "reality" => Some(&self.reality),
            _ => None,
        }
    }
}

impl Config {
    pub fn auth_domain(&self) -> Option<String> {
        self.auth_portal
            .as_ref()
            .map(|portal| format!("{}.{}", portal.prefix, portal.root_domain))
    }

    pub fn routes_cn(&self) -> bool {
        self.cn_warp.as_ref().is_some_and(|c| c.enabled)
    }

    pub fn serves_web(&self) -> bool {
        self.web_services.as_ref().is_some_and(|c| c.enabled)
    }

    pub fn distributes(&self) -> bool {
        self.distribution.as_ref().is_some_and(|d| d.enabled)
    }

    pub fn encrypted(&self) -> bool {
        self.vless.as_ref().is_some_and(|v| v.encryption)
    }

    pub fn domains(&self) -> Vec<String> {
        let mut names = vec![self.node.domain.clone(), self.node.reality_domain.clone()];
        names.extend(self.node.aliases.clone());
        names.sort();
        names.dedup();
        names
    }

    pub fn canonicalize_ips(&mut self) {
        if let Ok(ip) = self.node.ipv4.parse::<Ipv4Addr>() {
            self.node.ipv4 = ip.to_string();
        }
        if let Ok(ip) = self.node.ipv6.parse::<Ipv6Addr>() {
            self.node.ipv6 = ip.to_string();
        }
    }

    pub fn ips(&self) -> Vec<String> {
        let mut ips = vec![self.node.ipv4.clone()];
        if !self.node.ipv6.is_empty() {
            let canon = self
                .node
                .ipv6
                .parse::<Ipv6Addr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| self.node.ipv6.clone());
            ips.push(canon);
        }
        ips
    }

    pub fn sans(&self) -> Vec<String> {
        let mut names = self.domains();
        names.extend(self.ips());
        names
    }

    pub fn effective_policy(&self) -> SafetyPolicy {
        self.policy.clone().unwrap_or_else(SafetyPolicy::standard)
    }

    pub fn public_subscription_base_url(&self) -> String {
        if let Some(base) = self
            .distribution
            .as_ref()
            .and_then(|d| d.public_base_url.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return base.trim_end_matches('/').to_owned();
        }
        if self.ports.https == 443 {
            format!("https://{}", self.node.domain)
        } else {
            format!("https://{}:{}", self.node.domain, self.ports.https)
        }
    }
}

pub fn key_bytes(key: &str) -> Result<[u8; 32], DomainError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| DomainError::validation("invalid REALITY key encoding"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DomainError::validation("REALITY key must have 32 bytes"))?;
    if key == [0; 32] {
        return Err(DomainError::validation(
            "zero REALITY private key is not allowed",
        ));
    }
    Ok(key)
}

pub fn public_key_from_private(private_key: &str) -> Result<String, DomainError> {
    let private = x25519_dalek::StaticSecret::from(key_bytes(private_key)?);
    Ok(URL_SAFE_NO_PAD.encode(x25519_dalek::PublicKey::from(&private).as_bytes()))
}

impl Secrets {
    pub fn public_key(&self) -> Result<String, DomainError> {
        public_key_from_private(&self.reality_private_key)
    }

    pub fn sensitive(&self) -> Vec<&str> {
        let mut values: Vec<&str> = vec![
            &self.xhttp_uuid,
            &self.ws_uuid,
            &self.reality_uuid,
            &self.reality_private_key,
            &self.reality_short_id,
        ];
        if let Some(seed) = &self.master_seed {
            values.push(seed);
        }
        if let Some(keys) = &self.vless {
            for kind in ["xhttp", "ws", "reality"] {
                if let Some(pair) = keys.pair(kind) {
                    values.push(&pair.decryption);
                    values.push(&pair.encryption);
                }
            }
        }
        for credential in self.upstreams.values() {
            values.extend(credential.sensitive());
        }
        for ib_secret in self.inbounds.values() {
            if let Some(v) = &ib_secret.client_uuid {
                values.push(v);
            }
            if let Some(v) = &ib_secret.password {
                values.push(v);
            }
            if let Some(v) = &ib_secret.reality_private_key {
                values.push(v);
            }
            if let Some(v) = &ib_secret.reality_short_id {
                values.push(v);
            }
            if let Some(pair) = &ib_secret.vless_encryption {
                values.push(&pair.decryption);
                values.push(&pair.encryption);
            }
            if let Some(v) = &ib_secret.wg_private_key {
                values.push(v);
            }
            if let Some(v) = &ib_secret.mldsa65_seed {
                values.push(v);
            }
            if let Some(v) = &ib_secret.ech_server_keys {
                values.push(v);
            }
        }
        values
    }
}

pub fn domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s == s.to_ascii_lowercase()
        && s.parse::<IpAddr>().is_err()
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn abs_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() > 1
        && !s.contains("//")
        && !s.split('/').any(|c| c == "." || c == "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
}

pub fn route(s: &str, trailing: bool) -> bool {
    let lower = s.to_ascii_lowercase();
    abs_path(s)
        && s.split('/').filter(|p| !p.is_empty()).count() >= 2
        && (!trailing || s.ends_with('/'))
        && !["vless", "xhttp", "splithttp", "websocket", "reality"]
            .iter()
            .any(|v| lower.contains(v))
}

pub fn overlap(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/');
    let b = b.trim_end_matches('/');
    a == b
        || a.strip_prefix(b).is_some_and(|s| s.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|s| s.starts_with('/'))
}

/// Typestate wrapper guaranteeing that a `Config` + `Secrets` pair passed full semantic validation.
///
/// Rendering and transaction engines accept `&ValidatedConfig` so unvalidated inputs are
/// unrepresentable at compile time.
#[derive(Clone, Debug)]
pub struct ValidatedConfig {
    config: Config,
    secrets: Secrets,
    policy: SafetyPolicy,
}

impl ValidatedConfig {
    pub fn try_new(config: Config, secrets: Secrets) -> Result<Self, DomainError> {
        let policy = config.effective_policy();
        Self::try_new_with_policy(config, secrets, policy)
    }

    pub fn try_new_with_policy(
        config: Config,
        secrets: Secrets,
        policy: SafetyPolicy,
    ) -> Result<Self, DomainError> {
        validate_with_policy(&config, &secrets, &policy)?;
        Ok(Self {
            config,
            secrets,
            policy,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn secrets(&self) -> &Secrets {
        &self.secrets
    }

    pub fn policy(&self) -> &SafetyPolicy {
        &self.policy
    }

    pub fn into_parts(self) -> (Config, Secrets) {
        (self.config, self.secrets)
    }
}

pub fn validate(c: &Config, s: &Secrets) -> Result<(), DomainError> {
    let policy = c.effective_policy();
    validate_with_policy(c, s, &policy)
}

pub fn validate_preview(c: &Config, s: &Secrets) -> Result<(), DomainError> {
    let mut structural = c.clone();
    if s.vless.is_none() {
        structural.vless = None;
    }
    validate(&structural, s)
}

pub fn validate_with_policy(
    c: &Config,
    s: &Secrets,
    policy: &SafetyPolicy,
) -> Result<(), DomainError> {
    if let Some(portal) = &c.auth_portal {
        let hostname = c.auth_domain().unwrap_or_default();
        if !(domain(&portal.root_domain)
            && !portal.prefix.contains('.')
            && domain(&hostname)
            && !c.domains().contains(&hostname))
        {
            return Err(DomainError::validation(
                "authentication hostname must be a distinct subdomain of root_domain",
            ));
        }
    }

    if let Some(cn) = &c.cn_warp {
        if !(cn.interface.len() <= 15
            && cn.interface.starts_with("warp-")
            && cn
                .interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(DomainError::validation(
                "CN WARP interface must be a distinct warp- name (<= 15 bytes)",
            ));
        }
        if cn.config_file == c.warp.config_file {
            return Err(DomainError::validation(
                "CN WARP credentials must be independent from primary WARP",
            ));
        }
        for path in [&cn.config_file, &cn.geodata_dir] {
            if !abs_path(path) {
                return Err(DomainError::validation("unsafe CN WARP path"));
            }
        }
        if !((1000..=30000).contains(&cn.routing_table)
            && (1000..=30000).contains(&cn.rule_priority)
            && (1024..=65535).contains(&cn.socket_mark))
        {
            return Err(DomainError::validation(
                "CN WARP policy identifiers outside managed range",
            ));
        }
    }

    let materialized = c
        .management
        .as_ref()
        .is_some_and(|m| m.materialized_builtins);
    let active_shared_paths: Vec<&str> = if materialized {
        c.management
            .as_ref()
            .map(|m| {
                m.inbounds
                    .values()
                    .filter(|ib| ib.enabled && ib.uses_nginx())
                    .map(|ib| ib.path.as_str())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        vec![
            c.transport.xhttp.path.as_str(),
            c.transport.ws.path.as_str(),
            c.transport.reality.path.as_str(),
        ]
    };

    if let Some(web) = &c.web_services {
        let mut ports = if materialized {
            BTreeSet::from([c.ports.http, c.ports.https])
        } else {
            BTreeSet::from([c.ports.http, c.ports.https, c.ports.reality])
        };
        if !(web.librespeed_port >= 1024
            && web.openlist_port >= 1024
            && ports.insert(web.librespeed_port)
            && ports.insert(web.openlist_port))
        {
            return Err(DomainError::validation(
                "website backend ports must be distinct unprivileged ports",
            ));
        }
        for path in [&web.openlist_data_dir, &web.openlist_files_dir] {
            if !abs_path(path) || overlap(path, &c.website.root) {
                return Err(DomainError::validation(
                    "OpenList private directories must be absolute and outside public website root",
                ));
            }
            for protected in [
                c.tls.domain_cert_dir.as_str(),
                c.tls.ip_cert_dir.as_str(),
                c.warp.config_file.as_str(),
                "/etc/nodectl-services",
                "/var/www/nodectl-services",
                "/var/lib/nodectl-web-guard",
                "/var/lib/nodectl-cn-assets",
            ]
            .into_iter()
            .chain(
                c.cn_warp
                    .as_ref()
                    .into_iter()
                    .flat_map(|cn| [cn.config_file.as_str(), cn.geodata_dir.as_str()]),
            ) {
                if overlap(path, protected) {
                    return Err(DomainError::validation(
                        "OpenList directories overlap protected deployment material",
                    ));
                }
            }
        }
        if overlap(&web.openlist_data_dir, &web.openlist_files_dir) {
            return Err(DomainError::validation(
                "OpenList database and storage directories must be separate",
            ));
        }
        if !(16..=4096).contains(&web.download_size_mib) {
            return Err(DomainError::validation(
                "test download size must be within 16..=4096 MiB",
            ));
        }
        if c.node.reality_domain.is_empty() || c.node.reality_domain == c.node.domain {
            return Err(DomainError::validation(
                "OpenList requires a distinct secondary domain",
            ));
        }
        for reserved in ["/librespeed/", "/downloads/"] {
            for path in &active_shared_paths {
                if overlap(path, reserved) {
                    return Err(DomainError::validation(
                        "website route overlaps a transport path",
                    ));
                }
            }
            if c.website
                .reserved_paths
                .iter()
                .any(|p| overlap(p, reserved))
            {
                return Err(DomainError::validation(
                    "website route overlaps an operator-reserved route",
                ));
            }
        }
    }

    if c.distribution.is_some() {
        for path in &active_shared_paths {
            if overlap(path, "/nodes/") {
                return Err(DomainError::validation(
                    "distribution route overlaps a transport path",
                ));
            }
        }
        if c.website
            .reserved_paths
            .iter()
            .any(|p| overlap(p, "/nodes/"))
        {
            return Err(DomainError::validation(
                "distribution route overlaps a reserved website path",
            ));
        }
    }

    if c.encrypted() {
        let keys = s.vless.as_ref().ok_or_else(|| {
            DomainError::validation("VLESS encryption keys missing; initialize explicitly")
        })?;
        let mut unique = BTreeSet::new();
        for kind in ["xhttp", "ws", "reality"] {
            let pair = keys
                .pair(kind)
                .ok_or_else(|| DomainError::validation("missing VLESS encryption pair"))?;
            for (value, prefix, size) in [
                (&pair.decryption, "mlkem768x25519plus.native.600s.", 64usize),
                (
                    &pair.encryption,
                    "mlkem768x25519plus.native.0rtt.",
                    1184usize,
                ),
            ] {
                let bytes = value
                    .strip_prefix(prefix)
                    .and_then(|key| URL_SAFE_NO_PAD.decode(key).ok());
                if !bytes.is_some_and(|b| b.len() == size && b.iter().any(|&v| v != 0)) {
                    return Err(DomainError::validation(
                        "invalid VLESS encryption parameter",
                    ));
                }
            }
            if !unique.insert(&pair.decryption) {
                return Err(DomainError::validation(
                    "VLESS encryption keys must be independent per transport",
                ));
            }
        }
    }

    if c.schema_version != 1 {
        return Err(DomainError::validation("unsupported schema_version"));
    }
    if !c.domains().iter().all(|d| domain(d)) {
        return Err(DomainError::validation(
            "domains must be lowercase DNS names",
        ));
    }
    if (!materialized || c.serves_web())
        && (c.node.domain == c.node.reality_domain
            || c.node.aliases.contains(&c.node.reality_domain))
    {
        return Err(DomainError::validation(
            "REALITY requires a separate primary SNI",
        ));
    }
    if c.node.ipv4.parse::<Ipv4Addr>().is_err() {
        return Err(DomainError::validation("invalid IPv4 address"));
    }
    if !c.node.ipv6.is_empty() && c.node.ipv6.parse::<Ipv6Addr>().is_err() {
        return Err(DomainError::validation("invalid IPv6 address"));
    }

    if materialized {
        if c.ports.http == 0 || c.ports.https == 0 || c.ports.http == c.ports.https {
            return Err(DomainError::validation(
                "ports must be nonzero and distinct",
            ));
        }
    } else {
        let ports = [c.ports.http, c.ports.https, c.ports.reality];
        if ports.contains(&0) || ports.into_iter().collect::<BTreeSet<_>>().len() != 3 {
            return Err(DomainError::validation(
                "ports must be nonzero and distinct",
            ));
        }
    }

    let ids = [&s.xhttp_uuid, &s.ws_uuid, &s.reality_uuid];
    if !ids
        .iter()
        .all(|id| Uuid::parse_str(id).is_ok_and(|u| !u.is_nil() && u.to_string() == **id))
    {
        return Err(DomainError::validation(
            "credentials require canonical nonzero UUIDs",
        ));
    }
    if ids.into_iter().collect::<BTreeSet<_>>().len() != 3 {
        return Err(DomainError::validation("transport UUIDs must be distinct"));
    }
    s.public_key()?;
    if s.reality_short_id.is_empty()
        || s.reality_short_id.len() > 16
        || !s.reality_short_id.len().is_multiple_of(2)
        || hex::decode(&s.reality_short_id).is_err()
    {
        return Err(DomainError::validation(
            "REALITY short_id must be 1..=8 hex bytes",
        ));
    }

    if c.shared_console {
        if c.ports.https != 443 {
            return Err(DomainError::validation(
                "shared console requires HTTPS port 443",
            ));
        }
        if active_shared_paths.iter().any(|p| overlap(p, "/nc/"))
            || c.website.reserved_paths.iter().any(|p| overlap(p, "/nc/"))
        {
            return Err(DomainError::validation(
                "/nc/ console path conflicts with an existing route",
            ));
        }
    }

    if !materialized {
        let paths = [
            &c.transport.xhttp.path,
            &c.transport.ws.path,
            &c.transport.reality.path,
        ];
        if !(route(paths[0], true)
            && route(paths[1], false)
            && !paths[1].ends_with('/')
            && route(paths[2], true))
        {
            return Err(DomainError::validation(
                "invalid transport paths: require multi-level safe paths, trailing / only for XHTTP",
            ));
        }
        for i in 0..3 {
            for j in (i + 1)..3 {
                if overlap(paths[i], paths[j]) {
                    return Err(DomainError::validation("transport routes overlap"));
                }
            }
        }
    }
    for reserved in c
        .website
        .reserved_paths
        .iter()
        .chain(std::iter::once(&"/.well-known/".to_owned()))
    {
        if !abs_path(reserved) {
            return Err(DomainError::validation("invalid reserved website route"));
        }
        if active_shared_paths.iter().any(|p| overlap(p, reserved)) {
            return Err(DomainError::validation(
                "transport route conflicts with website route",
            ));
        }
    }

    if !materialized
        && (c.transport.xhttp.mode != "stream-one" || c.transport.reality.mode != "stream-one")
    {
        return Err(DomainError::validation(
            "only stream-one XHTTP mode is supported in this template",
        ));
    }
    if policy.require_tls13 && c.tls.protocols != ["TLSv1.3"] {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "TLSv1.3 is required by active safety policy",
        ));
    }
    if policy.require_http2 && !c.tls.http2 {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "HTTP/2 is required by active safety policy",
        ));
    }
    if policy.require_http3 && !c.tls.http3 {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "HTTP/3 is required by active safety policy",
        ));
    }
    if !((c.tls.http3 && c.tls.alt_svc_max_age > 0) || (!c.tls.http3 && c.tls.alt_svc_max_age == 0))
    {
        return Err(DomainError::validation(
            "HTTP/3 and Alt-Svc max_age must agree",
        ));
    }
    if policy.protect_default_route && c.warp.take_over_default_route {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "WARP default-route takeover is disallowed by active safety policy",
        ));
    }

    for value in [
        &c.tls.domain_cert_dir,
        &c.tls.ip_cert_dir,
        &c.website.root,
        &c.runtime.xray_binary,
        &c.runtime.nginx_binary,
        &c.runtime.usque_binary,
        &c.runtime.log_root,
        &c.warp.config_file,
    ] {
        if !abs_path(value) {
            return Err(DomainError::validation(
                "filesystem paths must be absolute safe Linux paths",
            ));
        }
    }
    if !materialized {
        for value in [&c.transport.xhttp.socket, &c.transport.ws.socket] {
            if !abs_path(value) {
                return Err(DomainError::validation(
                    "filesystem paths must be absolute safe Linux paths",
                ));
            }
        }
        if !(c.transport.xhttp.socket.len() < 100
            && c.transport.ws.socket.len() < 100
            && c.transport.xhttp.socket != c.transport.ws.socket)
        {
            return Err(DomainError::validation(
                "UDS paths must be distinct and fit sockaddr_un",
            ));
        }
    }
    if overlap(&c.tls.domain_cert_dir, &c.tls.ip_cert_dir) {
        return Err(DomainError::validation(
            "certificate directories must be separate",
        ));
    }
    for user in [&c.runtime.xray_user, &c.runtime.nginx_user] {
        if !(!user.is_empty()
            && user.len() < 32
            && user
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
            && user
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
            && user != "root")
        {
            return Err(DomainError::validation("invalid non-root service user"));
        }
    }

    if let Some(dist) = &c.distribution {
        if let Some(title) = &dist.profile_title
            && (title.len() > 120 || title.chars().any(char::is_control))
        {
            return Err(DomainError::validation(
                "invalid distribution.profile_title",
            ));
        }
        if let Some(hours) = dist.update_interval_hours
            && !(1..=720).contains(&hours)
        {
            return Err(DomainError::validation(
                "distribution.update_interval_hours must be between 1 and 720",
            ));
        }
        if let Some(base) = &dist.public_base_url {
            if base.chars().any(char::is_control) {
                return Err(DomainError::validation(
                    "invalid distribution.public_base_url",
                ));
            }
            let trimmed = base.trim();
            if !trimmed.is_empty()
                && (!(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
                    || trimmed.len() > 256
                    || trimmed.chars().any(char::is_whitespace))
            {
                return Err(DomainError::validation(
                    "invalid distribution.public_base_url",
                ));
            }
        }
        if let Some(support) = &dist.support_url {
            if support.chars().any(char::is_control) {
                return Err(DomainError::validation("invalid distribution.support_url"));
            }
            let trimmed = support.trim();
            if !trimmed.is_empty()
                && (!(trimmed.starts_with("https://")
                    || trimmed.starts_with("http://")
                    || trimmed.starts_with("tg://"))
                    || trimmed.len() > 256
                    || trimmed.chars().any(char::is_whitespace))
            {
                return Err(DomainError::validation("invalid distribution.support_url"));
            }
        }
    }

    if !materialized {
        let weights = &c.clients;
        if u64::from(weights.xhttp_weight)
            + u64::from(weights.ws_weight)
            + u64::from(weights.reality_weight)
            != 100
        {
            return Err(DomainError::validation("client weights must sum to 100"));
        }
        if !weights
            .fingerprint_weights
            .keys()
            .all(|s| ["chrome", "ios", "firefox", "qq"].contains(&s.as_str()))
        {
            return Err(DomainError::validation("unsupported client fingerprint"));
        }
        let total: u64 = weights
            .fingerprint_weights
            .values()
            .map(|&x| u64::from(x))
            .sum();
        if total == 0 || total > 1000 {
            return Err(DomainError::validation(
                "fingerprint weights must total 1..=1000",
            ));
        }
    }

    crate::catalogue::validate_catalogue(c)?;
    crate::egress::validate_egress(c, s)?;
    crate::edge::validate_edge(c, policy)?;
    validate_xray_runtime(c)?;
    Ok(())
}
