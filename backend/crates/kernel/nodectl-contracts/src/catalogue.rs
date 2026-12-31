use crate::{
    config::{self, Config, EncryptionPair, Secrets},
    egress::{self, Credential, Rule, Upstream},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use nodectl_kernel::{DomainError, ErrorCode, hmac_sha256};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};
use utoipa::ToSchema;
use uuid::Uuid;

pub const LOCAL_NODE_ID: &str = "local";

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum SubSortMode {
    #[default]
    HostOrder,
    InboundGrouped,
}

impl SubSortMode {
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::HostOrder)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Catalogue {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub inbounds: BTreeMap<Uuid, Inbound>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<Uuid, Host>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<Uuid, Group>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub upstreams: BTreeMap<Uuid, Upstream>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<Uuid, Rule>,
    #[serde(default, skip_serializing_if = "SubSortMode::is_default")]
    pub sub_sort_mode: SubSortMode,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub materialized_builtins: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Xhttp,
    Ws,
    Reality,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    #[serde(rename = "shadowsocks-2022")]
    Shadowsocks2022,
    Http,
    Mixed,
    Hysteria2,
    Wireguard,
    Tuic,
    Masque,
    Tunnel,
    Amneziawg,
    Mtproto,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = CatalogueTransport)]
pub enum Transport {
    Raw,
    Xhttp,
    Ws,
    Hysteria,
    Grpc,
    Httpupgrade,
    Mkcp,
    Wireguard,
    Tuic,
    Masque,
    Tunnel,
    Amneziawg,
    Mtproto,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    None,
    Tls,
    Reality,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Listener {
    SharedHttps,
    Dedicated,
    Fallback,
    Namespace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

impl XhttpMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BuiltinInboundKind {
    Xhttp,
    Ws,
    Reality,
}

impl BuiltinInboundKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xhttp => "xhttp",
            Self::Ws => "ws",
            Self::Reality => "reality",
        }
    }
}

pub fn seed_inbound_uuid(slot: &str) -> Uuid {
    let hex_digest =
        nodectl_kernel::digest_bytes(format!("nodectl:seed-inbound:v1:{slot}").as_bytes());
    let mut bytes = [0u8; 16];
    let _ = hex::decode_to_slice(&hex_digest[..32], &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

pub fn builtin_slot_for_uuid(id: Uuid) -> Option<BuiltinInboundKind> {
    if id == seed_inbound_uuid("xhttp") {
        Some(BuiltinInboundKind::Xhttp)
    } else if id == seed_inbound_uuid("ws") {
        Some(BuiltinInboundKind::Ws)
    } else if id == seed_inbound_uuid("reality") {
        Some(BuiltinInboundKind::Reality)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BuiltinWeightsPatch {
    pub xhttp_weight: u8,
    pub ws_weight: u8,
    pub reality_weight: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BuiltinInboundPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<XhttpMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weights: Option<BuiltinWeightsPatch>,
    #[serde(default)]
    pub rotate_reality_keys: bool,
    #[serde(default)]
    pub rotate_client_uuid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum VlessFlow {
    None,
    Vision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Stack {
    pub transport: Transport,
    pub security: Security,
    pub listener: Listener,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TunnelNetwork {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    #[schema(value_type = String)]
    pub listen: IpAddr,
    pub sources: BTreeSet<String>,
    #[schema(value_type = String)]
    pub target: IpAddr,
    pub target_port: u16,
    pub network: TunnelNetwork,
}

impl Tunnel {
    pub fn validate(&self) -> Result<(), DomainError> {
        let unicast = |ip: IpAddr| {
            !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
        };
        if !(unicast(self.listen) && unicast(self.target) && self.target_port > 0) {
            return Err(DomainError::validation("invalid_tunnel_endpoint"));
        }
        if self.sources.is_empty()
            || self.sources.len() > 32
            || !self.sources.iter().all(|source| {
                egress::read_cidr(source).is_some_and(|(address, prefix)| {
                    prefix > 0 && unicast(address) && address.is_ipv6() == self.listen.is_ipv6()
                })
            })
        {
            return Err(DomainError::validation("invalid_tunnel_sources"));
        }
        Ok(())
    }

    pub fn tcp(&self) -> bool {
        self.network != TunnelNetwork::Udp
    }

    pub fn udp(&self) -> bool {
        self.network != TunnelNetwork::Tcp
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub namespace: String,
    pub interface: String,
    pub gateway: Vec<String>,
    pub sources: BTreeSet<String>,
    pub destinations: BTreeSet<String>,
}

impl Tun {
    pub fn validate(&self) -> Result<(), DomainError> {
        let name = |value: &str, max: usize| {
            !value.is_empty()
                && value.len() <= max
                && value.as_bytes()[0].is_ascii_alphabetic()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        if !(name(&self.namespace, 32) && name(&self.interface, 15) && self.interface != "lo") {
            return Err(DomainError::validation("invalid_tun_namespace"));
        }
        let valid = |entry: &str| {
            egress::read_cidr(entry).is_some_and(|(address, prefix)| {
                prefix != 0 && !address.is_multicast() && !address.is_unspecified()
            })
        };
        if self.gateway.is_empty()
            || self.gateway.len() > 2
            || !self.gateway.iter().all(|g| g.contains('/') && valid(g))
            || self.gateway.iter().filter(|g| g.contains(':')).count() > 1
            || self.gateway.iter().filter(|g| !g.contains(':')).count() > 1
            || self.sources.is_empty()
            || self.sources.len() > 32
            || !self.sources.iter().all(|entry| valid(entry))
            || self.destinations.is_empty()
            || self.destinations.len() > 32
            || !self.destinations.iter().all(|entry| valid(entry))
        {
            return Err(DomainError::validation("invalid_tun_routes"));
        }
        Ok(())
    }

    pub fn active_namespace(&self) -> String {
        format!("/run/netns/{}", self.namespace)
    }

    pub fn device(id: Uuid) -> String {
        format!("nctun{}", &id.simple().to_string()[..10])
    }
}

const SHARED_XHTTP: Stack = Stack {
    transport: Transport::Xhttp,
    security: Security::Tls,
    listener: Listener::SharedHttps,
};
const SHARED_WS: Stack = Stack {
    transport: Transport::Ws,
    ..SHARED_XHTTP
};
const XHTTP_REALITY: Stack = Stack {
    transport: Transport::Xhttp,
    security: Security::Reality,
    listener: Listener::Dedicated,
};

impl Stack {
    pub fn http_path(self) -> bool {
        matches!(
            self.transport,
            Transport::Xhttp | Transport::Ws | Transport::Httpupgrade
        )
    }

    pub fn uses_udp_socket(self) -> bool {
        matches!(
            self.transport,
            Transport::Hysteria
                | Transport::Mkcp
                | Transport::Wireguard
                | Transport::Tuic
                | Transport::Masque
                | Transport::Amneziawg
        )
    }

    pub fn owns_tls(self) -> bool {
        self.listener == Listener::Dedicated && self.security == Security::Tls
    }
}

/// Orthogonal allowed security modes for `(protocol, transport)`.
pub fn allowed_securities(protocol: Protocol, transport: Transport) -> &'static [Security] {
    match (protocol, transport) {
        (
            Protocol::Vless | Protocol::Trojan,
            Transport::Raw | Transport::Xhttp | Transport::Grpc,
        ) => &[Security::None, Security::Tls, Security::Reality],
        (Protocol::Vless | Protocol::Trojan, Transport::Ws | Transport::Httpupgrade) => {
            &[Security::None, Security::Tls]
        }
        (
            Protocol::Vmess,
            Transport::Raw
            | Transport::Ws
            | Transport::Xhttp
            | Transport::Grpc
            | Transport::Httpupgrade,
        ) => &[Security::None, Security::Tls],
        (Protocol::Vless | Protocol::Vmess | Protocol::Trojan, Transport::Mkcp) => {
            &[Security::None]
        }
        (Protocol::Http | Protocol::Mixed, Transport::Raw) => &[Security::None, Security::Tls],
        (Protocol::Hysteria2, Transport::Hysteria)
        | (Protocol::Tuic, Transport::Tuic)
        | (Protocol::Masque, Transport::Masque) => &[Security::Tls],
        (Protocol::Shadowsocks | Protocol::Shadowsocks2022, Transport::Raw)
        | (Protocol::Wireguard, Transport::Wireguard)
        | (Protocol::Amneziawg, Transport::Amneziawg)
        | (Protocol::Mtproto, Transport::Mtproto)
        | (Protocol::Tunnel, Transport::Tunnel)
        | (Protocol::Tun, Transport::Tun) => &[Security::None],
        _ => &[],
    }
}

/// Orthogonal allowed listener modes for `(protocol, transport, security)`.
pub fn allowed_listeners(
    protocol: Protocol,
    transport: Transport,
    security: Security,
) -> &'static [Listener] {
    if !protocol.allowed_transports().contains(&transport)
        || !allowed_securities(protocol, transport).contains(&security)
    {
        return &[];
    }
    match protocol {
        Protocol::Tun => &[Listener::Namespace],
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan => match transport {
            Transport::Mkcp => &[Listener::Dedicated],
            Transport::Ws | Transport::Httpupgrade => match security {
                Security::None | Security::Tls => &[
                    Listener::Dedicated,
                    Listener::SharedHttps,
                    Listener::Fallback,
                ],
                Security::Reality => &[Listener::Dedicated],
            },
            Transport::Xhttp | Transport::Grpc => match security {
                Security::None | Security::Tls => &[Listener::Dedicated, Listener::SharedHttps],
                Security::Reality => &[Listener::Dedicated],
            },
            Transport::Raw => match security {
                Security::None | Security::Tls => &[Listener::Dedicated, Listener::Fallback],
                Security::Reality => &[Listener::Dedicated],
            },
            _ => &[],
        },
        _ => &[Listener::Dedicated],
    }
}

impl Protocol {
    pub const MANAGED: [Self; 15] = [
        Self::Vless,
        Self::Vmess,
        Self::Trojan,
        Self::Shadowsocks,
        Self::Shadowsocks2022,
        Self::Http,
        Self::Mixed,
        Self::Hysteria2,
        Self::Wireguard,
        Self::Tuic,
        Self::Masque,
        Self::Tunnel,
        Self::Amneziawg,
        Self::Mtproto,
        Self::Tun,
    ];

    pub const fn allowed_transports(self) -> &'static [Transport] {
        match self {
            Self::Vless | Self::Vmess | Self::Trojan => &[
                Transport::Raw,
                Transport::Ws,
                Transport::Xhttp,
                Transport::Grpc,
                Transport::Httpupgrade,
                Transport::Mkcp,
            ],
            Self::Http | Self::Mixed | Self::Shadowsocks | Self::Shadowsocks2022 => {
                &[Transport::Raw]
            }
            Self::Hysteria2 => &[Transport::Hysteria],
            Self::Tuic => &[Transport::Tuic],
            Self::Masque => &[Transport::Masque],
            Self::Wireguard => &[Transport::Wireguard],
            Self::Amneziawg => &[Transport::Amneziawg],
            Self::Mtproto => &[Transport::Mtproto],
            Self::Tunnel => &[Transport::Tunnel],
            Self::Tun => &[Transport::Tun],
            Self::Xhttp | Self::Ws | Self::Reality => &[],
        }
    }

    pub fn is_valid_stack(self, stack: Stack) -> bool {
        self.allowed_transports().contains(&stack.transport)
            && allowed_securities(self, stack.transport).contains(&stack.security)
            && allowed_listeners(self, stack.transport, stack.security).contains(&stack.listener)
    }

    pub fn stacks(self) -> Vec<Stack> {
        let mut out = Vec::new();
        for &transport in self.allowed_transports() {
            for &security in allowed_securities(self, transport) {
                for &listener in allowed_listeners(self, transport, security) {
                    out.push(Stack {
                        transport,
                        security,
                        listener,
                    });
                }
            }
        }
        out
    }

    pub fn legacy(self) -> Option<Stack> {
        match self {
            Self::Xhttp => Some(SHARED_XHTTP),
            Self::Ws => Some(SHARED_WS),
            Self::Reality => Some(XHTTP_REALITY),
            _ => None,
        }
    }

    pub const fn supports_fallbacks(self) -> bool {
        matches!(self, Self::Vless | Self::Trojan)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct ProtocolCapabilityEntry {
    pub protocol: Protocol,
    pub runtime: String,
    pub transports: Vec<Transport>,
    pub securities_by_transport: BTreeMap<String, Vec<Security>>,
    pub listeners: Vec<Listener>,
    pub supports_vision_flow: bool,
    pub supports_vless_encryption: bool,
    pub supports_fallbacks: bool,
    pub supports_sniffing: bool,
    pub supports_share_uri: bool,
    pub supports_host_projection: bool,
    pub formats: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ciphers: Vec<String>,
}

fn transport_key(t: Transport) -> &'static str {
    match t {
        Transport::Raw => "raw",
        Transport::Xhttp => "xhttp",
        Transport::Ws => "ws",
        Transport::Hysteria => "hysteria",
        Transport::Grpc => "grpc",
        Transport::Httpupgrade => "httpupgrade",
        Transport::Mkcp => "mkcp",
        Transport::Wireguard => "wireguard",
        Transport::Tuic => "tuic",
        Transport::Masque => "masque",
        Transport::Tunnel => "tunnel",
        Transport::Amneziawg => "amneziawg",
        Transport::Mtproto => "mtproto",
        Transport::Tun => "tun",
    }
}

pub fn protocol_capability_matrix() -> Vec<ProtocolCapabilityEntry> {
    let lock = nodectl_kernel::versions_lock();
    let sing_box = lock.version("sing-box").unwrap_or("1.14.12");
    let xray_masque = lock.version("xray-masque").unwrap_or("26.10.21");
    let amneziawg = lock.version("xray-amneziawg").unwrap_or("3.1.20260828");
    let mtg = lock.version("mtg-multi").unwrap_or("1.16.1");

    Protocol::MANAGED
        .into_iter()
        .map(|protocol| {
            let stacks = protocol.stacks();
            let mut transports = Vec::new();
            let mut securities_by_transport: BTreeMap<String, Vec<Security>> = BTreeMap::new();
            let mut listeners = Vec::new();
            let mut formats = Vec::new();

            for stack in stacks {
                if !transports.contains(&stack.transport) {
                    transports.push(stack.transport);
                }
                let sec_list = securities_by_transport
                    .entry(transport_key(stack.transport).to_owned())
                    .or_default();
                if !sec_list.contains(&stack.security) {
                    sec_list.push(stack.security);
                }
                if !listeners.contains(&stack.listener) {
                    listeners.push(stack.listener);
                }
                let stack_formats: &[&str] = match stack.transport {
                    Transport::Tuic => &["mihomo", "sing-box"],
                    Transport::Wireguard => &["xray", "wireguard"],
                    Transport::Hysteria => &["xray", "mihomo", "hysteria2"],
                    Transport::Mkcp | Transport::Masque => &["xray"],
                    Transport::Tunnel | Transport::Tun => &[],
                    Transport::Amneziawg => &["mihomo", "amneziawg"],
                    Transport::Mtproto => &["telegram"],
                    _ => &["xray", "mihomo"],
                };
                for &fmt in stack_formats {
                    if !formats.iter().any(|f| f == fmt) {
                        formats.push(fmt.to_owned());
                    }
                }
            }

            let runtime = match protocol {
                Protocol::Tuic => format!("sing-box@{sing_box}"),
                Protocol::Masque => format!("xray-masque@{xray_masque}"),
                Protocol::Amneziawg => format!("amneziawg-go@{amneziawg}"),
                Protocol::Mtproto => format!("mtg-multi@{mtg}"),
                _ => "xray".to_owned(),
            };

            let allowed_ciphers = match protocol {
                Protocol::Shadowsocks => ALLOWED_SS_AEAD_METHODS
                    .iter()
                    .map(|&s| s.to_owned())
                    .collect(),
                Protocol::Shadowsocks2022 => ALLOWED_SS2022_METHODS
                    .iter()
                    .map(|&s| s.to_owned())
                    .collect(),
                _ => Vec::new(),
            };

            ProtocolCapabilityEntry {
                protocol,
                runtime,
                transports,
                securities_by_transport,
                listeners,
                supports_vision_flow: matches!(protocol, Protocol::Vless),
                supports_vless_encryption: matches!(protocol, Protocol::Vless),
                supports_fallbacks: protocol.supports_fallbacks(),
                supports_sniffing: !matches!(
                    protocol,
                    Protocol::Tuic | Protocol::Amneziawg | Protocol::Mtproto
                ),
                supports_share_uri: matches!(
                    protocol,
                    Protocol::Vless
                        | Protocol::Vmess
                        | Protocol::Trojan
                        | Protocol::Shadowsocks
                        | Protocol::Shadowsocks2022
                        | Protocol::Hysteria2
                ),
                supports_host_projection: !matches!(protocol, Protocol::Tunnel | Protocol::Tun),
                formats,
                allowed_ciphers,
            }
        })
        .collect()
}

pub fn inbound_capabilities() -> Value {
    let lock = nodectl_kernel::versions_lock();
    let sing_box = lock.version("sing-box").unwrap_or("1.14.12");
    let xray_masque = lock.version("xray-masque").unwrap_or("26.10.21");
    let amneziawg = lock.version("xray-amneziawg").unwrap_or("3.1.20260828");
    let mtg = lock.version("mtg-multi").unwrap_or("1.16.1");

    json!({
        "cn_warp_defaults": crate::config::CnWarp::default_managed(false),
        "combinations": Protocol::MANAGED.into_iter().flat_map(|protocol| {
            protocol.stacks().into_iter().map(move |stack| json!({
                "protocol": protocol,
                "transport": stack.transport,
                "security": stack.security,
                "listener": stack.listener,
                "runtime": match protocol {
                    Protocol::Tuic => format!("sing-box@{sing_box}"),
                    Protocol::Masque => format!("xray-masque@{xray_masque}"),
                    Protocol::Amneziawg => format!("amneziawg-go@{amneziawg}"),
                    Protocol::Mtproto => format!("mtg-multi@{mtg}"),
                    _ => "xray".to_owned(),
                },
                "formats": match stack.transport {
                    Transport::Tuic => vec!["mihomo", "sing-box"],
                    Transport::Wireguard => vec!["xray", "wireguard"],
                    Transport::Hysteria => vec!["xray", "mihomo", "hysteria2"],
                    Transport::Mkcp | Transport::Masque => vec!["xray"],
                    Transport::Tunnel | Transport::Tun => vec![],
                    Transport::Amneziawg => vec!["mihomo", "amneziawg"],
                    Transport::Mtproto => vec!["telegram"],
                    _ => vec!["xray", "mihomo"],
                }
            }))
        }).collect::<Vec<_>>()
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InboundFallback {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub dest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xver: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyAccountCred {
    pub user: String,
    pub pass: String,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum MixedAuth {
    #[default]
    Noauth,
    Password,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct WireguardPeer {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_alive: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum HysteriaMasqueradeKind {
    #[default]
    None,
    File,
    Proxy,
    String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HysteriaMasquerade {
    #[serde(default)]
    pub kind: HysteriaMasqueradeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_host: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum HysteriaCongestion {
    #[default]
    Bbr,
    Brutal,
    ForceBrutal,
    Reno,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HysteriaUdphop {
    pub ports: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InboundProtocolSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testseed: Option<[u32; 4]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<InboundFallback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_level: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_network: Option<TunnelNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wg_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_reserved: Option<[u8; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_no_kernel_tun: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_remote_dns: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wg_peers: Vec<WireguardPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_udp_idle_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_masquerade: Option<HysteriaMasquerade>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_salamander_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_udphop: Option<HysteriaUdphop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_congestion: Option<HysteriaCongestion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_brutal_up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_brutal_down_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<ProxyAccountCred>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_allow_transparent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_auth: Option<MixedAuth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_udp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_level: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_follow_redirect: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnel_port_map: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub masque_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masque_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tun_dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tun_auto_system_routing: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_auto_outbounds_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuic_congestion_control: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuic_zero_rtt_handshake: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tuic_alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_jc: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_jmin: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_jmax: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_s1: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_s2: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_h1: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_h2: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_h3: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_h4: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtproto_fake_tls_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtproto_max_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtproto_accept_proxy_protocol: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XmuxSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_max_reuse_times: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h_max_request_times: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h_max_reusable_secs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h_keep_alive_period: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RawHttpHeaderObfs {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_reason: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub response_headers: BTreeMap<String, Vec<String>>,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum MkcpHeaderType {
    #[default]
    None,
    Srtp,
    Utp,
    WechatVideo,
    Dtls,
    Wireguard,
    Dns,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SockoptSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_fast_open: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tproxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_proxy_protocol: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_keep_alive_interval: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_keep_alive_idle: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_congestion: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_window_clamp: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_max_seg: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_user_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mptcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v6only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub penetrate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_x_forwarded_for: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InboundTransportSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_proxy_protocol: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sockopt: Option<SockoptSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_http_header: Option<RawHttpHeaderObfs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_bytes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_grpc_header: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_sse_header: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_max_each_post_bytes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_min_posts_interval_ms: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_max_buffered_posts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_stream_up_server_secs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_max_header_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<XmuxSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_heartbeat_period: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_multi_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_idle_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_health_check_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_permit_without_stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_initial_windows_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_tti: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_uplink_capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_downlink_capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_cwnd_multiplier: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_max_sending_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_header_type: Option<MkcpHeaderType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_seed: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RealityLimitFallback {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_bytes_per_sec: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InboundSecuritySettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_max_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cipher_suites: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_curve_preferences: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_reject_unknown_sni: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_enable_session_resumption: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ocsp_stapling: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_show: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_min_client_ver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_max_client_ver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_max_time_diff: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_limit_fallback_upload: Option<RealityLimitFallback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_limit_fallback_download: Option<RealityLimitFallback>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    pub remark: String,
    pub protocol: Protocol,
    pub path: String,
    pub port: u16,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Security>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener: Option<Listener>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<XhttpMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<VlessFlow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_encryption: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub fallback_parent: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<Tunnel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<Tun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_server_names: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xver: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing_override: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_extra: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing_metadata_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sniffing_domains_excluded: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sniffing_ips_excluded: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_settings: Option<InboundProtocolSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_settings: Option<InboundTransportSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_settings: Option<InboundSecuritySettings>,
}

impl Inbound {
    pub fn checked_stack(&self) -> Option<Stack> {
        match (self.transport, self.security, self.listener) {
            (None, None, None) => self.protocol.legacy(),
            (Some(transport), Some(security), Some(listener)) => {
                let stack = Stack {
                    transport,
                    security,
                    listener,
                };
                self.protocol.is_valid_stack(stack).then_some(stack)
            }
            _ => None,
        }
    }

    /// Returns `(uses_tcp, uses_udp)` for a `Dedicated` (non-UDS) inbound.
    pub fn uses_tcp_udp(&self, stack: Stack) -> (bool, bool) {
        match self.protocol {
            Protocol::Shadowsocks | Protocol::Shadowsocks2022 => {
                match self.protocol_settings.as_ref().and_then(|p| p.ss_network) {
                    Some(TunnelNetwork::Tcp) => (true, false),
                    Some(TunnelNetwork::Udp) => (false, true),
                    Some(TunnelNetwork::Both) | None => (true, true),
                }
            }
            Protocol::Tunnel => match self.tunnel.as_ref().map(|t| t.network) {
                Some(TunnelNetwork::Tcp) => (true, false),
                Some(TunnelNetwork::Udp) => (false, true),
                Some(TunnelNetwork::Both) | None => (true, true),
            },
            Protocol::Mixed => (
                true,
                self.protocol_settings
                    .as_ref()
                    .and_then(|p| p.mixed_udp)
                    .unwrap_or(false),
            ),
            _ => {
                if stack.uses_udp_socket() {
                    (false, true)
                } else {
                    (true, false)
                }
            }
        }
    }

    pub fn dedicated(&self) -> bool {
        self.checked_stack()
            .is_some_and(|s| s.listener == Listener::Dedicated)
    }

    pub fn uses_nginx(&self) -> bool {
        self.checked_stack()
            .is_some_and(|s| s.listener == Listener::SharedHttps)
    }

    pub fn owns_tls(&self) -> bool {
        self.checked_stack().is_some_and(Stack::owns_tls)
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires.is_some_and(|exp| exp > 0 && now_unix >= exp)
    }

    pub fn is_effective_enabled(&self, now_unix: u64) -> bool {
        self.enabled && !self.is_expired(now_unix)
    }

    pub fn port(&self, c: &Config) -> u16 {
        let Some(stack) = self.checked_stack() else {
            return 0;
        };
        match stack.listener {
            Listener::Dedicated => self.port,
            Listener::SharedHttps => c.ports.https,
            Listener::Namespace => 0,
            Listener::Fallback => c
                .management
                .as_ref()
                .and_then(|m| {
                    self.fallback_parent
                        .and_then(|parent| m.inbounds.get(&parent))
                })
                .map_or(0, |parent| parent.port),
        }
    }
}

pub const ALLOWED_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "ios",
    "safari",
    "edge",
    "android",
    "qq",
    "360",
    "random",
    "randomized",
];

pub const REALITY_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "ios",
    "safari",
    "edge",
    "android",
    "random",
    "randomized",
];

pub const ALLOWED_ALPNS: &[&str] = &["h3", "h2", "http/1.1"];

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum HostSecurity {
    /// Inherit security mode (`none` | `tls` | `reality`) directly from the target `Inbound`.
    #[default]
    Same,
    /// Client dials TLS (e.g. CDN / reverse-proxy front terminating TLS in front of a TLS or HTTP-proxyable plaintext inbound).
    Tls,
    /// Client dials XTLS REALITY (valid ONLY when target inbound's stack security is `Security::Reality`).
    Reality,
    /// Client dials plaintext (valid ONLY when target inbound's stack security is `Security::None`).
    None,
}

impl HostSecurity {
    pub const fn is_same(&self) -> bool {
        matches!(self, Self::Same)
    }

    pub fn allowed_for_stack(stack: Stack) -> Vec<Self> {
        if matches!(stack.transport, Transport::Tunnel | Transport::Tun) {
            return Vec::new();
        }
        if matches!(
            stack.transport,
            Transport::Hysteria | Transport::Tuic | Transport::Masque
        ) {
            return vec![Self::Same, Self::Tls];
        }
        if matches!(
            stack.transport,
            Transport::Raw
                | Transport::Ws
                | Transport::Xhttp
                | Transport::Grpc
                | Transport::Httpupgrade
        ) {
            return match stack.security {
                Security::None | Security::Tls => vec![Self::Same, Self::Tls, Self::None],
                Security::Reality => {
                    if matches!(
                        stack.transport,
                        Transport::Raw | Transport::Xhttp | Transport::Grpc
                    ) {
                        vec![Self::Same, Self::Reality]
                    } else {
                        vec![Self::Same]
                    }
                }
            };
        }
        vec![Self::Same, Self::None]
    }

    pub fn allowed_for_protocol_stack(protocol: Protocol, stack: Stack) -> Vec<Self> {
        if matches!(protocol, Protocol::Tunnel | Protocol::Tun)
            || matches!(stack.transport, Transport::Tunnel | Transport::Tun)
        {
            return Vec::new();
        }
        if matches!(
            protocol,
            Protocol::Shadowsocks
                | Protocol::Shadowsocks2022
                | Protocol::Wireguard
                | Protocol::Amneziawg
                | Protocol::Mtproto
        ) || stack.transport == Transport::Mkcp
        {
            return vec![Self::Same, Self::None];
        }
        if matches!(
            protocol,
            Protocol::Hysteria2 | Protocol::Tuic | Protocol::Masque
        ) {
            return vec![Self::Same, Self::Tls];
        }
        match stack.security {
            Security::None | Security::Tls => vec![Self::Same, Self::Tls, Self::None],
            Security::Reality => {
                if matches!(
                    protocol,
                    Protocol::Vless | Protocol::Trojan | Protocol::Reality
                ) && matches!(
                    stack.transport,
                    Transport::Raw | Transport::Xhttp | Transport::Grpc
                ) {
                    vec![Self::Same, Self::Reality]
                } else {
                    vec![Self::Same]
                }
            }
        }
    }
}

/// Parse a `Host.addresses` entry supporting optional `:port` and `[ipv6]:port` forms:
/// - `domain.com` -> `("domain.com", fallback_port)`
/// - `domain.com:8080` -> `("domain.com", 8080)`
/// - `104.16.1.1:443` -> `("104.16.1.1", 443)`
/// - `[2606:4700::1]:8443` -> `("2606:4700::1", 8443)`
/// - `2606:4700::1` -> `("2606:4700::1", fallback_port)`
pub fn parse_host_address_entry(
    entry: &str,
    fallback_port: u16,
) -> Result<(String, u16), DomainError> {
    if entry.is_empty()
        || entry.len() > 265
        || entry
            .chars()
            .any(|ch| ch.is_ascii_whitespace() || ch.is_control())
    {
        return Err(DomainError::validation("invalid host address"));
    }

    let valid_unicast_ip = |ip: IpAddr| {
        !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
    };

    let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
        let (ip_str, after) = rest
            .split_once(']')
            .ok_or_else(|| DomainError::validation("invalid bracketed ipv6 host address"))?;
        let v6: std::net::Ipv6Addr = ip_str
            .parse()
            .map_err(|_| DomainError::validation("invalid ipv6 host address"))?;
        if !valid_unicast_ip(IpAddr::V6(v6)) {
            return Err(DomainError::validation("invalid host address"));
        }
        let port = if after.is_empty() {
            fallback_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| DomainError::validation("invalid host address port"))?;
            if p == 0 {
                return Err(DomainError::validation("host address port must be nonzero"));
            }
            p
        } else {
            return Err(DomainError::validation(
                "invalid bracketed ipv6 host address",
            ));
        };
        (ip_str.to_owned(), port)
    } else if entry.matches(':').count() > 1 {
        let v6: std::net::Ipv6Addr = entry
            .parse()
            .map_err(|_| DomainError::validation("invalid ipv6 host address"))?;
        if !valid_unicast_ip(IpAddr::V6(v6)) {
            return Err(DomainError::validation("invalid host address"));
        }
        (entry.to_owned(), fallback_port)
    } else if let Some((host_part, port_part)) = entry.split_once(':') {
        let p: u16 = port_part
            .parse()
            .map_err(|_| DomainError::validation("invalid host address port"))?;
        if p == 0 || host_part.is_empty() {
            return Err(DomainError::validation("invalid host address"));
        }
        let normalized = if let Ok(ip) = host_part.parse::<IpAddr>() {
            if !valid_unicast_ip(ip) {
                return Err(DomainError::validation("invalid host address"));
            }
            host_part.to_owned()
        } else {
            let lower = host_part.to_ascii_lowercase();
            if !config::domain(&lower) {
                return Err(DomainError::validation("invalid host address"));
            }
            lower
        };
        (normalized, p)
    } else {
        let normalized = if let Ok(ip) = entry.parse::<IpAddr>() {
            if !valid_unicast_ip(ip) {
                return Err(DomainError::validation("invalid host address"));
            }
            entry.to_owned()
        } else {
            let lower = entry.to_ascii_lowercase();
            if !config::domain(&lower) {
                return Err(DomainError::validation("invalid host address"));
            }
            lower
        };
        (normalized, fallback_port)
    };

    if port == 0 {
        return Err(DomainError::validation("host address port must be nonzero"));
    }
    Ok((host, port))
}

/// Resolve the effective SNI for a `(Host, target, addr_host)` projection:
/// `host.sni` -> `target.default_sni` -> `addr_host` (when DNS domain) -> `c.node.domain`.
pub fn resolve_host_effective_sni<'a>(
    c: &'a Config,
    host: &'a Host,
    target: &'a InboundTargetSpec,
    addr_host: &'a str,
) -> &'a str {
    if !host.sni.is_empty() {
        host.sni.as_str()
    } else if !target.default_sni.is_empty() {
        target.default_sni.as_str()
    } else if !addr_host.is_empty() && addr_host.parse::<IpAddr>().is_err() {
        addr_host
    } else {
        c.node.domain.as_str()
    }
}

const fn default_host_true() -> bool {
    true
}

fn default_host_node() -> String {
    LOCAL_NODE_ID.to_owned()
}

const fn default_host_weight() -> u32 {
    1
}

const fn is_default_host_weight(w: &u32) -> bool {
    *w == 1
}

fn default_host_formats() -> BTreeSet<Format> {
    BTreeSet::from([Format::Xray, Format::Mihomo])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub remark: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_host_node")]
    pub node: String,
    /// `"xhttp"` | `"ws"` | `"reality"` | canonical `<inbound-uuid>`.
    pub inbound: String,
    pub addresses: Vec<String>,
    pub port: u16,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_host_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub host_header: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub order: u16,
    #[serde(default)]
    pub mihomo_ip_version: IpVersion,
    #[serde(default = "default_host_true")]
    pub mihomo_udp: bool,
    #[serde(default = "default_host_formats")]
    pub formats: BTreeSet<Format>,

    /// Edge/CDN security override (`same` [default], `tls`, `reality`, `none`).
    #[serde(default, skip_serializing_if = "HostSecurity::is_same")]
    pub security: HostSecurity,

    /// Relative SWRR scheduling weight (`0` = manual-only / excluded from `nodectl Auto` load-balance group; `1..=10000` = active load-balance weight).
    #[serde(
        default = "default_host_weight",
        skip_serializing_if = "is_default_host_weight"
    )]
    pub weight: u32,

    /// Per-Host XHTTP framing override (e.g. CDN front `packet-up`/`auto` vs direct `stream-one`).
    /// Valid only when target inbound transport is `Transport::Xhttp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<XhttpMode>,

    /// Per-Host XTLS REALITY `spx` (`spiderX`) crawler path (e.g. `"/"`).
    /// Valid only when effective security is `Security::Reality`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_spider_x: Option<String>,

    /// Optional explicit X25519 public key override (32-byte URL-safe-no-pad base64) for external/NAT REALITY fronts.
    /// Defaults to local `Secrets::public_key()` when `None`. Valid only when effective security is `Security::Reality`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,

    /// Optional explicit REALITY `shortId` override (`0..=16` even-length lowercase hex chars; `""` allowed for empty SID).
    /// Defaults to local `Secrets::reality_short_id` when `None`. Valid only when effective security is `Security::Reality`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,

    /// Optional leaf/CA certificate SHA-256 fingerprint (`pcs` / `pinnedPeerCertSha256`, 64 hex chars)
    /// for IP-cert or private-CA pinning without `allowInsecure`. Valid only when effective security is `Security::Tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_peer_cert_sha256: Option<String>,

    /// Optional per-Host client mux hint (`mux.enabled` in Xray / `smux.enabled` in Mihomo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_enabled: Option<bool>,

    /// When `true`, excludes this host from default subscription exports while still allowing explicit single-host share-link/QR inspection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,

    /// Optional display remark template (`<= 160` chars) supporting `{REMARK}`, `{PROTOCOL}`, `{NODE}`, `{HOST}`, `{ADDRESS}`, `{PORT}`, `{USERNAME}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark_template: Option<String>,

    /// Optional raw JSON object string for Xray `xhttpSettings.extra` and Share URI `&extra=...` (`<= 2048` bytes; XHTTP transport only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_extra: Option<String>,

    /// Optional TLS ECH config list (`<= 1024` non-whitespace ASCII chars; TLS security only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_config_list: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundTargetSpec {
    pub id: String,
    pub builtin: bool,
    pub remark: String,
    pub protocol: Protocol,
    pub stack: Stack,
    pub port: u16,
    pub path: String,
    pub default_sni: String,
    pub xhttp_mode: Option<XhttpMode>,
    pub flow: Option<VlessFlow>,
    pub vless_encryption: bool,
    pub enabled: bool,
    pub expires: Option<u64>,
    pub protocol_settings: Option<InboundProtocolSettings>,
    pub transport_settings: Option<InboundTransportSettings>,
}

impl InboundTargetSpec {
    pub fn is_effective_enabled(&self, now_unix: u64) -> bool {
        self.enabled && !self.expires.is_some_and(|exp| exp > 0 && now_unix >= exp)
    }
}

impl Host {
    pub fn resolve_security(&self, target: &InboundTargetSpec) -> Result<Security, DomainError> {
        if matches!(target.stack.transport, Transport::Tunnel | Transport::Tun) {
            return Err(DomainError::validation(
                "host target protocol does not support client hosts",
            ));
        }
        let allowed = HostSecurity::allowed_for_protocol_stack(target.protocol, target.stack);
        if !allowed.contains(&self.security) {
            return Err(DomainError::validation("invalid_host_security_override"));
        }
        Ok(match self.security {
            HostSecurity::Same => {
                if target.stack.listener == Listener::SharedHttps {
                    Security::Tls
                } else {
                    target.stack.security
                }
            }
            HostSecurity::Tls => Security::Tls,
            HostSecurity::Reality => Security::Reality,
            HostSecurity::None => Security::None,
        })
    }

    /// Resolve the fallback port when an address entry omits `:port`.
    /// `host.port == 0` inherits `target.port` (or `c.ports.https` / `443` when `SharedHttps` or `eff_sec == Tls` and `target.port == 0`).
    pub fn fallback_port(&self, c: &Config, target: &InboundTargetSpec, eff_sec: Security) -> u16 {
        if self.port > 0 {
            self.port
        } else if target.port > 0 {
            target.port
        } else if target.stack.listener == Listener::SharedHttps || eff_sec == Security::Tls {
            if c.ports.https > 0 {
                c.ports.https
            } else {
                443
            }
        } else {
            0
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum IpVersion {
    #[default]
    Dual,
    Ipv4,
    Ipv6,
    Ipv4Prefer,
    Ipv6Prefer,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Xray,
    Mihomo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    #[schemars(with = "BTreeSet<String>")]
    pub inbounds: BTreeSet<Uuid>,
    #[schemars(with = "BTreeSet<String>")]
    pub hosts: BTreeSet<Uuid>,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InboundSecretPatch {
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
    #[serde(
        default,
        alias = "vless_encryption",
        skip_serializing_if = "Option::is_none"
    )]
    pub vless_encryption_key: Option<EncryptionPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_server_keys: Option<String>,
}

impl std::fmt::Debug for InboundSecretPatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundSecretPatch")
            .field(
                "client_uuid",
                &self.client_uuid.as_ref().map(|_| "<redacted>"),
            )
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("ss_method", &self.ss_method)
            .field(
                "reality_private_key",
                &self.reality_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "reality_short_id",
                &self.reality_short_id.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "vless_encryption_key",
                &self.vless_encryption_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "wg_private_key",
                &self.wg_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "mldsa65_seed",
                &self.mldsa65_seed.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "ech_server_keys",
                &self.ech_server_keys.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

pub const ALLOWED_SS_AEAD_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];

pub const ALLOWED_SS2022_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

pub const ALLOWED_SS_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

impl InboundSecretPatch {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(uuid_str) = &self.client_uuid {
            Uuid::parse_str(uuid_str.trim())
                .map_err(|_| DomainError::validation("invalid inbound secret client_uuid"))?;
        }
        if let Some(pw) = &self.password {
            let trimmed = pw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                return Err(DomainError::validation("invalid inbound secret password"));
            }
        }
        if let Some(method) = &self.ss_method
            && !ALLOWED_SS_METHODS.contains(&method.trim())
        {
            return Err(DomainError::validation("unsupported shadowsocks method"));
        }
        if let Some(method) = self.ss_method.as_deref().map(str::trim)
            && method.starts_with("2022-blake3-")
            && let Some(pw) = self.password.as_deref().map(str::trim)
        {
            let expected_len = match method {
                "2022-blake3-aes-128-gcm" => 16usize,
                "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32usize,
                _ => {
                    return Err(DomainError::validation(
                        "unsupported shadowsocks-2022 method",
                    ));
                }
            };
            let decoded = BASE64_STANDARD.decode(pw).map_err(|_| {
                DomainError::validation("shadowsocks-2022 password must be valid standard base64")
            })?;
            if decoded.len() != expected_len {
                return Err(DomainError::validation(format!(
                    "shadowsocks-2022 password for `{method}` must decode to {expected_len} bytes"
                )));
            }
        }
        if let Some(priv_key) = &self.reality_private_key {
            config::key_bytes(priv_key.trim())?;
        }
        if let Some(sid) = &self.reality_short_id {
            let trimmed = sid.trim();
            if trimmed.len() > 16
                || !trimmed.len().is_multiple_of(2)
                || hex::decode(trimmed).is_err()
            {
                return Err(DomainError::validation(
                    "invalid inbound secret reality_short_id",
                ));
            }
        }
        if let Some(pair) = &self.vless_encryption_key {
            let dec = pair.decryption.trim();
            let enc = pair.encryption.trim();
            if dec.is_empty()
                || enc.is_empty()
                || dec.chars().any(|c| c.is_whitespace() || c.is_control())
                || enc.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(DomainError::validation(
                    "invalid inbound secret vless_encryption_key",
                ));
            }
        }
        if let Some(wg) = &self.wg_private_key {
            let trimmed = wg.trim();
            let decoded = BASE64_STANDARD
                .decode(trimmed)
                .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
                .map_err(|_| {
                    DomainError::validation("invalid inbound secret wg_private_key encoding")
                })?;
            if decoded.len() != 32 || decoded.iter().all(|&b| b == 0) {
                return Err(DomainError::validation(
                    "inbound secret wg_private_key must be a nonzero 32-byte key",
                ));
            }
        }
        if let Some(seed) = &self.mldsa65_seed {
            let trimmed = seed.trim();
            let decoded = URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
                DomainError::validation("invalid inbound secret mldsa65_seed encoding")
            })?;
            if decoded.len() != 32 || decoded.iter().all(|&b| b == 0) {
                return Err(DomainError::validation(
                    "inbound secret mldsa65_seed must be a nonzero 32-byte URL-safe base64 seed",
                ));
            }
        }
        if let Some(keys) = &self.ech_server_keys {
            let trimmed = keys.trim();
            if trimmed.is_empty()
                || trimmed.len() > 8192
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(DomainError::validation(
                    "invalid inbound secret ech_server_keys",
                ));
            }
        }
        Ok(())
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CatalogueEdit {
    Inbound {
        id: Option<Uuid>,
        value: Option<Inbound>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secrets: Option<InboundSecretPatch>,
    },
    Host {
        id: Option<Uuid>,
        value: Option<Host>,
    },
    Group {
        id: Option<Uuid>,
        value: Option<Group>,
    },
    Upstream {
        id: Option<Uuid>,
        value: Option<Upstream>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schema(value_type = Option<Object>)]
        credential: Option<Credential>,
        clear_credential: Option<bool>,
    },
    Rule {
        id: Option<Uuid>,
        value: Option<Rule>,
    },
    BuiltinInbound {
        target: BuiltinInboundKind,
        patch: BuiltinInboundPatch,
    },
    ReorderHosts {
        order: Vec<Uuid>,
    },
    SubSortMode {
        mode: SubSortMode,
    },
}

fn parse_xhttp_mode(s: &str) -> XhttpMode {
    match s {
        "auto" => XhttpMode::Auto,
        "packet-up" => XhttpMode::PacketUp,
        "stream-up" => XhttpMode::StreamUp,
        _ => XhttpMode::StreamOne,
    }
}

fn remap_legacy_inbound_ref(inbound: &str) -> String {
    match inbound {
        "xhttp" | "ws" | "reality" => seed_inbound_uuid(inbound).to_string(),
        other => other.to_owned(),
    }
}

/// Synthesize a unified `Catalogue` from legacy v1 `Config` fields when `materialized_builtins`
/// is not yet set, or return the persisted `Catalogue` verbatim once materialized.
pub fn adapt_legacy_v1_to_catalogue(c: &Config) -> Catalogue {
    if let Some(m) = &c.management
        && m.materialized_builtins
    {
        return m.clone();
    }

    let mut cat = c.management.clone().unwrap_or_default();
    let encrypted = c.encrypted();

    let reality_server_names: Vec<String> =
        c.sans().into_iter().filter(|s| !s.is_empty()).collect();
    let reality_server_names = (!reality_server_names.is_empty()).then_some(reality_server_names);
    let reality_target = Some(format!("127.0.0.1:{}", c.ports.https));

    let defaults = [
        (
            seed_inbound_uuid("xhttp"),
            Inbound {
                remark: "XHTTP (Shared 443)".to_owned(),
                protocol: Protocol::Vless,
                path: c.transport.xhttp.path.clone(),
                port: 0,
                enabled: true,
                transport: Some(Transport::Xhttp),
                security: Some(Security::Tls),
                listener: Some(Listener::SharedHttps),
                xhttp_mode: Some(parse_xhttp_mode(&c.transport.xhttp.mode)),
                flow: None,
                vless_encryption: Some(encrypted),
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("vless-xhttp".to_owned()),
                uds_socket: Some(c.transport.xhttp.socket.clone()),
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        ),
        (
            seed_inbound_uuid("ws"),
            Inbound {
                remark: "WebSocket (Shared 443)".to_owned(),
                protocol: Protocol::Vless,
                path: c.transport.ws.path.clone(),
                port: 0,
                enabled: true,
                transport: Some(Transport::Ws),
                security: Some(Security::Tls),
                listener: Some(Listener::SharedHttps),
                xhttp_mode: None,
                flow: None,
                vless_encryption: Some(encrypted),
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("vless-ws".to_owned()),
                uds_socket: Some(c.transport.ws.socket.clone()),
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        ),
        (
            seed_inbound_uuid("reality"),
            Inbound {
                remark: "XTLS REALITY".to_owned(),
                protocol: Protocol::Vless,
                path: c.transport.reality.path.clone(),
                port: c.ports.reality,
                enabled: true,
                transport: Some(Transport::Xhttp),
                security: Some(Security::Reality),
                listener: Some(Listener::Dedicated),
                xhttp_mode: Some(parse_xhttp_mode(&c.transport.reality.mode)),
                flow: None,
                vless_encryption: Some(encrypted),
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("vless-reality".to_owned()),
                uds_socket: None,
                reality_server_names,
                reality_target,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        ),
    ];

    for (uid, ib) in defaults {
        cat.inbounds.entry(uid).or_insert(ib);
    }

    if cat.hosts.is_empty() {
        for (_, det_uuid, mut host) in materialize_default_hosts(c) {
            host.inbound = remap_legacy_inbound_ref(&host.inbound);
            cat.hosts.insert(det_uuid, host);
        }
    } else {
        for host in cat.hosts.values_mut() {
            host.inbound = remap_legacy_inbound_ref(&host.inbound);
        }
    }

    cat
}

/// Persistently materialize legacy v1 built-in inbounds & hosts into `c.management`
/// and mark `materialized_builtins = true` so subsequent edits or deletions stick.
pub fn materialize_legacy_v1_into_catalogue(c: &mut Config) {
    if c.management
        .as_ref()
        .is_some_and(|m| m.materialized_builtins)
    {
        return;
    }
    let mut cat = adapt_legacy_v1_to_catalogue(c);
    for host in cat.hosts.values_mut() {
        host.inbound = remap_legacy_inbound_ref(&host.inbound);
    }
    cat.materialized_builtins = true;
    c.management = Some(cat);
}

impl Catalogue {
    pub fn has_target(&self, id: &str) -> bool {
        if self.materialized_builtins {
            let uid = match id {
                "xhttp" | "ws" | "reality" => seed_inbound_uuid(id),
                other => match Uuid::parse_str(other) {
                    Ok(u) => u,
                    Err(_) => return false,
                },
            };
            return self.inbounds.contains_key(&uid);
        }
        if matches!(id, "xhttp" | "ws" | "reality") {
            return true;
        }
        Uuid::parse_str(id)
            .ok()
            .is_some_and(|uid| self.inbounds.contains_key(&uid))
    }

    pub fn resolve_inbound_target(c: &Config, target: &str) -> Option<InboundTargetSpec> {
        let uid = match target {
            "xhttp" | "ws" | "reality" => seed_inbound_uuid(target),
            other => Uuid::parse_str(other).ok()?,
        };
        let build_spec = |ib: &Inbound| -> Option<InboundTargetSpec> {
            let stack = ib.checked_stack()?;
            let default_sni = match stack.security {
                Security::Reality => ib
                    .reality_server_names
                    .as_ref()
                    .and_then(|v| {
                        if builtin_slot_for_uuid(uid) == Some(BuiltinInboundKind::Reality)
                            && v.contains(&c.node.reality_domain)
                        {
                            Some(c.node.reality_domain.clone())
                        } else {
                            v.iter()
                                .find(|n| n.parse::<IpAddr>().is_err())
                                .or_else(|| v.first())
                                .cloned()
                        }
                    })
                    .unwrap_or_else(|| c.node.reality_domain.clone()),
                Security::Tls => c.node.domain.clone(),
                Security::None => String::new(),
            };
            Some(InboundTargetSpec {
                id: uid.to_string(),
                builtin: builtin_slot_for_uuid(uid).is_some(),
                remark: ib.remark.clone(),
                protocol: ib.protocol,
                stack,
                port: ib.port(c),
                path: ib.path.clone(),
                default_sni,
                xhttp_mode: ib
                    .xhttp_mode
                    .or_else(|| (stack.transport == Transport::Xhttp).then_some(XhttpMode::Auto)),
                flow: ib.flow,
                vless_encryption: ib.vless_encryption.unwrap_or(false),
                enabled: ib.enabled,
                expires: ib.expires,
                protocol_settings: ib.protocol_settings.clone(),
                transport_settings: ib.transport_settings.clone(),
            })
        };

        if let Some(m) = &c.management
            && m.materialized_builtins
        {
            return m.inbounds.get(&uid).and_then(build_spec);
        }
        let adapted = adapt_legacy_v1_to_catalogue(c);
        adapted.inbounds.get(&uid).and_then(build_spec)
    }
}

impl CatalogueEdit {
    pub fn apply(self, config: &mut Config, secrets: &mut Secrets) -> Result<bool, DomainError> {
        let (_, _, _, secrets_changed) = self.apply_returning_id(config, secrets)?;
        Ok(secrets_changed)
    }

    /// Apply this edit and return `(kind, resource_uuid, deleted, secrets_changed)`.
    pub fn apply_returning_id(
        self,
        config: &mut Config,
        secrets: &mut Secrets,
    ) -> Result<(String, Uuid, bool, bool), DomainError> {
        fn update<T>(
            rows: &mut BTreeMap<Uuid, T>,
            id: Option<Uuid>,
            value: Option<T>,
        ) -> Result<(Uuid, bool), DomainError> {
            if let Some(uid) = id
                && uid.is_nil()
            {
                return Err(DomainError::validation("nil resource id is not permitted"));
            }
            if let Some(value) = value {
                let id = id.unwrap_or_else(Uuid::new_v4);
                rows.insert(id, value);
                Ok((id, false))
            } else {
                let id = id.ok_or_else(|| DomainError::new(ErrorCode::NotFound, "missing id"))?;
                if rows.remove(&id).is_none() {
                    return Err(DomainError::new(ErrorCode::NotFound, "resource not found"));
                }
                Ok((id, true))
            }
        }

        if matches!(
            self,
            Self::Inbound { .. }
                | Self::Host { .. }
                | Self::Group { .. }
                | Self::BuiltinInbound { .. }
                | Self::ReorderHosts { .. }
                | Self::SubSortMode { .. }
        ) {
            materialize_legacy_v1_into_catalogue(config);
        }

        let management = config.management.get_or_insert_with(Catalogue::default);
        let mut secrets_changed = false;
        let (kind, uid, deleted) = match self {
            Self::Inbound {
                id,
                value,
                secrets: secret_patch,
            } => {
                if let Some(patch) = &secret_patch {
                    patch.validate()?;
                }
                let (uid, deleted) = update(&mut management.inbounds, id, value)?;
                if deleted {
                    secrets_changed |= secrets.inbounds.remove(&uid).is_some();
                } else if let Some(patch) = secret_patch {
                    let slot = builtin_slot_for_uuid(uid);
                    let entry = secrets.inbounds.entry(uid).or_default();
                    if let Some(v) = patch.client_uuid {
                        let clean = v.trim().to_owned();
                        entry.client_uuid = Some(clean.clone());
                        if let Some(s) = slot {
                            match s {
                                BuiltinInboundKind::Xhttp => secrets.xhttp_uuid = clean,
                                BuiltinInboundKind::Ws => secrets.ws_uuid = clean,
                                BuiltinInboundKind::Reality => secrets.reality_uuid = clean,
                            }
                        }
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.password {
                        entry.password = Some(v.trim().to_owned());
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.ss_method {
                        entry.ss_method = Some(v.trim().to_owned());
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.reality_private_key {
                        let clean = v.trim().to_owned();
                        entry.reality_private_key = Some(clean.clone());
                        if slot == Some(BuiltinInboundKind::Reality) {
                            if secrets.master_seed.as_deref().is_none_or(str::is_empty) {
                                secrets.master_seed = Some(secrets.reality_private_key.clone());
                            }
                            secrets.reality_private_key = clean;
                        }
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.reality_short_id {
                        let clean = v.trim().to_owned();
                        entry.reality_short_id = Some(clean.clone());
                        if slot == Some(BuiltinInboundKind::Reality) {
                            secrets.reality_short_id = clean;
                        }
                        secrets_changed = true;
                    }
                    if let Some(pair) = patch.vless_encryption_key {
                        entry.vless_encryption = Some(pair.clone());
                        if let Some(s) = slot
                            && let Some(vless) = secrets.vless.as_mut()
                        {
                            match s {
                                BuiltinInboundKind::Xhttp => vless.xhttp = pair,
                                BuiltinInboundKind::Ws => vless.ws = pair,
                                BuiltinInboundKind::Reality => vless.reality = pair,
                            }
                        }
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.wg_private_key {
                        entry.wg_private_key = Some(v.trim().to_owned());
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.mldsa65_seed {
                        entry.mldsa65_seed = Some(v.trim().to_owned());
                        secrets_changed = true;
                    }
                    if let Some(v) = patch.ech_server_keys {
                        entry.ech_server_keys = Some(v.trim().to_owned());
                        secrets_changed = true;
                    }
                }
                ("inbound".to_owned(), uid, deleted)
            }
            Self::Host { id, value } => {
                let (uid, deleted) = update(&mut management.hosts, id, value)?;
                ("host".to_owned(), uid, deleted)
            }
            Self::Group { id, value } => {
                let (uid, deleted) = update(&mut management.groups, id, value)?;
                ("group".to_owned(), uid, deleted)
            }
            Self::Upstream {
                id,
                value,
                credential,
                clear_credential,
            } => {
                let (uid, deleted) = update(&mut management.upstreams, id, value)?;
                if deleted || clear_credential.unwrap_or(false) {
                    secrets_changed |= secrets.upstreams.remove(&uid).is_some();
                } else if let Some(cred) = credential {
                    secrets.upstreams.insert(uid, cred);
                    secrets_changed = true;
                }
                ("upstream".to_owned(), uid, deleted)
            }
            Self::Rule { id, value } => {
                let (uid, deleted) = update(&mut management.rules, id, value)?;
                ("rule".to_owned(), uid, deleted)
            }
            Self::BuiltinInbound { target, patch } => {
                let slot_uid = seed_inbound_uuid(target.as_str());
                if let Some(port) = patch.port {
                    match target {
                        BuiltinInboundKind::Xhttp | BuiltinInboundKind::Ws => {
                            config.ports.https = port;
                        }
                        BuiltinInboundKind::Reality => {
                            config.ports.reality = port;
                            if let Some(ib) = management.inbounds.get_mut(&slot_uid) {
                                ib.port = port;
                            }
                        }
                    }
                }
                if let Some(path) = patch.path {
                    if let Some(ib) = management.inbounds.get_mut(&slot_uid) {
                        ib.path = path.clone();
                    }
                    match target {
                        BuiltinInboundKind::Xhttp => config.transport.xhttp.path = path,
                        BuiltinInboundKind::Ws => config.transport.ws.path = path,
                        BuiltinInboundKind::Reality => config.transport.reality.path = path,
                    }
                }
                if let Some(mode) = patch.xhttp_mode {
                    match target {
                        BuiltinInboundKind::Xhttp => {
                            config.transport.xhttp.mode = mode.as_str().to_owned();
                            if let Some(ib) = management.inbounds.get_mut(&slot_uid) {
                                ib.xhttp_mode = Some(mode);
                            }
                        }
                        BuiltinInboundKind::Reality => {
                            config.transport.reality.mode = mode.as_str().to_owned();
                            if let Some(ib) = management.inbounds.get_mut(&slot_uid) {
                                ib.xhttp_mode = Some(mode);
                            }
                        }
                        BuiltinInboundKind::Ws => {
                            return Err(DomainError::validation(
                                "xhttp_mode is only valid on xhttp or reality built-in inbounds",
                            ));
                        }
                    }
                }
                if let Some(domain) = patch.reality_domain {
                    if target != BuiltinInboundKind::Reality {
                        return Err(DomainError::validation(
                            "reality_domain is only valid on reality built-in inbound",
                        ));
                    }
                    config.node.reality_domain = domain;
                    let mut updated_sans = vec![
                        config.node.domain.clone(),
                        config.node.reality_domain.clone(),
                    ];
                    updated_sans.extend(config.node.aliases.clone());
                    updated_sans.sort();
                    updated_sans.dedup();
                    if !config.node.ipv4.is_empty() {
                        updated_sans.push(config.node.ipv4.clone());
                    }
                    if !config.node.ipv6.is_empty() {
                        updated_sans.push(config.node.ipv6.clone());
                    }
                    updated_sans.retain(|s| !s.is_empty());
                    if let Some(ib) = management.inbounds.get_mut(&slot_uid)
                        && !updated_sans.is_empty()
                    {
                        ib.reality_server_names = Some(updated_sans);
                    }
                }
                if let Some(w) = patch.weights {
                    let sum = u16::from(w.xhttp_weight)
                        + u16::from(w.ws_weight)
                        + u16::from(w.reality_weight);
                    if sum != 100 {
                        return Err(DomainError::validation("client weights must sum to 100"));
                    }
                    config.clients.xhttp_weight = u32::from(w.xhttp_weight);
                    config.clients.ws_weight = u32::from(w.ws_weight);
                    config.clients.reality_weight = u32::from(w.reality_weight);
                }
                if patch.rotate_reality_keys {
                    if target != BuiltinInboundKind::Reality {
                        return Err(DomainError::validation(
                            "rotate_reality_keys is only valid on reality built-in inbound",
                        ));
                    }
                    if secrets.master_seed.as_deref().is_none_or(str::is_empty) {
                        secrets.master_seed = Some(secrets.reality_private_key.clone());
                    }
                    let (new_priv, new_sid) = generate_reality_key_and_short_id();
                    secrets.reality_private_key = new_priv.clone();
                    secrets.reality_short_id = new_sid.clone();
                    let entry = secrets.inbounds.entry(slot_uid).or_default();
                    entry.reality_private_key = Some(new_priv);
                    entry.reality_short_id = Some(new_sid);
                    secrets_changed = true;
                }
                if patch.rotate_client_uuid {
                    let fresh = Uuid::new_v4().to_string();
                    match target {
                        BuiltinInboundKind::Xhttp => secrets.xhttp_uuid = fresh.clone(),
                        BuiltinInboundKind::Ws => secrets.ws_uuid = fresh.clone(),
                        BuiltinInboundKind::Reality => secrets.reality_uuid = fresh.clone(),
                    }
                    secrets.inbounds.entry(slot_uid).or_default().client_uuid = Some(fresh);
                    secrets_changed = true;
                }
                ("builtin_inbound".to_owned(), Uuid::nil(), false)
            }
            Self::ReorderHosts { order } => {
                let mut seen = BTreeSet::new();
                for hid in &order {
                    if !seen.insert(*hid) {
                        return Err(DomainError::validation("duplicate host id in reorder"));
                    }
                    if !management.hosts.contains_key(hid) {
                        return Err(DomainError::new(
                            ErrorCode::NotFound,
                            "host not found in reorder",
                        ));
                    }
                }
                for (idx, hid) in order.iter().enumerate() {
                    if let Some(host) = management.hosts.get_mut(hid) {
                        host.order = ((idx + 1) * 10).min(u16::MAX as usize) as u16;
                    }
                }
                ("reorder_hosts".to_owned(), Uuid::nil(), false)
            }
            Self::SubSortMode { mode } => {
                management.sub_sort_mode = mode;
                ("sub_sort_mode".to_owned(), Uuid::nil(), false)
            }
        };
        Ok((kind, uid, deleted, secrets_changed))
    }
}

fn generate_reality_key_and_short_id() -> (String, String) {
    loop {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let priv_bytes = hmac_sha256(&seed, b"nodectl-reality-private-key");
        if priv_bytes == [0u8; 32] {
            continue;
        }
        let sid_bytes = hmac_sha256(&seed, b"nodectl-reality-short-id");
        let priv_b64 = URL_SAFE_NO_PAD.encode(priv_bytes);
        let short_id = hex::encode(&sid_bytes[..8]);
        return (priv_b64, short_id);
    }
}

/// Derive deterministic 32-byte HMAC-SHA256 secret material for a custom managed inbound.
///
/// Prefers the immutable `secrets.master_seed` so rotating `reality_private_key` does not
/// churn derived custom inbound credentials; falls back to `secrets.reality_private_key`
/// only for legacy `secrets.json` files without `master_seed`.
pub fn derive_inbound_secret_bytes(secrets: &Secrets, inbound_id: Uuid, purpose: &str) -> [u8; 32] {
    let key_material = secrets
        .master_seed
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&secrets.reality_private_key);
    let msg = format!("nodectl-catalogue:{purpose}:{inbound_id}");
    hmac_sha256(key_material.as_bytes(), msg.as_bytes())
}

/// Derive canonical RFC 4122 v4-layout hyphenated UUID for a custom VLESS/VMess inbound.
/// Shared by both Xray server rendering (`nodectl-dom-catalogue`) and client share URI / outbound synthesis (`nodectl-render`).
pub fn derive_inbound_uuid(secrets: &Secrets, inbound_id: Uuid) -> Uuid {
    let digest = derive_inbound_secret_bytes(secrets, inbound_id, "client");
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Derive deterministic 32-char URL-safe-no-pad password for Trojan / Hysteria2 / classic Shadowsocks inbounds.
pub fn derive_inbound_password(secrets: &Secrets, inbound_id: Uuid) -> String {
    let digest = derive_inbound_secret_bytes(secrets, inbound_id, "client");
    URL_SAFE_NO_PAD.encode(&digest[..24])
}

/// Derive deterministic 16-byte standard-base64 key for Shadowsocks-2022 (`2022-blake3-aes-128-gcm`) inbounds.
pub fn derive_inbound_ss2022_key(secrets: &Secrets, inbound_id: Uuid) -> String {
    let digest = derive_inbound_secret_bytes(secrets, inbound_id, "client");
    BASE64_STANDARD.encode(&digest[..16])
}

/// Derive deterministic X25519 REALITY `(private_key, short_id)` for a custom REALITY inbound.
pub fn derive_inbound_reality_keys(secrets: &Secrets, inbound_id: Uuid) -> (String, String) {
    let mut priv_bytes = derive_inbound_secret_bytes(secrets, inbound_id, "reality-private-key");
    if priv_bytes == [0u8; 32] {
        priv_bytes[0] = 1;
    }
    let sid_bytes = derive_inbound_secret_bytes(secrets, inbound_id, "reality-short-id");
    (
        URL_SAFE_NO_PAD.encode(priv_bytes),
        hex::encode(&sid_bytes[..8]),
    )
}

/// Resolve the active client UUID for an inbound:
/// 1. Explicit `secrets.inbounds[id].client_uuid`
/// 2. Legacy `secrets.{xhttp_uuid,ws_uuid,reality_uuid}` for deterministic built-in slots
/// 3. Deterministic `derive_inbound_uuid(secrets, id)`
pub fn resolve_inbound_client_uuid(s: &Secrets, id: Uuid) -> String {
    if let Some(v) = s
        .inbounds
        .get(&id)
        .and_then(|ib| ib.client_uuid.as_deref())
        .filter(|v| !v.is_empty())
    {
        return v.to_owned();
    }
    if let Some(slot) = builtin_slot_for_uuid(id) {
        return match slot {
            BuiltinInboundKind::Xhttp => s.xhttp_uuid.clone(),
            BuiltinInboundKind::Ws => s.ws_uuid.clone(),
            BuiltinInboundKind::Reality => s.reality_uuid.clone(),
        };
    }
    derive_inbound_uuid(s, id).to_string()
}

/// Resolve the active password for Trojan / Hysteria2 / classic Shadowsocks / HTTP / Mixed inbounds.
pub fn resolve_inbound_password(s: &Secrets, id: Uuid) -> String {
    if let Some(v) = s
        .inbounds
        .get(&id)
        .and_then(|ib| ib.password.as_deref())
        .filter(|v| !v.is_empty())
    {
        return v.to_owned();
    }
    derive_inbound_password(s, id)
}

/// Resolve the active Shadowsocks-2022 PSK for an inbound.
pub fn resolve_inbound_ss2022_key(s: &Secrets, id: Uuid) -> String {
    if let Some(v) = s
        .inbounds
        .get(&id)
        .and_then(|ib| ib.password.as_deref())
        .filter(|v| !v.is_empty())
    {
        return v.to_owned();
    }
    derive_inbound_ss2022_key(s, id)
}

/// Resolve the active REALITY `(private_key, short_id)` for an inbound:
/// 1. Explicit `secrets.inbounds[id].{reality_private_key, reality_short_id}`
/// 2. Legacy `secrets.{reality_private_key, reality_short_id}` for deterministic built-in slots
/// 3. Deterministic `derive_inbound_reality_keys(secrets, id)`
pub fn resolve_inbound_reality_keys(s: &Secrets, id: Uuid) -> (String, String) {
    let entry = s.inbounds.get(&id);
    let is_builtin = builtin_slot_for_uuid(id).is_some();
    let derived = derive_inbound_reality_keys(s, id);
    let priv_key = entry
        .and_then(|ib| ib.reality_private_key.as_deref())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if is_builtin {
                s.reality_private_key.clone()
            } else {
                derived.0
            }
        });
    let short_id = entry
        .and_then(|ib| ib.reality_short_id.as_deref())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if is_builtin {
                s.reality_short_id.clone()
            } else {
                derived.1
            }
        });
    (priv_key, short_id)
}

/// Resolve the active PQ VLESS encryption keypair for an inbound:
/// 1. Explicit `secrets.inbounds[id].vless_encryption`
/// 2. Legacy `secrets.vless.{xhttp,ws,reality}` for deterministic built-in slots
pub fn resolve_inbound_vless_pair(s: &Secrets, id: Uuid) -> Option<EncryptionPair> {
    if let Some(pair) = s
        .inbounds
        .get(&id)
        .and_then(|ib| ib.vless_encryption.as_ref())
    {
        return Some(pair.clone());
    }
    let slot = builtin_slot_for_uuid(id)?;
    s.vless
        .as_ref()
        .and_then(|v| v.pair(slot.as_str()))
        .cloned()
}

/// Resolve the active Shadowsocks cipher method for an inbound.
pub fn resolve_inbound_ss_method(s: &Secrets, id: Uuid, protocol: Protocol) -> String {
    if let Some(v) = s
        .inbounds
        .get(&id)
        .and_then(|ib| ib.ss_method.as_deref())
        .filter(|v| !v.is_empty())
    {
        return v.to_owned();
    }
    match protocol {
        Protocol::Shadowsocks2022 => "2022-blake3-aes-128-gcm".to_owned(),
        _ => "chacha20-ietf-poly1305".to_owned(),
    }
}

/// Resolve the active WireGuard private key for an inbound.
pub fn resolve_inbound_wg_private_key(s: &Secrets, id: Uuid) -> String {
    if let Some(v) = s
        .inbounds
        .get(&id)
        .and_then(|ib| ib.wg_private_key.as_deref())
        .filter(|v| !v.is_empty())
    {
        return v.to_owned();
    }
    let raw_key = derive_inbound_secret_bytes(s, id, "wireguard-key");
    URL_SAFE_NO_PAD.encode(raw_key)
}

/// Resolve the optional ML-DSA-65 seed for a REALITY inbound.
pub fn resolve_inbound_mldsa65_seed(s: &Secrets, id: Uuid) -> Option<String> {
    s.inbounds
        .get(&id)
        .and_then(|ib| ib.mldsa65_seed.as_deref())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Resolve the optional TLS ECH server keys for an inbound.
pub fn resolve_inbound_ech_server_keys(s: &Secrets, id: Uuid) -> Option<String> {
    s.inbounds
        .get(&id)
        .and_then(|ib| ib.ech_server_keys.as_deref())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Deterministically derive a SIP022 per-user PSK from an account password and SS-2022 cipher method.
pub fn derive_ss2022_user_key(account_password: &str, method: &str) -> String {
    let digest = hmac_sha256(
        b"nodectl:ss2022-user-key:v1",
        format!("{method}:{account_password}").as_bytes(),
    );
    match method {
        "2022-blake3-aes-128-gcm" => BASE64_STANDARD.encode(&digest[..16]),
        _ => BASE64_STANDARD.encode(digest),
    }
}

pub fn seed_host_uuid(slot_key: &str) -> Uuid {
    let hex_digest =
        nodectl_kernel::digest_bytes(format!("nodectl:seed-host:v1:{slot_key}").as_bytes());
    let mut bytes = [0u8; 16];
    let _ = hex::decode_to_slice(&hex_digest[..32], &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Deterministically materialize explicit `Host` records from generic `Config` transport/client fields.
pub fn materialize_default_hosts(c: &Config) -> Vec<(String, Uuid, Host)> {
    let mut fps: Vec<(&str, u32)> = c
        .clients
        .fingerprint_weights
        .iter()
        .filter(|&(_, &w)| w > 0)
        .map(|(k, &w)| (k.as_str(), w))
        .collect();
    fps.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if fps.is_empty() {
        fps.push(("chrome", 1));
    }
    let fp_sum: u128 = fps.iter().map(|(_, w)| u128::from(*w)).sum();

    enum SlotKind {
        Xhttp(String),
        Ws,
        Reality,
    }

    let mut raw_slots: Vec<(String, SlotKind, u128)> = Vec::new();
    if c.clients.xhttp_weight > 0 {
        for (fp, fp_w) in &fps {
            let key = format!("xhttp:{fp}");
            let raw_w = u128::from(c.clients.xhttp_weight).saturating_mul(u128::from(*fp_w));
            raw_slots.push((key, SlotKind::Xhttp((*fp).to_owned()), raw_w));
        }
    }
    if c.clients.ws_weight > 0 {
        let raw_w = u128::from(c.clients.ws_weight).saturating_mul(fp_sum);
        raw_slots.push(("ws:default".to_owned(), SlotKind::Ws, raw_w));
    }
    if c.clients.reality_weight > 0 {
        let raw_w = u128::from(c.clients.reality_weight).saturating_mul(fp_sum);
        raw_slots.push(("reality:default".to_owned(), SlotKind::Reality, raw_w));
    }

    let g = raw_slots
        .iter()
        .map(|(_, _, w)| *w)
        .fold(0u128, gcd_u128)
        .max(1);

    let xhttp_alpn = if c.tls.http3 && c.tls.http2 {
        vec!["h3".to_owned(), "h2".to_owned()]
    } else if c.tls.http3 {
        vec!["h3".to_owned()]
    } else if c.tls.http2 {
        vec!["h2".to_owned(), "http/1.1".to_owned()]
    } else {
        vec!["http/1.1".to_owned()]
    };
    let ws_alpn = vec!["http/1.1".to_owned()];

    let mut out = Vec::with_capacity(raw_slots.len());
    for (idx, (slot_key, kind, raw_w)) in raw_slots.into_iter().enumerate() {
        let reduced_w = ((raw_w / g) as u32).clamp(1, 10_000);
        let order = ((idx + 1) * 10) as u16;
        let det_uuid = seed_host_uuid(&slot_key);
        let host = match kind {
            SlotKind::Xhttp(fp) => Host {
                remark: format!("xhttp-{fp}"),
                description: String::new(),
                node: LOCAL_NODE_ID.to_owned(),
                inbound: "xhttp".to_owned(),
                addresses: vec![c.node.domain.clone()],
                port: c.ports.https,
                tags: vec!["seeded".to_owned(), "xhttp".to_owned(), "tls".to_owned()],
                enabled: true,
                sni: c.node.domain.clone(),
                alpn: xhttp_alpn.clone(),
                host_header: c.node.domain.clone(),
                path: c.transport.xhttp.path.clone(),
                fingerprint: fp,
                order,
                mihomo_ip_version: IpVersion::Dual,
                mihomo_udp: true,
                formats: default_host_formats(),
                security: HostSecurity::Same,
                weight: reduced_w,
                xhttp_mode: Some(XhttpMode::StreamOne),
                reality_spider_x: None,
                reality_public_key: None,
                reality_short_id: None,
                pinned_peer_cert_sha256: None,
                mux_enabled: None,
                hidden: false,
                remark_template: None,
                xhttp_extra: None,
                ech_config_list: None,
            },
            SlotKind::Ws => Host {
                remark: "ws".to_owned(),
                description: String::new(),
                node: LOCAL_NODE_ID.to_owned(),
                inbound: "ws".to_owned(),
                addresses: vec![c.node.domain.clone()],
                port: c.ports.https,
                tags: vec!["seeded".to_owned(), "ws".to_owned(), "tls".to_owned()],
                enabled: true,
                sni: c.node.domain.clone(),
                alpn: ws_alpn.clone(),
                host_header: c.node.domain.clone(),
                path: c.transport.ws.path.clone(),
                fingerprint: "chrome".to_owned(),
                order,
                mihomo_ip_version: IpVersion::Dual,
                mihomo_udp: true,
                formats: default_host_formats(),
                security: HostSecurity::Same,
                weight: reduced_w,
                xhttp_mode: None,
                reality_spider_x: None,
                reality_public_key: None,
                reality_short_id: None,
                pinned_peer_cert_sha256: None,
                mux_enabled: None,
                hidden: false,
                remark_template: None,
                xhttp_extra: None,
                ech_config_list: None,
            },
            SlotKind::Reality => Host {
                remark: "reality".to_owned(),
                description: String::new(),
                node: LOCAL_NODE_ID.to_owned(),
                inbound: "reality".to_owned(),
                addresses: vec![c.node.domain.clone()],
                port: c.ports.reality,
                tags: vec!["seeded".to_owned(), "reality".to_owned()],
                enabled: true,
                sni: c.node.reality_domain.clone(),
                alpn: Vec::new(),
                host_header: c.node.reality_domain.clone(),
                path: c.transport.reality.path.clone(),
                fingerprint: "chrome".to_owned(),
                order,
                mihomo_ip_version: IpVersion::Dual,
                mihomo_udp: true,
                formats: default_host_formats(),
                security: HostSecurity::Same,
                weight: reduced_w,
                xhttp_mode: Some(XhttpMode::StreamOne),
                reality_spider_x: None,
                reality_public_key: None,
                reality_short_id: None,
                pinned_peer_cert_sha256: None,
                mux_enabled: None,
                hidden: false,
                remark_template: None,
                xhttp_extra: None,
                ech_config_list: None,
            },
        };
        out.push((slot_key, det_uuid, host));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedDefaultHostsOutcome {
    pub already_seeded: bool,
    pub created_ids: Vec<Uuid>,
    pub updated_ids: Vec<Uuid>,
    pub skipped_ids: Vec<Uuid>,
}

/// Apply dual-key idempotent default host seeding to `config`, inserting deterministic UUIDs directly.
pub fn seed_default_hosts(config: &mut Config, overwrite: bool) -> SeedDefaultHostsOutcome {
    let had_persisted_hosts = config
        .management
        .as_ref()
        .is_some_and(|m| m.materialized_builtins || !m.hosts.is_empty());
    materialize_legacy_v1_into_catalogue(config);
    if !had_persisted_hosts && let Some(m) = config.management.as_mut() {
        m.hosts.clear();
    }

    let candidates = materialize_default_hosts(config);
    let management = config.management.get_or_insert_with(Catalogue::default);

    let mut created_ids = Vec::new();
    let mut updated_ids = Vec::new();
    let mut skipped_ids = Vec::new();

    for (_, det_uuid, mut candidate) in candidates {
        candidate.inbound = remap_legacy_inbound_ref(&candidate.inbound);
        let Ok(ib_uid) = Uuid::parse_str(&candidate.inbound) else {
            continue;
        };
        if !management.inbounds.contains_key(&ib_uid) {
            continue;
        }
        let existing_hosts = &mut management.hosts;
        let existing_match: Option<Uuid> = if existing_hosts.contains_key(&det_uuid) {
            Some(det_uuid)
        } else {
            existing_hosts
                .iter()
                .find(|(_, h)| {
                    let h_fp = if h.fingerprint.is_empty() {
                        "chrome"
                    } else {
                        h.fingerprint.as_str()
                    };
                    let h_path = if h.path.is_empty() {
                        &candidate.path
                    } else {
                        &h.path
                    };
                    h.node == LOCAL_NODE_ID
                        && h.inbound == candidate.inbound
                        && h.port == candidate.port
                        && h_fp == candidate.fingerprint
                        && h.addresses.first() == candidate.addresses.first()
                        && h_path == &candidate.path
                })
                .map(|(uid, _)| *uid)
        };

        if overwrite {
            match existing_hosts.entry(det_uuid) {
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    e.insert(candidate);
                    updated_ids.push(det_uuid);
                }
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(candidate);
                    created_ids.push(det_uuid);
                }
            }
        } else if let Some(existing_id) = existing_match {
            skipped_ids.push(existing_id);
        } else {
            existing_hosts.insert(det_uuid, candidate);
            created_ids.push(det_uuid);
        }
    }

    let already_seeded = created_ids.is_empty() && updated_ids.is_empty();
    SeedDefaultHostsOutcome {
        already_seeded,
        created_ids,
        updated_ids,
        skipped_ids,
    }
}

fn is_clean_http_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && !path
            .chars()
            .any(|ch| ch.is_ascii_whitespace() || ch == '#' || ch.is_control())
}

fn is_clean_grpc_service_path(path: &str) -> bool {
    path.len() <= 128
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'_' | b'-'))
}

fn normalize_listen_ip(listen: Option<&str>) -> Option<IpAddr> {
    let raw = listen?.trim();
    if raw.is_empty() {
        return None;
    }
    let ip: IpAddr = raw.parse().ok()?;
    if ip.is_unspecified() { None } else { Some(ip) }
}

fn register_bind(
    table: &mut BTreeMap<u16, Vec<Option<IpAddr>>>,
    listen: Option<IpAddr>,
    port: u16,
) -> bool {
    let entry = table.entry(port).or_default();
    if entry
        .iter()
        .any(|existing| existing.is_none() || listen.is_none() || *existing == listen)
    {
        return false;
    }
    entry.push(listen);
    true
}

pub fn validate_catalogue(c: &Config) -> Result<(), DomainError> {
    let Some(m) = &c.management else {
        return Ok(());
    };
    if m.inbounds.len() > 64 || m.hosts.len() > 128 || m.groups.len() > 64 {
        return Err(DomainError::validation("catalogue item limit exceeded"));
    }
    let reserved = &c.effective_policy().reserved_ports;
    let mut tcp_ports: BTreeMap<u16, Vec<Option<IpAddr>>> = BTreeMap::new();
    let _ = register_bind(&mut tcp_ports, None, c.ports.http);
    let _ = register_bind(&mut tcp_ports, None, c.ports.https);
    if !m.materialized_builtins {
        let _ = register_bind(&mut tcp_ports, None, c.ports.reality);
    }
    if let Some(web) = &c.web_services {
        let _ = register_bind(&mut tcp_ports, None, web.librespeed_port);
        let _ = register_bind(&mut tcp_ports, None, web.openlist_port);
    }
    let mut udp_ports: BTreeMap<u16, Vec<Option<IpAddr>>> = BTreeMap::new();
    if c.tls.http3 {
        let _ = register_bind(&mut udp_ports, None, c.ports.https);
    }
    let mut paths: Vec<String> = if m.materialized_builtins {
        Vec::new()
    } else {
        vec![
            c.transport.xhttp.path.clone(),
            c.transport.ws.path.clone(),
            c.transport.reality.path.clone(),
        ]
    };
    let mut uds_sockets: BTreeSet<String> = if m.materialized_builtins {
        BTreeSet::new()
    } else {
        BTreeSet::from([
            c.transport.xhttp.socket.clone(),
            c.transport.ws.socket.clone(),
        ])
    };
    let mut inbound_tags: BTreeSet<String> = BTreeSet::from(["api".to_owned()]);
    if !m.materialized_builtins {
        inbound_tags.insert("vless-xhttp".to_owned());
        inbound_tags.insert("vless-ws".to_owned());
        inbound_tags.insert("vless-reality".to_owned());
    }

    for (&id, inbound) in &m.inbounds {
        if id.is_nil() || inbound.remark.trim().is_empty() || inbound.remark.len() > 120 {
            return Err(DomainError::validation("invalid inbound id or remark"));
        }
        let stack = inbound
            .checked_stack()
            .ok_or_else(|| DomainError::validation("unsupported protocol/transport stack"))?;
        if inbound.xhttp_mode.is_some() && stack.transport != Transport::Xhttp {
            return Err(DomainError::validation(
                "inbound xhttp_mode is only valid on xhttp transport",
            ));
        }
        // Backward compatibility: legacy v0.34-v0.36 materialized node.toml files persisted
        // `flow = "vision"` on XHTTP/WS/XHTTP-REALITY inbounds. The Xray inbound compiler and
        // all 4 subscription exporters strictly gate `xtls-rprx-vision` to VLESS + Raw + (Tls|Reality),
        // so stale `flow = "vision"` values on other stacks are safely ignored rather than
        // rejecting existing on-disk configs during in-place upgrades (`verify_binary`).
        if inbound.fallback_parent.is_some() && stack.listener != Listener::Fallback {
            return Err(DomainError::validation(
                "fallback_parent is only valid on fallback listener",
            ));
        }
        if let Some(tag) = &inbound.tag
            && (tag.is_empty()
                || tag.len() > 64
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        {
            return Err(DomainError::validation("invalid inbound tag"));
        }
        let eff_tag = inbound
            .tag
            .clone()
            .unwrap_or_else(|| format!("managed-{}", id.simple()));
        if !inbound_tags.insert(eff_tag) {
            return Err(DomainError::validation("duplicate or reserved inbound tag"));
        }
        if let Some(sock) = &inbound.uds_socket {
            if !matches!(stack.listener, Listener::SharedHttps | Listener::Dedicated) {
                return Err(DomainError::validation(
                    "uds_socket is only valid on shared-https or dedicated listener",
                ));
            }
            let safe_prefix = sock.starts_with("/tmp/")
                || sock.starts_with("/run/xray/")
                || sock.starts_with("/run/nodectl-xray/");
            let safe_suffix = sock.ends_with(".sock") || sock.ends_with(".socket");
            if !config::abs_path(sock)
                || sock.len() >= 100
                || !safe_prefix
                || sock.contains("..")
                || !safe_suffix
            {
                return Err(DomainError::validation("invalid inbound uds_socket"));
            }
        }
        if let Some(names) = &inbound.reality_server_names {
            if stack.security != Security::Reality {
                return Err(DomainError::validation(
                    "reality_server_names is only valid on reality security",
                ));
            }
            if names.is_empty()
                || names.len() > 32
                || !names
                    .iter()
                    .all(|n| config::domain(n) || n.parse::<IpAddr>().is_ok())
            {
                return Err(DomainError::validation("invalid reality_server_names"));
            }
        }
        if let Some(target) = &inbound.reality_target {
            if stack.security != Security::Reality {
                return Err(DomainError::validation(
                    "reality_target is only valid on reality security",
                ));
            }
            if target.is_empty()
                || target.len() > 256
                || target
                    .chars()
                    .any(|ch| ch.is_ascii_whitespace() || ch.is_control())
            {
                return Err(DomainError::validation("invalid reality_target"));
            }
        }
        if let Some(xver) = inbound.xver
            && xver > 2
        {
            return Err(DomainError::validation("inbound xver must be 0, 1, or 2"));
        }
        if let Some(listen) = &inbound.listen
            && listen.parse::<IpAddr>().is_err()
        {
            return Err(DomainError::validation(
                "inbound listen must be a valid IP address",
            ));
        }
        if let Some(overrides) = &inbound.sniffing_override {
            const ALLOWED_SNIFF: &[&str] = &["http", "tls", "quic", "fakedns", "fakedns+others"];
            if overrides.len() > 8
                || !overrides
                    .iter()
                    .all(|s| ALLOWED_SNIFF.contains(&s.as_str()))
            {
                return Err(DomainError::validation("invalid inbound sniffing_override"));
            }
        }
        if let Some(extra) = &inbound.stream_extra {
            if extra.len() > 4096 {
                return Err(DomainError::validation("stream_extra exceeds 4096 bytes"));
            }
            match serde_json::from_str::<Value>(extra) {
                Ok(Value::Object(map)) => {
                    if map.contains_key("network") || map.contains_key("security") {
                        return Err(DomainError::validation(
                            "stream_extra cannot overwrite network or security",
                        ));
                    }
                    validate_stream_extra_value(&Value::Object(map), 0)?;
                }
                _ => {
                    return Err(DomainError::validation(
                        "stream_extra must be a valid JSON object",
                    ));
                }
            }
        }
        if inbound.sniffing_domains_excluded.len() > 64
            || !inbound.sniffing_domains_excluded.iter().all(|s| {
                !s.is_empty()
                    && s.len() <= 256
                    && !s.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            })
        {
            return Err(DomainError::validation(
                "invalid inbound sniffing_domains_excluded",
            ));
        }
        if inbound.sniffing_ips_excluded.len() > 64
            || !inbound.sniffing_ips_excluded.iter().all(|s| {
                !s.is_empty()
                    && s.len() <= 256
                    && !s.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            })
        {
            return Err(DomainError::validation(
                "invalid inbound sniffing_ips_excluded",
            ));
        }
        if let Some(ps) = &inbound.protocol_settings {
            validate_protocol_settings(inbound, ps)?;
        }
        if let Some(ts) = &inbound.transport_settings {
            validate_transport_settings(stack, ts)?;
        }
        if let Some(ss) = &inbound.security_settings {
            validate_security_settings(stack, ss)?;
        }
        if let Some(tunnel) = &inbound.tunnel {
            tunnel.validate()?;
        }
        if let Some(tun) = &inbound.tun {
            tun.validate()?;
        }
        let dedicated_uds = stack.listener == Listener::Dedicated
            && inbound.uds_socket.as_deref().is_some_and(|s| !s.is_empty());
        if stack.listener == Listener::Dedicated {
            if dedicated_uds {
                if inbound.port != 0 {
                    return Err(DomainError::validation(
                        "dedicated listener with uds_socket requires port 0",
                    ));
                }
                let sock = inbound.uds_socket.clone().unwrap_or_default();
                if !uds_sockets.insert(sock) {
                    return Err(DomainError::validation("duplicate inbound uds_socket"));
                }
            } else {
                if inbound.port == 0 {
                    return Err(DomainError::validation(
                        "dedicated listener requires nonzero port",
                    ));
                }
                if reserved.contains(&inbound.port) {
                    return Err(DomainError::policy(
                        ErrorCode::ReservedPort,
                        "inbound port collides with reserved host port",
                    ));
                }
            }
        }
        if stack.listener == Listener::Fallback {
            let parent_valid = inbound
                .fallback_parent
                .and_then(|pid| m.inbounds.get(&pid))
                .and_then(Inbound::checked_stack)
                .is_some_and(|ps| {
                    ps.listener == Listener::Dedicated
                        && matches!(ps.security, Security::Tls | Security::Reality)
                });
            if !parent_valid {
                return Err(DomainError::validation(
                    "fallback inbound requires an existing dedicated TLS or REALITY parent inbound",
                ));
            }
        }
        if stack.listener == Listener::SharedHttps {
            if !is_clean_http_path(&inbound.path) || inbound.path == "/" {
                return Err(DomainError::validation("invalid shared-https inbound path"));
            }
            const RESERVED_SHARED_PREFIXES: &[&str] =
                &["/nc/", "/nodes/", "/admin/", "/.well-known/"];
            if RESERVED_SHARED_PREFIXES
                .iter()
                .any(|prefix| config::overlap(prefix, &inbound.path))
            {
                return Err(DomainError::validation(
                    "shared-https inbound path collides with reserved system prefix",
                ));
            }
            if paths.iter().any(|p| config::overlap(p, &inbound.path)) {
                return Err(DomainError::validation(
                    "inbound path overlaps existing route",
                ));
            }
            paths.push(inbound.path.clone());
            let eff_sock = inbound
                .uds_socket
                .clone()
                .unwrap_or_else(|| format!("/tmp/nodectl-ib-{}.sock", id.simple()));
            if !uds_sockets.insert(eff_sock) {
                return Err(DomainError::validation("duplicate inbound uds_socket"));
            }
        } else {
            if !inbound.path.is_empty() {
                let path_ok = if stack.transport == Transport::Grpc {
                    is_clean_grpc_service_path(&inbound.path)
                } else {
                    is_clean_http_path(&inbound.path)
                };
                if !path_ok {
                    return Err(DomainError::validation("invalid inbound path"));
                }
            }
            if stack.listener == Listener::Dedicated && !dedicated_uds {
                let listen_ip = if let Some(explicit) = inbound.listen.as_deref() {
                    normalize_listen_ip(Some(explicit))
                } else if inbound.protocol == Protocol::Tunnel {
                    inbound
                        .tunnel
                        .as_ref()
                        .map(|t| t.listen)
                        .filter(|ip| !ip.is_unspecified())
                } else {
                    None
                };
                let (uses_tcp, uses_udp) = inbound.uses_tcp_udp(stack);
                if uses_tcp && !register_bind(&mut tcp_ports, listen_ip, inbound.port) {
                    return Err(DomainError::validation("duplicate TCP inbound port"));
                }
                if uses_udp && !register_bind(&mut udp_ports, listen_ip, inbound.port) {
                    return Err(DomainError::validation("duplicate UDP inbound port"));
                }
            }
        }
    }

    for (&id, host) in &m.hosts {
        if id.is_nil()
            || host.remark.trim().is_empty()
            || host.remark.len() > 120
            || host.remark.chars().any(char::is_control)
        {
            return Err(DomainError::validation("invalid host id or remark"));
        }
        if host.description.len() > 512 || host.description.chars().any(char::is_control) {
            return Err(DomainError::validation("invalid host description"));
        }
        if host.node.trim().is_empty()
            || host.node.len() > 64
            || !host
                .node
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(DomainError::validation("invalid host node identifier"));
        }
        let target = Catalogue::resolve_inbound_target(c, &host.inbound)
            .ok_or_else(|| DomainError::validation("host references an unknown inbound"))?;
        if matches!(target.protocol, Protocol::Tunnel | Protocol::Tun) {
            return Err(DomainError::validation(
                "host target protocol does not support client hosts",
            ));
        }
        let eff_sec = host.resolve_security(&target)?;
        let fallback_port = host.fallback_port(c, &target, eff_sec);
        if host.addresses.is_empty() || host.addresses.len() > 16 {
            return Err(DomainError::validation("invalid host address"));
        }
        let mut parsed_hosts = Vec::with_capacity(host.addresses.len());
        for addr in &host.addresses {
            let (addr_host, _addr_port) = parse_host_address_entry(addr, fallback_port)?;
            parsed_hosts.push(addr_host);
        }
        if host.weight > 10_000 {
            return Err(DomainError::validation("host weight exceeds maximum 10000"));
        }
        if host.tags.len() > 16
            || !host.tags.iter().all(|t| {
                (1..=32).contains(&t.len())
                    && t.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                    })
            })
        {
            return Err(DomainError::validation("invalid host tags"));
        }

        // SNI validation
        if eff_sec == Security::None {
            if !host.sni.is_empty() {
                return Err(DomainError::validation("plaintext host must not set sni"));
            }
        } else if !host.sni.is_empty() {
            if !config::domain(&host.sni) {
                return Err(DomainError::validation("invalid host sni"));
            }
        } else if target.default_sni.is_empty()
            && !parsed_hosts.iter().any(|h| h.parse::<IpAddr>().is_err())
            && c.node.domain.trim().is_empty()
        {
            return Err(DomainError::validation("tls/reality host requires sni"));
        }

        // ALPN validation
        if eff_sec != Security::Tls {
            if !host.alpn.is_empty() {
                return Err(DomainError::validation("alpn is only valid for TLS hosts"));
            }
        } else {
            if host.alpn.len() > 3 {
                return Err(DomainError::validation("too many host alpn entries"));
            }
            let mut seen = BTreeSet::new();
            for proto in &host.alpn {
                if !ALLOWED_ALPNS.contains(&proto.as_str()) || !seen.insert(proto.as_str()) {
                    return Err(DomainError::validation("invalid or duplicate host alpn"));
                }
            }
        }

        // Fingerprint validation
        if eff_sec == Security::None {
            if !host.fingerprint.is_empty() {
                return Err(DomainError::validation(
                    "plaintext host must not set fingerprint",
                ));
            }
        } else if !host.fingerprint.is_empty() {
            if !ALLOWED_FINGERPRINTS.contains(&host.fingerprint.as_str()) {
                return Err(DomainError::validation("invalid host fingerprint"));
            }
            if eff_sec == Security::Reality
                && !REALITY_FINGERPRINTS.contains(&host.fingerprint.as_str())
            {
                return Err(DomainError::validation(
                    "REALITY requires X25519MLKEM768-capable uTLS fingerprint",
                ));
            }
        }

        // Path, Host header, and XHTTP mode validation
        if !host.path.is_empty() {
            if target.stack.transport == Transport::Grpc {
                if host.path.len() > 128
                    || !host.path.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'_' | b'-')
                    })
                {
                    return Err(DomainError::validation("invalid gRPC serviceName path"));
                }
            } else if !host.path.starts_with('/')
                || host.path.len() > 256
                || host
                    .path
                    .chars()
                    .any(|ch| ch.is_ascii_whitespace() || ch == '#' || ch.is_control())
            {
                return Err(DomainError::validation("invalid host path"));
            }
        }
        if !host.host_header.is_empty() {
            if !config::domain(&host.host_header) {
                return Err(DomainError::validation("invalid host_header domain"));
            }
            if !matches!(
                target.stack.transport,
                Transport::Xhttp
                    | Transport::Ws
                    | Transport::Httpupgrade
                    | Transport::Raw
                    | Transport::Grpc
            ) {
                return Err(DomainError::validation(
                    "host_header unsupported on non-HTTP transport",
                ));
            }
        }
        if host.xhttp_mode.is_some() && target.stack.transport != Transport::Xhttp {
            return Err(DomainError::validation(
                "xhttp_mode is only valid on xhttp transport",
            ));
        }

        // REALITY & cert-pinning overrides
        if eff_sec != Security::Reality
            && (host.reality_spider_x.is_some()
                || host.reality_public_key.is_some()
                || host.reality_short_id.is_some())
        {
            return Err(DomainError::validation(
                "REALITY parameters set on non-REALITY host",
            ));
        }
        if let Some(spx) = &host.reality_spider_x
            && (!spx.starts_with('/')
                || spx.len() > 128
                || spx
                    .chars()
                    .any(|ch| ch.is_ascii_whitespace() || ch.is_control()))
        {
            return Err(DomainError::validation("invalid reality_spider_x"));
        }
        if let Some(pbk) = &host.reality_public_key {
            config::key_bytes(pbk)?;
        }
        if let Some(sid) = &host.reality_short_id
            && (sid.len() > 16 || !sid.len().is_multiple_of(2) || hex::decode(sid).is_err())
        {
            return Err(DomainError::validation("invalid reality_short_id"));
        }
        if let Some(pcs) = &host.pinned_peer_cert_sha256 {
            if eff_sec != Security::Tls {
                return Err(DomainError::validation(
                    "pinned_peer_cert_sha256 is only valid for TLS hosts",
                ));
            }
            if pcs.len() != 64 || !pcs.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(DomainError::validation(
                    "pinned_peer_cert_sha256 must be 64 hex chars",
                ));
            }
        }
        if let Some(tpl) = &host.remark_template
            && (tpl.chars().count() > 160 || tpl.chars().any(char::is_control))
        {
            return Err(DomainError::validation("invalid host remark_template"));
        }
        if let Some(extra) = &host.xhttp_extra {
            if target.stack.transport != Transport::Xhttp {
                return Err(DomainError::validation(
                    "xhttp_extra is only valid on xhttp transport",
                ));
            }
            if extra.len() > 2048 {
                return Err(DomainError::validation("xhttp_extra exceeds 2048 bytes"));
            }
            match serde_json::from_str::<Value>(extra) {
                Ok(Value::Object(_)) => {}
                _ => {
                    return Err(DomainError::validation(
                        "xhttp_extra must be a valid JSON object",
                    ));
                }
            }
        }
        if let Some(ech) = &host.ech_config_list {
            if eff_sec != Security::Tls {
                return Err(DomainError::validation(
                    "ech_config_list is only valid for TLS hosts",
                ));
            }
            if ech.is_empty() || ech.len() > 1024 || !ech.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(DomainError::validation("invalid host ech_config_list"));
            }
        }
    }

    for (&id, group) in &m.groups {
        if id.is_nil() || group.name.trim().is_empty() || group.name.len() > 120 {
            return Err(DomainError::validation("invalid group id or name"));
        }
        if !group.inbounds.iter().all(|i| m.inbounds.contains_key(i))
            || !group.hosts.iter().all(|h| m.hosts.contains_key(h))
        {
            return Err(DomainError::validation(
                "group references an unknown inbound or host",
            ));
        }
    }
    Ok(())
}

fn validate_stream_extra_value(val: &Value, depth: usize) -> Result<(), DomainError> {
    if depth > 8 {
        return Err(DomainError::validation(
            "stream_extra nesting exceeds maximum depth",
        ));
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "allowInsecure" || k == "echForceQuery" {
                    return Err(DomainError::validation(format!(
                        "stream_extra contains removed Xray v26 key `{k}`"
                    )));
                }
                if k == "security" && v.as_str() == Some("xtls") {
                    return Err(DomainError::validation(
                        "stream_extra contains removed Xray v26 security `xtls`",
                    ));
                }
                if k == "network"
                    && v.as_str().is_some_and(|n| {
                        matches!(n, "h2" | "h3" | "http" | "quic" | "domainsocket")
                    })
                {
                    return Err(DomainError::validation(
                        "stream_extra contains removed Xray v26 transport network",
                    ));
                }
                validate_stream_extra_value(v, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                validate_stream_extra_value(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_hy2_udphop(hop: &HysteriaUdphop) -> Result<(), DomainError> {
    let ports = hop.ports.trim();
    if ports.is_empty() || ports.len() > 128 {
        return Err(DomainError::validation("invalid hy2_udphop.ports"));
    }
    for segment in ports.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            return Err(DomainError::validation("invalid hy2_udphop.ports segment"));
        }
        if let Some((start_s, end_s)) = seg.split_once('-') {
            let start: u16 = start_s
                .parse()
                .map_err(|_| DomainError::validation("invalid hy2_udphop port range start"))?;
            let end: u16 = end_s
                .parse()
                .map_err(|_| DomainError::validation("invalid hy2_udphop port range end"))?;
            if start == 0 || end < start {
                return Err(DomainError::validation("invalid hy2_udphop port range"));
            }
        } else {
            let port: u16 = seg
                .parse()
                .map_err(|_| DomainError::validation("invalid hy2_udphop port"))?;
            if port == 0 {
                return Err(DomainError::validation("invalid hy2_udphop port 0"));
            }
        }
    }
    if let Some(interval) = &hop.interval {
        let iv = interval.trim();
        if iv.is_empty()
            || iv.len() > 32
            || !iv
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b's'))
        {
            return Err(DomainError::validation("invalid hy2_udphop.interval"));
        }
    }
    Ok(())
}

fn validate_fallback_dest(dest: &str) -> Result<(), DomainError> {
    if dest.is_empty()
        || dest.len() > 256
        || dest.chars().any(|c| c.is_whitespace() || c.is_control())
        || dest.starts_with('@')
    {
        return Err(DomainError::validation("invalid fallback dest"));
    }
    if let Ok(port) = dest.parse::<u16>() {
        if port == 0 {
            return Err(DomainError::validation(
                "fallback dest port must be 1..=65535",
            ));
        }
        return Ok(());
    }
    if dest.starts_with('/') {
        if !config::abs_path(dest) || config::overlap(dest, "/run/nodectl") {
            return Err(DomainError::validation(
                "invalid or forbidden fallback UDS dest path",
            ));
        }
        return Ok(());
    }
    // Must be `host:port` (supporting `[ipv6]:port`, `ipv4:port`, or `hostname:port`).
    let (host, port_str) = if let Some(rest) = dest.strip_prefix('[') {
        let (ip_str, after) = rest
            .split_once("]:")
            .ok_or_else(|| DomainError::validation("invalid fallback dest"))?;
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(DomainError::validation("invalid fallback dest ipv6 host"));
        }
        (ip_str, after)
    } else {
        dest.rsplit_once(':')
            .ok_or_else(|| DomainError::validation("invalid fallback dest"))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| DomainError::validation("invalid fallback dest port"))?;
    if port == 0 || host.is_empty() {
        return Err(DomainError::validation("invalid fallback dest"));
    }
    let valid_host = host.parse::<IpAddr>().is_ok()
        || host.eq_ignore_ascii_case("localhost")
        || config::domain(&host.to_ascii_lowercase());
    if !valid_host {
        return Err(DomainError::validation("invalid fallback dest host"));
    }
    Ok(())
}

fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_private()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

fn validate_hy2_masquerade_url(u: &str) -> Result<(), DomainError> {
    if u.len() > 256 || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DomainError::validation(
            "hy2_masquerade kind=proxy requires valid http(s) url",
        ));
    }
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or_else(|| {
            DomainError::validation("hy2_masquerade kind=proxy requires valid http(s) url")
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::validation(
            "hy2_masquerade kind=proxy requires valid http(s) url",
        ));
    }
    let host_raw = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip_str, tail) = bracketed.split_once(']').ok_or_else(|| {
            DomainError::validation("hy2_masquerade kind=proxy has malformed IPv6 authority")
        })?;
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':').ok_or_else(|| {
                DomainError::validation("hy2_masquerade kind=proxy has malformed port")
            })?;
            let port: u16 = port_str.parse().map_err(|_| {
                DomainError::validation("hy2_masquerade kind=proxy has malformed port")
            })?;
            if port == 0 {
                return Err(DomainError::validation(
                    "hy2_masquerade kind=proxy port must be nonzero",
                ));
            }
        }
        ip_str
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| DomainError::validation("hy2_masquerade kind=proxy has malformed port"))?;
        if port == 0 {
            return Err(DomainError::validation(
                "hy2_masquerade kind=proxy port must be nonzero",
            ));
        }
        h
    } else {
        authority
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") {
        return Err(DomainError::validation(
            "hy2_masquerade kind=proxy forbids loopback/internal host",
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ssrf_ip(ip) {
            return Err(DomainError::validation(
                "hy2_masquerade kind=proxy forbids loopback, link-local, unspecified, or RFC1918 IP",
            ));
        }
    } else if !config::domain(&host) {
        return Err(DomainError::validation(
            "hy2_masquerade kind=proxy requires a valid public hostname or IP",
        ));
    }
    Ok(())
}

fn validate_hy2_masquerade_dir(dir: &str) -> Result<(), DomainError> {
    if !config::abs_path(dir) {
        return Err(DomainError::validation(
            "hy2_masquerade kind=file requires absolute dir path",
        ));
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/etc",
        "/proc",
        "/sys",
        "/root",
        "/run",
        "/var/lib/nodectl",
        "/boot",
        "/dev",
    ];
    if FORBIDDEN_PREFIXES.iter().any(|p| config::overlap(dir, p)) {
        return Err(DomainError::validation(
            "hy2_masquerade kind=file forbids sensitive system directory",
        ));
    }
    Ok(())
}

fn validate_protocol_settings(
    inbound: &Inbound,
    ps: &InboundProtocolSettings,
) -> Result<(), DomainError> {
    let proto = inbound.protocol;

    if ps.testseed.is_some() && proto != Protocol::Vless {
        return Err(DomainError::validation(
            "protocol_settings.testseed is only valid on vless",
        ));
    }

    if !ps.fallbacks.is_empty() {
        if !proto.supports_fallbacks() {
            return Err(DomainError::validation(
                "protocol_settings.fallbacks is not supported on this protocol",
            ));
        }
        if inbound.vless_encryption == Some(true) {
            return Err(DomainError::validation(
                "protocol_settings.fallbacks is forbidden when vless_encryption is enabled",
            ));
        }
        if ps.fallbacks.len() > 32 {
            return Err(DomainError::validation(
                "protocol_settings.fallbacks exceeds maximum of 32",
            ));
        }
        for fb in &ps.fallbacks {
            validate_fallback_dest(fb.dest.trim())?;
            if let Some(xver) = fb.xver
                && xver > 2
            {
                return Err(DomainError::validation("fallback xver must be 0, 1, or 2"));
            }
            if let Some(name) = &fb.name
                && (name.len() > 256 || name.chars().any(char::is_control))
            {
                return Err(DomainError::validation("invalid fallback name"));
            }
            if let Some(alpn) = &fb.alpn
                && (alpn.len() > 64 || alpn.chars().any(char::is_control))
            {
                return Err(DomainError::validation("invalid fallback alpn"));
            }
            if let Some(path) = &fb.path
                && !path.is_empty()
                && (!path.starts_with('/')
                    || path.len() > 256
                    || path.chars().any(|c| c.is_whitespace() || c.is_control()))
            {
                return Err(DomainError::validation("invalid fallback path"));
            }
        }
    }

    if ps.default_level.is_some() && proto != Protocol::Vmess {
        return Err(DomainError::validation(
            "protocol_settings.default_level is only valid on vmess",
        ));
    }

    if let Some(method) = &ps.ss_method {
        if !matches!(proto, Protocol::Shadowsocks | Protocol::Shadowsocks2022) {
            return Err(DomainError::validation(
                "protocol_settings.ss_method is only valid on shadowsocks protocols",
            ));
        }
        let m = method.trim();
        if m.eq_ignore_ascii_case("none") || m.eq_ignore_ascii_case("plain") {
            return Err(DomainError::validation(
                "shadowsocks cipher `none`/`plain` is removed in Xray v26",
            ));
        }
        match proto {
            Protocol::Shadowsocks if !ALLOWED_SS_AEAD_METHODS.contains(&m) => {
                return Err(DomainError::validation(
                    "unsupported classic shadowsocks AEAD cipher",
                ));
            }
            Protocol::Shadowsocks2022 if !ALLOWED_SS2022_METHODS.contains(&m) => {
                return Err(DomainError::validation(
                    "shadowsocks-2022 requires a 2022-blake3-* cipher",
                ));
            }
            _ => {}
        }
    }
    if ps.ss_network.is_some()
        && !matches!(proto, Protocol::Shadowsocks | Protocol::Shadowsocks2022)
    {
        return Err(DomainError::validation(
            "protocol_settings.ss_network is only valid on shadowsocks protocols",
        ));
    }

    let has_wg = ps.wg_mtu.is_some()
        || !ps.wg_addresses.is_empty()
        || ps.wg_reserved.is_some()
        || ps.wg_no_kernel_tun.is_some()
        || ps.wg_remote_dns.is_some()
        || !ps.wg_peers.is_empty();
    if has_wg {
        if proto != Protocol::Wireguard {
            return Err(DomainError::validation(
                "protocol_settings.wg_* fields are only valid on wireguard",
            ));
        }
        if let Some(mtu) = ps.wg_mtu
            && !(576..=9000).contains(&mtu)
        {
            return Err(DomainError::validation(
                "wireguard mtu must be in 576..=9000",
            ));
        }
        if ps.wg_addresses.len() > 16
            || !ps
                .wg_addresses
                .iter()
                .all(|a| egress::read_cidr(a).is_some())
        {
            return Err(DomainError::validation("invalid wireguard wg_addresses"));
        }
        if ps.wg_peers.len() > 64 {
            return Err(DomainError::validation("wireguard wg_peers exceeds 64"));
        }
        for peer in &ps.wg_peers {
            let pk = peer.public_key.trim();
            if pk.is_empty()
                || pk.len() > 128
                || pk.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(DomainError::validation("invalid wireguard peer public_key"));
            }
        }
    }

    let has_hy2 = ps.hy2_udp_idle_timeout_secs.is_some()
        || ps.hy2_masquerade.is_some()
        || ps.hy2_salamander_password.is_some()
        || ps.hy2_udphop.is_some()
        || ps.hy2_congestion.is_some()
        || ps.hy2_brutal_up_mbps.is_some()
        || ps.hy2_brutal_down_mbps.is_some();
    if has_hy2 {
        if proto != Protocol::Hysteria2 {
            return Err(DomainError::validation(
                "protocol_settings.hy2_* fields are only valid on hysteria2",
            ));
        }
        if let Some(hop) = &ps.hy2_udphop {
            validate_hy2_udphop(hop)?;
        }
        if let Some(masq) = &ps.hy2_masquerade {
            match masq.kind {
                HysteriaMasqueradeKind::File => {
                    let dir = masq.dir.as_deref().ok_or_else(|| {
                        DomainError::validation(
                            "hy2_masquerade kind=file requires absolute dir path",
                        )
                    })?;
                    validate_hy2_masquerade_dir(dir)?;
                }
                HysteriaMasqueradeKind::Proxy => {
                    let url = masq.url.as_deref().ok_or_else(|| {
                        DomainError::validation(
                            "hy2_masquerade kind=proxy requires valid http(s) url",
                        )
                    })?;
                    validate_hy2_masquerade_url(url)?;
                }
                HysteriaMasqueradeKind::None | HysteriaMasqueradeKind::String => {}
            }
        }
    }

    if !ps.accounts.is_empty() {
        if !matches!(proto, Protocol::Http | Protocol::Mixed) {
            return Err(DomainError::validation(
                "protocol_settings.accounts is only valid on http or mixed",
            ));
        }
        if ps.accounts.len() > 128
            || !ps.accounts.iter().all(|a| {
                !a.user.is_empty()
                    && !a.pass.is_empty()
                    && a.user.len() <= 128
                    && a.pass.len() <= 256
                    && !a.user.chars().any(char::is_control)
                    && !a.pass.chars().any(char::is_control)
            })
        {
            return Err(DomainError::validation("invalid proxy accounts"));
        }
    }
    if ps.http_allow_transparent.is_some() && proto != Protocol::Http {
        return Err(DomainError::validation(
            "protocol_settings.http_allow_transparent is only valid on http",
        ));
    }
    if (ps.mixed_auth.is_some() || ps.mixed_udp.is_some() || ps.mixed_ip.is_some())
        && proto != Protocol::Mixed
    {
        return Err(DomainError::validation(
            "protocol_settings.mixed_* fields are only valid on mixed",
        ));
    }
    if let Some(ip) = &ps.mixed_ip
        && ip.parse::<IpAddr>().is_err()
    {
        return Err(DomainError::validation(
            "protocol_settings.mixed_ip must be a valid IP address",
        ));
    }
    if ps.user_level.is_some()
        && !matches!(
            proto,
            Protocol::Http | Protocol::Mixed | Protocol::Tunnel | Protocol::Tun
        )
    {
        return Err(DomainError::validation(
            "protocol_settings.user_level is only valid on http, mixed, tunnel, or tun",
        ));
    }
    if (ps.tunnel_follow_redirect.is_some() || !ps.tunnel_port_map.is_empty())
        && proto != Protocol::Tunnel
    {
        return Err(DomainError::validation(
            "protocol_settings.tunnel_* fields are only valid on tunnel",
        ));
    }
    if (!ps.masque_addresses.is_empty() || ps.masque_mtu.is_some()) && proto != Protocol::Masque {
        return Err(DomainError::validation(
            "protocol_settings.masque_* fields are only valid on masque",
        ));
    }
    if (ps.tun_mtu.is_some()
        || !ps.tun_dns.is_empty()
        || !ps.tun_auto_system_routing.is_empty()
        || ps.tun_auto_outbounds_interface.is_some())
        && proto != Protocol::Tun
    {
        return Err(DomainError::validation(
            "protocol_settings.tun_* fields are only valid on tun",
        ));
    }
    if (ps.tuic_congestion_control.is_some()
        || ps.tuic_zero_rtt_handshake.is_some()
        || !ps.tuic_alpn.is_empty())
        && proto != Protocol::Tuic
    {
        return Err(DomainError::validation(
            "protocol_settings.tuic_* fields are only valid on tuic",
        ));
    }
    let has_awg = ps.awg_jc.is_some()
        || ps.awg_jmin.is_some()
        || ps.awg_jmax.is_some()
        || ps.awg_s1.is_some()
        || ps.awg_s2.is_some()
        || ps.awg_h1.is_some()
        || ps.awg_h2.is_some()
        || ps.awg_h3.is_some()
        || ps.awg_h4.is_some()
        || ps.awg_mtu.is_some()
        || ps.awg_subnet.is_some();
    if has_awg && proto != Protocol::Amneziawg {
        return Err(DomainError::validation(
            "protocol_settings.awg_* fields are only valid on amneziawg",
        ));
    }
    let has_mtproto = ps.mtproto_fake_tls_domain.is_some()
        || ps.mtproto_max_connections.is_some()
        || ps.mtproto_accept_proxy_protocol.is_some();
    if has_mtproto && proto != Protocol::Mtproto {
        return Err(DomainError::validation(
            "protocol_settings.mtproto_* fields are only valid on mtproto",
        ));
    }

    Ok(())
}

fn validate_transport_settings(
    stack: Stack,
    ts: &InboundTransportSettings,
) -> Result<(), DomainError> {
    if ts.raw_http_header.is_some() && stack.transport != Transport::Raw {
        return Err(DomainError::validation(
            "transport_settings.raw_http_header is only valid on raw transport",
        ));
    }

    let has_xhttp = ts.x_padding_bytes.is_some()
        || ts.no_grpc_header.is_some()
        || ts.no_sse_header.is_some()
        || ts.sc_max_each_post_bytes.is_some()
        || ts.sc_min_posts_interval_ms.is_some()
        || ts.sc_max_buffered_posts.is_some()
        || ts.sc_stream_up_server_secs.is_some()
        || ts.server_max_header_bytes.is_some()
        || ts.xmux.is_some();
    if has_xhttp && stack.transport != Transport::Xhttp {
        return Err(DomainError::validation(
            "transport_settings xhttp/xmux fields are only valid on xhttp transport",
        ));
    }

    if ts.ws_heartbeat_period.is_some() && stack.transport != Transport::Ws {
        return Err(DomainError::validation(
            "transport_settings.ws_heartbeat_period is only valid on ws transport",
        ));
    }

    let has_grpc = ts.grpc_service_name.is_some()
        || ts.grpc_authority.is_some()
        || ts.grpc_multi_mode.is_some()
        || ts.grpc_idle_timeout.is_some()
        || ts.grpc_health_check_timeout.is_some()
        || ts.grpc_permit_without_stream.is_some()
        || ts.grpc_initial_windows_size.is_some();
    if has_grpc && stack.transport != Transport::Grpc {
        return Err(DomainError::validation(
            "transport_settings.grpc_* fields are only valid on grpc transport",
        ));
    }

    let has_kcp = ts.kcp_mtu.is_some()
        || ts.kcp_tti.is_some()
        || ts.kcp_uplink_capacity.is_some()
        || ts.kcp_downlink_capacity.is_some()
        || ts.kcp_cwnd_multiplier.is_some()
        || ts.kcp_max_sending_window.is_some()
        || ts.kcp_header_type.is_some()
        || ts.kcp_seed.is_some();
    if has_kcp && stack.transport != Transport::Mkcp {
        return Err(DomainError::validation(
            "transport_settings.kcp_* fields are only valid on mkcp transport",
        ));
    }

    if let Some(sockopt) = &ts.sockopt {
        if let Some(tproxy) = &sockopt.tproxy
            && !matches!(tproxy.as_str(), "off" | "tproxy" | "redirect")
        {
            return Err(DomainError::validation(
                "sockopt.tproxy must be one of off, tproxy, redirect",
            ));
        }
        if let Some(ds) = &sockopt.domain_strategy {
            const ALLOWED_DS: &[&str] = &[
                "AsIs",
                "UseIP",
                "UseIPv4",
                "UseIPv6",
                "UseIPv4v6",
                "UseIPv6v4",
                "ForceIP",
                "ForceIPv4",
                "ForceIPv6",
                "ForceIPv4v6",
                "ForceIPv6v4",
            ];
            if !ALLOWED_DS.contains(&ds.as_str()) {
                return Err(DomainError::validation("invalid sockopt.domain_strategy"));
            }
        }
        if sockopt.trusted_x_forwarded_for.len() > 32
            || !sockopt.trusted_x_forwarded_for.iter().all(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && !s.chars().any(|c| c.is_whitespace() || c.is_control())
            })
        {
            return Err(DomainError::validation(
                "invalid sockopt.trusted_x_forwarded_for",
            ));
        }
    }

    Ok(())
}

fn validate_security_settings(
    stack: Stack,
    ss: &InboundSecuritySettings,
) -> Result<(), DomainError> {
    let has_tls = ss.tls_server_name.is_some()
        || !ss.tls_alpn.is_empty()
        || ss.tls_min_version.is_some()
        || ss.tls_max_version.is_some()
        || ss.tls_cipher_suites.is_some()
        || !ss.tls_curve_preferences.is_empty()
        || ss.tls_reject_unknown_sni.is_some()
        || ss.tls_enable_session_resumption.is_some()
        || ss.tls_cert_file.is_some()
        || ss.tls_key_file.is_some()
        || ss.tls_ocsp_stapling.is_some();
    if has_tls {
        if stack.security != Security::Tls {
            return Err(DomainError::validation(
                "security_settings.tls_* fields are only valid on tls security",
            ));
        }
        if ss.tls_cert_file.is_some() != ss.tls_key_file.is_some() {
            return Err(DomainError::validation(
                "tls_cert_file and tls_key_file must be provided together",
            ));
        }
        if let (Some(cert), Some(key)) = (&ss.tls_cert_file, &ss.tls_key_file)
            && !(config::abs_path(cert) && config::abs_path(key))
        {
            return Err(DomainError::validation(
                "tls_cert_file and tls_key_file must be safe absolute Linux paths",
            ));
        }
        let parse_tls_ver = |v: &str| -> Result<u8, DomainError> {
            match v {
                "1.2" => Ok(12),
                "1.3" => Ok(13),
                _ => Err(DomainError::validation(
                    "tls_min_version/tls_max_version must be `1.2` or `1.3`",
                )),
            }
        };
        let min_v = ss
            .tls_min_version
            .as_deref()
            .map(parse_tls_ver)
            .transpose()?;
        let max_v = ss
            .tls_max_version
            .as_deref()
            .map(parse_tls_ver)
            .transpose()?;
        if let (Some(min), Some(max)) = (min_v, max_v)
            && min > max
        {
            return Err(DomainError::validation(
                "tls_min_version must be <= tls_max_version",
            ));
        }
        if ss.tls_alpn.len() > 4
            || !ss
                .tls_alpn
                .iter()
                .all(|a| ALLOWED_ALPNS.contains(&a.as_str()))
        {
            return Err(DomainError::validation(
                "invalid security_settings.tls_alpn",
            ));
        }
    }

    let has_reality = ss.reality_show.is_some()
        || ss.reality_min_client_ver.is_some()
        || ss.reality_max_client_ver.is_some()
        || ss.reality_max_time_diff.is_some()
        || ss.reality_spider_x.is_some()
        || ss.reality_limit_fallback_upload.is_some()
        || ss.reality_limit_fallback_download.is_some();
    if has_reality {
        if stack.security != Security::Reality {
            return Err(DomainError::validation(
                "security_settings.reality_* fields are only valid on reality security",
            ));
        }
        if let Some(spx) = &ss.reality_spider_x
            && (!spx.starts_with('/')
                || spx.len() > 128
                || spx.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(DomainError::validation(
                "invalid security_settings.reality_spider_x",
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp, Website, Ws,
        Xhttp,
    };

    fn sample_cfg() -> Config {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        fp.insert("firefox".into(), 3);
        fp.insert("ios".into(), 2);
        fp.insert("qq".into(), 1);
        Config {
            schema_version: 1,
            node: Node {
                domain: "speedtest.example.com".into(),
                aliases: vec![],
                reality_domain: "files.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/site".into(),
                reserved_paths: vec![],
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log/nodectl".into(),
            },
            vless: None,
            cn_warp: None,
            web_services: None,
            distribution: None,
            auth_portal: None,
            shared_console: false,
            management: None,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        }
    }

    #[test]
    fn seed_host_uuids_match_canonical_vectors() {
        assert_eq!(
            seed_host_uuid("xhttp:chrome").to_string(),
            "ce4a091a-956d-4ee8-8d4d-b8db71019e92"
        );
        assert_eq!(
            seed_host_uuid("xhttp:firefox").to_string(),
            "d8790296-1ac2-4ad6-a818-d459257d2311"
        );
        assert_eq!(
            seed_host_uuid("xhttp:ios").to_string(),
            "cf75c067-0f04-4cdc-b966-8de0ab028cf9"
        );
        assert_eq!(
            seed_host_uuid("xhttp:qq").to_string(),
            "c16dfdb2-9ca7-442c-b181-f37f7221f47e"
        );
        assert_eq!(
            seed_host_uuid("ws:default").to_string(),
            "1653f4b8-ea4e-4738-a09c-ad338b666e93"
        );
        assert_eq!(
            seed_host_uuid("reality:default").to_string(),
            "71f58b53-ca85-47f8-9e5c-a58599e4c28a"
        );
    }

    #[test]
    fn seed_default_hosts_produces_exact_swrr_weights_and_is_idempotent() {
        let mut cfg = sample_cfg();
        let first = seed_default_hosts(&mut cfg, false);
        assert!(!first.already_seeded);
        assert_eq!(first.created_ids.len(), 6);
        assert!(first.updated_ids.is_empty());
        assert!(first.skipped_ids.is_empty());
        validate_catalogue(&cfg).expect("seeded hosts must pass validate_catalogue");

        let (weights, first_host_clone) = {
            let m = cfg.management.as_ref().unwrap();
            let mut ordered: Vec<&Host> = m.hosts.values().collect();
            ordered.sort_by_key(|h| h.order);
            let weights: Vec<u32> = ordered.iter().map(|h| h.weight).collect();
            (weights, ordered[0].clone())
        };
        assert_eq!(weights, vec![80, 48, 32, 16, 33, 11]);
        assert_eq!(weights.iter().sum::<u32>(), 220);

        // Second call without overwrite is a pure no-op
        let second = seed_default_hosts(&mut cfg, false);
        assert!(second.already_seeded);
        assert!(second.created_ids.is_empty());
        assert_eq!(second.skipped_ids.len(), 6);

        // Overwrite updates deterministic entries while leaving custom hosts untouched
        let custom_id = Uuid::new_v4();
        let mut custom = first_host_clone;
        custom.remark = "custom-cdn".into();
        custom.addresses = vec!["cdn.example.com".into()];
        cfg.management
            .as_mut()
            .unwrap()
            .hosts
            .insert(custom_id, custom);

        let third = seed_default_hosts(&mut cfg, true);
        assert!(!third.already_seeded);
        assert_eq!(third.updated_ids.len(), 6);
        assert!(
            cfg.management
                .as_ref()
                .unwrap()
                .hosts
                .contains_key(&custom_id)
        );
    }

    #[test]
    fn host_security_matrix_enforces_wire_invariants() {
        let cfg = sample_cfg();
        let xhttp = Catalogue::resolve_inbound_target(&cfg, "xhttp").unwrap();
        let reality = Catalogue::resolve_inbound_target(&cfg, "reality").unwrap();
        let mut host = materialize_default_hosts(&cfg)[0].2.clone();

        // TLS stream inbound accepts Same, Tls, and None (reverse-proxy/plain override), rejects Reality
        host.security = HostSecurity::Same;
        assert_eq!(host.resolve_security(&xhttp).unwrap(), Security::Tls);
        host.security = HostSecurity::Tls;
        assert_eq!(host.resolve_security(&xhttp).unwrap(), Security::Tls);
        host.security = HostSecurity::None;
        assert_eq!(host.resolve_security(&xhttp).unwrap(), Security::None);
        host.security = HostSecurity::Reality;
        assert!(host.resolve_security(&xhttp).is_err());

        // REALITY inbound accepts Same & Reality, rejects Tls & None
        host.security = HostSecurity::Same;
        assert_eq!(host.resolve_security(&reality).unwrap(), Security::Reality);
        host.security = HostSecurity::Reality;
        assert_eq!(host.resolve_security(&reality).unwrap(), Security::Reality);
        host.security = HostSecurity::Tls;
        assert!(host.resolve_security(&reality).is_err());
        host.security = HostSecurity::None;
        assert!(host.resolve_security(&reality).is_err());
    }

    #[test]
    fn validate_catalogue_rejects_reserved_port_and_bad_host_fields() {
        let mut cfg = sample_cfg();
        let ib_id = Uuid::new_v4();
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(
                ib_id,
                Inbound {
                    remark: "ssh-collision".into(),
                    protocol: Protocol::Shadowsocks2022,
                    path: String::new(),
                    port: 22,
                    enabled: true,
                    transport: Some(Transport::Raw),
                    security: Some(Security::None),
                    listener: Some(Listener::Dedicated),
                    xhttp_mode: None,
                    flow: None,
                    vless_encryption: None,
                    fallback_parent: None,
                    expires: None,
                    tunnel: None,
                    tun: None,
                    sniffing: None,
                    tag: None,
                    uds_socket: None,
                    reality_server_names: None,
                    reality_target: None,
                    xver: None,
                    listen: None,
                    sniffing_override: None,
                    route_only: None,
                    stream_extra: None,
                    sniffing_metadata_only: None,
                    sniffing_domains_excluded: Vec::new(),
                    sniffing_ips_excluded: Vec::new(),
                    protocol_settings: None,
                    transport_settings: None,
                    security_settings: None,
                },
            )]),
            ..Default::default()
        });
        let err = validate_catalogue(&cfg).unwrap_err();
        assert_eq!(err.code, ErrorCode::ReservedPort);

        // REALITY host with ALPN or qq fingerprint must fail
        let mut cfg2 = sample_cfg();
        seed_default_hosts(&mut cfg2, false);
        let real_id = seed_host_uuid("reality:default");
        cfg2.management
            .as_mut()
            .unwrap()
            .hosts
            .get_mut(&real_id)
            .unwrap()
            .alpn = vec!["h2".into()];
        assert!(validate_catalogue(&cfg2).is_err());

        let mut cfg3 = sample_cfg();
        seed_default_hosts(&mut cfg3, false);
        cfg3.management
            .as_mut()
            .unwrap()
            .hosts
            .get_mut(&real_id)
            .unwrap()
            .fingerprint = "qq".into();
        assert!(validate_catalogue(&cfg3).is_err());
    }

    #[test]
    fn v1_host_json_deserializes_with_backward_compatible_defaults() {
        let v1_json = json!({
            "remark": "legacy-host",
            "description": "",
            "node": "local",
            "inbound": "xhttp",
            "addresses": ["speedtest.example.com"],
            "port": 443,
            "tags": [],
            "enabled": true,
            "sni": "speedtest.example.com",
            "alpn": ["h2"],
            "host_header": "speedtest.example.com",
            "path": "/assets/modules/6b91d4e8a37fc205/stream/",
            "fingerprint": "chrome",
            "order": 10,
            "mihomo_ip_version": "dual",
            "mihomo_udp": true,
            "formats": ["xray", "mihomo"]
        });
        let host: Host = serde_json::from_value(v1_json).unwrap();
        assert_eq!(host.security, HostSecurity::Same);
        assert_eq!(host.weight, 1);
        assert!(host.xhttp_mode.is_none());
        let reserialized = serde_json::to_value(&host).unwrap();
        assert!(reserialized.get("security").is_none());
        assert!(reserialized.get("weight").is_none());
    }

    #[test]
    fn p1_4_shadowsocks_raw_plaintext_rejects_host_security_tls() {
        let ss_stack = Protocol::Shadowsocks.stacks()[0];
        let allowed = HostSecurity::allowed_for_protocol_stack(Protocol::Shadowsocks, ss_stack);
        assert!(
            !allowed.contains(&HostSecurity::Tls),
            "plaintext raw Shadowsocks must not allow HostSecurity::Tls"
        );

        let mut cfg = sample_cfg();
        let ib_id = Uuid::new_v4();
        let host_id = Uuid::new_v4();
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(
                ib_id,
                Inbound {
                    remark: "ss-raw".into(),
                    protocol: Protocol::Shadowsocks,
                    path: String::new(),
                    port: 10443,
                    enabled: true,
                    transport: Some(Transport::Raw),
                    security: Some(Security::None),
                    listener: Some(Listener::Dedicated),
                    xhttp_mode: None,
                    flow: None,
                    vless_encryption: None,
                    fallback_parent: None,
                    expires: None,
                    tunnel: None,
                    tun: None,
                    sniffing: None,
                    tag: None,
                    uds_socket: None,
                    reality_server_names: None,
                    reality_target: None,
                    xver: None,
                    listen: None,
                    sniffing_override: None,
                    route_only: None,
                    stream_extra: None,
                    sniffing_metadata_only: None,
                    sniffing_domains_excluded: Vec::new(),
                    sniffing_ips_excluded: Vec::new(),
                    protocol_settings: None,
                    transport_settings: None,
                    security_settings: None,
                },
            )]),
            hosts: BTreeMap::from([(
                host_id,
                Host {
                    remark: "ss-tls-bad".into(),
                    description: String::new(),
                    node: LOCAL_NODE_ID.into(),
                    inbound: ib_id.to_string(),
                    addresses: vec!["speedtest.example.com".into()],
                    port: 443,
                    tags: vec![],
                    enabled: true,
                    sni: "speedtest.example.com".into(),
                    alpn: vec![],
                    host_header: String::new(),
                    path: String::new(),
                    fingerprint: String::new(),
                    order: 10,
                    mihomo_ip_version: IpVersion::Dual,
                    mihomo_udp: true,
                    formats: default_host_formats(),
                    security: HostSecurity::Tls,
                    weight: 1,
                    xhttp_mode: None,
                    reality_spider_x: None,
                    reality_public_key: None,
                    reality_short_id: None,
                    pinned_peer_cert_sha256: None,
                    mux_enabled: None,
                    hidden: false,
                    remark_template: None,
                    xhttp_extra: None,
                    ech_config_list: None,
                },
            )]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());
    }

    #[test]
    fn p1_6_inbound_rejects_xhttp_mode_on_non_xhttp_and_stray_fallback_parent() {
        let mut cfg = sample_cfg();
        let ib_ws = Uuid::new_v4();
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(
                ib_ws,
                Inbound {
                    remark: "ws-with-xhttp-mode".into(),
                    protocol: Protocol::Vless,
                    path: "/custom/ws".into(),
                    port: 0,
                    enabled: true,
                    transport: Some(Transport::Ws),
                    security: Some(Security::Tls),
                    listener: Some(Listener::SharedHttps),
                    xhttp_mode: Some(XhttpMode::PacketUp),
                    flow: None,
                    vless_encryption: None,
                    fallback_parent: None,
                    expires: None,
                    tunnel: None,
                    tun: None,
                    sniffing: None,
                    tag: None,
                    uds_socket: None,
                    reality_server_names: None,
                    reality_target: None,
                    xver: None,
                    listen: None,
                    sniffing_override: None,
                    route_only: None,
                    stream_extra: None,
                    sniffing_metadata_only: None,
                    sniffing_domains_excluded: Vec::new(),
                    sniffing_ips_excluded: Vec::new(),
                    protocol_settings: None,
                    transport_settings: None,
                    security_settings: None,
                },
            )]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        let mut cfg2 = sample_cfg();
        let ib_ded = Uuid::new_v4();
        cfg2.management = Some(Catalogue {
            inbounds: BTreeMap::from([(
                ib_ded,
                Inbound {
                    remark: "dedicated-with-stray-fallback-parent".into(),
                    protocol: Protocol::Trojan,
                    path: String::new(),
                    port: 10444,
                    enabled: true,
                    transport: Some(Transport::Raw),
                    security: Some(Security::Tls),
                    listener: Some(Listener::Dedicated),
                    xhttp_mode: None,
                    flow: None,
                    vless_encryption: None,
                    fallback_parent: Some(Uuid::new_v4()),
                    expires: None,
                    tunnel: None,
                    tun: None,
                    sniffing: None,
                    tag: None,
                    uds_socket: None,
                    reality_server_names: None,
                    reality_target: None,
                    xver: None,
                    listen: None,
                    sniffing_override: None,
                    route_only: None,
                    stream_extra: None,
                    sniffing_metadata_only: None,
                    sniffing_domains_excluded: Vec::new(),
                    sniffing_ips_excluded: Vec::new(),
                    protocol_settings: None,
                    transport_settings: None,
                    security_settings: None,
                },
            )]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg2).is_err());
    }

    fn sample_secrets() -> Secrets {
        Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        }
    }

    #[test]
    fn builtin_inbound_edit_updates_fields_and_rotates_reality_keys() {
        let mut cfg = sample_cfg();
        let mut secrets = sample_secrets();
        let old_priv = secrets.reality_private_key.clone();
        let old_sid = secrets.reality_short_id.clone();
        let old_uuid = secrets.reality_uuid.clone();

        let (kind, uid, deleted, secrets_changed) = CatalogueEdit::BuiltinInbound {
            target: BuiltinInboundKind::Reality,
            patch: BuiltinInboundPatch {
                port: Some(9444),
                path: Some("/assets/modules/1122334455667788/stream/".into()),
                xhttp_mode: Some(XhttpMode::StreamOne),
                reality_domain: Some("cdn-origin.example.com".into()),
                weights: Some(BuiltinWeightsPatch {
                    xhttp_weight: 70,
                    ws_weight: 20,
                    reality_weight: 10,
                }),
                rotate_reality_keys: true,
                rotate_client_uuid: true,
            },
        }
        .apply_returning_id(&mut cfg, &mut secrets)
        .unwrap();

        assert_eq!(kind, "builtin_inbound");
        assert!(uid.is_nil());
        assert!(!deleted);
        assert!(secrets_changed);
        assert_eq!(cfg.ports.reality, 9444);
        assert_eq!(
            cfg.management.as_ref().unwrap().inbounds[&seed_inbound_uuid("reality")].port,
            9444
        );
        assert_eq!(
            cfg.transport.reality.path,
            "/assets/modules/1122334455667788/stream/"
        );
        assert_eq!(cfg.node.reality_domain, "cdn-origin.example.com");
        assert_eq!(cfg.clients.xhttp_weight, 70);
        assert_eq!(cfg.clients.ws_weight, 20);
        assert_eq!(cfg.clients.reality_weight, 10);
        assert_ne!(secrets.reality_private_key, old_priv);
        assert_ne!(secrets.reality_short_id, old_sid);
        assert_ne!(secrets.reality_uuid, old_uuid);
        assert_eq!(secrets.reality_short_id.len(), 16);
        assert_eq!(
            resolve_inbound_client_uuid(&secrets, seed_inbound_uuid("reality")),
            secrets.reality_uuid
        );
        config::validate(&cfg, &secrets).expect("builtin_inbound edit must remain valid");

        // Reject invalid weights sum != 100
        let err = CatalogueEdit::BuiltinInbound {
            target: BuiltinInboundKind::Xhttp,
            patch: BuiltinInboundPatch {
                weights: Some(BuiltinWeightsPatch {
                    xhttp_weight: 50,
                    ws_weight: 20,
                    reality_weight: 10,
                }),
                ..Default::default()
            },
        }
        .apply(&mut cfg, &mut secrets)
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        // Reject rotate_reality_keys on non-reality target
        assert!(
            CatalogueEdit::BuiltinInbound {
                target: BuiltinInboundKind::Ws,
                patch: BuiltinInboundPatch {
                    rotate_reality_keys: true,
                    ..Default::default()
                },
            }
            .apply(&mut cfg, &mut secrets)
            .is_err()
        );
    }

    #[test]
    fn reorder_hosts_and_sub_sort_mode_edits_work_and_validate() {
        let mut cfg = sample_cfg();
        let mut secrets = sample_secrets();
        seed_default_hosts(&mut cfg, false);

        let h_a = seed_host_uuid("xhttp:chrome");
        let h_b = seed_host_uuid("ws:default");
        let h_c = seed_host_uuid("reality:default");

        CatalogueEdit::ReorderHosts {
            order: vec![h_c, h_b, h_a],
        }
        .apply(&mut cfg, &mut secrets)
        .unwrap();

        let hosts = &cfg.management.as_ref().unwrap().hosts;
        assert_eq!(hosts[&h_c].order, 10);
        assert_eq!(hosts[&h_b].order, 20);
        assert_eq!(hosts[&h_a].order, 30);

        // Duplicate host UUID rejected
        assert!(
            CatalogueEdit::ReorderHosts {
                order: vec![h_a, h_a],
            }
            .apply(&mut cfg, &mut secrets)
            .is_err()
        );

        // Unknown host UUID rejected
        assert!(
            CatalogueEdit::ReorderHosts {
                order: vec![Uuid::new_v4()],
            }
            .apply(&mut cfg, &mut secrets)
            .is_err()
        );

        // SubSortMode edit
        CatalogueEdit::SubSortMode {
            mode: SubSortMode::InboundGrouped,
        }
        .apply(&mut cfg, &mut secrets)
        .unwrap();
        assert_eq!(
            cfg.management.as_ref().unwrap().sub_sort_mode,
            SubSortMode::InboundGrouped
        );
    }

    #[test]
    fn validate_catalogue_enforces_xhttp_extra_ech_and_remark_template_rules() {
        let mut cfg = sample_cfg();
        seed_default_hosts(&mut cfg, false);
        let xhttp_id = seed_host_uuid("xhttp:chrome");
        let ws_id = seed_host_uuid("ws:default");
        let reality_id = seed_host_uuid("reality:default");

        // Valid xhttp_extra, ech_config_list, remark_template
        {
            let h = cfg
                .management
                .as_mut()
                .unwrap()
                .hosts
                .get_mut(&xhttp_id)
                .unwrap();
            h.remark_template = Some("[{PROTOCOL}] {REMARK}@{NODE}:{PORT}".into());
            h.xhttp_extra = Some(r#"{"scMaxEachPostBytes":1000000,"noGRPCHeader":true}"#.into());
            h.ech_config_list = Some("cloudflare-ech.com+https://1.1.1.1/dns-query".into());
        }
        validate_catalogue(&cfg).expect("valid xhttp_extra, ech_config_list, remark_template");

        // Reject non-object JSON in xhttp_extra
        let mut bad_json = cfg.clone();
        bad_json
            .management
            .as_mut()
            .unwrap()
            .hosts
            .get_mut(&xhttp_id)
            .unwrap()
            .xhttp_extra = Some("[1,2,3]".into());
        assert!(validate_catalogue(&bad_json).is_err());

        // Reject xhttp_extra on WS transport
        let mut bad_transport = cfg.clone();
        bad_transport
            .management
            .as_mut()
            .unwrap()
            .hosts
            .get_mut(&ws_id)
            .unwrap()
            .xhttp_extra = Some(r#"{"a":1}"#.into());
        assert!(validate_catalogue(&bad_transport).is_err());

        // Reject ech_config_list on REALITY
        let mut bad_ech = cfg.clone();
        bad_ech
            .management
            .as_mut()
            .unwrap()
            .hosts
            .get_mut(&reality_id)
            .unwrap()
            .ech_config_list = Some("ech-cfg".into());
        assert!(validate_catalogue(&bad_ech).is_err());

        // Reject control chars in remark_template
        let mut bad_tpl = cfg.clone();
        bad_tpl
            .management
            .as_mut()
            .unwrap()
            .hosts
            .get_mut(&xhttp_id)
            .unwrap()
            .remark_template = Some("bad\nremark".into());
        assert!(validate_catalogue(&bad_tpl).is_err());
    }

    #[test]
    fn seed_inbound_uuid_and_stream_extra_and_secret_resolvers_work() {
        let xh = seed_inbound_uuid("xhttp");
        let ws = seed_inbound_uuid("ws");
        let re = seed_inbound_uuid("reality");
        assert_eq!(builtin_slot_for_uuid(xh), Some(BuiltinInboundKind::Xhttp));
        assert_eq!(builtin_slot_for_uuid(ws), Some(BuiltinInboundKind::Ws));
        assert_eq!(builtin_slot_for_uuid(re), Some(BuiltinInboundKind::Reality));
        assert_eq!(builtin_slot_for_uuid(Uuid::new_v4()), None);

        let mut secrets = sample_secrets();
        assert_eq!(
            resolve_inbound_client_uuid(&secrets, xh),
            secrets.xhttp_uuid
        );
        assert_eq!(resolve_inbound_client_uuid(&secrets, ws), secrets.ws_uuid);
        assert_eq!(
            resolve_inbound_reality_keys(&secrets, re),
            (
                secrets.reality_private_key.clone(),
                secrets.reality_short_id.clone()
            )
        );
        secrets.inbounds.insert(
            xh,
            crate::config::InboundSecret {
                client_uuid: Some("99999999-9999-4999-8999-999999999999".into()),
                ..Default::default()
            },
        );
        assert_eq!(
            resolve_inbound_client_uuid(&secrets, xh),
            "99999999-9999-4999-8999-999999999999"
        );
        assert!(
            secrets
                .sensitive()
                .contains(&"99999999-9999-4999-8999-999999999999")
        );

        // stream_extra rejects network/security overwrite and >4096 bytes
        let mut cfg = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg);
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&xh)
            .unwrap()
            .stream_extra = Some(r#"{"network":"ws"}"#.into());
        assert!(validate_catalogue(&cfg).is_err());

        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&xh)
            .unwrap()
            .stream_extra = Some(r#"{"security":"none"}"#.into());
        assert!(validate_catalogue(&cfg).is_err());

        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&xh)
            .unwrap()
            .stream_extra = Some(r#"{"sockopt":{"tcpFastOpen":true}}"#.into());
        validate_catalogue(&cfg).expect("valid stream_extra must pass");
    }

    #[test]
    fn uds_socket_ssrf_allowlist_listener_guard_and_uniqueness() {
        let xh = seed_inbound_uuid("xhttp");
        let ws = seed_inbound_uuid("ws");
        let re = seed_inbound_uuid("reality");

        // Reject admin & share API sockets (SSRF guard)
        for bad_sock in [
            "/run/nodectl-admin/api.sock",
            "/run/nodectl-share/api.sock",
            "/tmp/../run/nodectl-admin/api.sock",
            "/etc/passwd",
            "/tmp/not-a-socket.txt",
        ] {
            let mut cfg = sample_cfg();
            materialize_legacy_v1_into_catalogue(&mut cfg);
            cfg.management
                .as_mut()
                .unwrap()
                .inbounds
                .get_mut(&xh)
                .unwrap()
                .uds_socket = Some(bad_sock.into());
            assert!(
                validate_catalogue(&cfg).is_err(),
                "must reject unsafe uds_socket `{bad_sock}`"
            );
        }

        // Accept allowlisted prefixes
        for good_sock in [
            "/tmp/custom-xhttp.sock",
            "/run/xray/custom-xhttp.sock",
            "/run/nodectl-xray/custom-xhttp.socket",
        ] {
            let mut cfg = sample_cfg();
            materialize_legacy_v1_into_catalogue(&mut cfg);
            cfg.management
                .as_mut()
                .unwrap()
                .inbounds
                .get_mut(&xh)
                .unwrap()
                .uds_socket = Some(good_sock.into());
            validate_catalogue(&cfg)
                .unwrap_or_else(|e| panic!("expected `{good_sock}` to pass, got {e:?}"));
        }

        // Reject uds_socket on non-SharedHttps listener (Dedicated REALITY)
        let mut cfg_ded = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg_ded);
        cfg_ded
            .management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&re)
            .unwrap()
            .uds_socket = Some("/tmp/bad-dedicated.sock".into());
        assert!(validate_catalogue(&cfg_ded).is_err());

        // Reject duplicate uds_socket across two SharedHttps inbounds
        let mut cfg_dup = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg_dup);
        {
            let m = cfg_dup.management.as_mut().unwrap();
            m.inbounds.get_mut(&xh).unwrap().uds_socket = Some("/tmp/shared-dup.sock".into());
            m.inbounds.get_mut(&ws).unwrap().uds_socket = Some("/tmp/shared-dup.sock".into());
        }
        assert!(validate_catalogue(&cfg_dup).is_err());
    }

    #[test]
    fn duplicate_and_reserved_inbound_tags_are_rejected() {
        let xh = seed_inbound_uuid("xhttp");
        let ws = seed_inbound_uuid("ws");

        let mut cfg_api = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg_api);
        cfg_api
            .management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&xh)
            .unwrap()
            .tag = Some("api".into());
        assert!(validate_catalogue(&cfg_api).is_err());

        let mut cfg_dup = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg_dup);
        {
            let m = cfg_dup.management.as_mut().unwrap();
            m.inbounds.get_mut(&xh).unwrap().tag = Some("same-tag".into());
            m.inbounds.get_mut(&ws).unwrap().tag = Some("same-tag".into());
        }
        assert!(validate_catalogue(&cfg_dup).is_err());
    }

    #[test]
    fn seed_default_hosts_after_deleting_reality_only_seeds_surviving_inbounds_with_uuids() {
        let mut cfg = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg);
        let xh_id = seed_inbound_uuid("xhttp");
        let ws_id = seed_inbound_uuid("ws");
        let re_id = seed_inbound_uuid("reality");
        {
            let m = cfg.management.as_mut().unwrap();
            m.inbounds.remove(&re_id);
            m.hosts.clear();
        }

        let outcome = seed_default_hosts(&mut cfg, false);
        assert!(!outcome.already_seeded);
        // 4 xhttp fingerprints + 1 ws = 5 surviving hosts (reality skipped)
        assert_eq!(outcome.created_ids.len(), 5);
        validate_catalogue(&cfg)
            .expect("seeded hosts for surviving inbounds must pass validate_catalogue");

        let hosts = &cfg.management.as_ref().unwrap().hosts;
        assert_eq!(hosts.len(), 5);
        assert!(!hosts.contains_key(&seed_host_uuid("reality:default")));
        for host in hosts.values() {
            let parsed = Uuid::parse_str(&host.inbound)
                .expect("seeded host inbound ref must be canonical UUID");
            assert!(parsed == xh_id || parsed == ws_id);
        }
    }

    #[test]
    fn materialize_populates_reality_target_and_server_names() {
        let mut cfg = sample_cfg();
        cfg.node.aliases = vec!["cdn.example.com".into()];
        materialize_legacy_v1_into_catalogue(&mut cfg);

        let re = cfg
            .management
            .as_ref()
            .unwrap()
            .inbounds
            .get(&seed_inbound_uuid("reality"))
            .unwrap();
        assert_eq!(re.reality_target.as_deref(), Some("127.0.0.1:443"));
        assert_eq!(re.reality_server_names.as_ref(), Some(&cfg.sans()));

        let spec = Catalogue::resolve_inbound_target(&cfg, "reality").unwrap();
        assert_eq!(spec.default_sni, "files.example.com");
    }

    #[test]
    fn master_seed_isolates_custom_inbound_kdf_from_reality_key_rotation() {
        let custom_id = Uuid::new_v4();
        let mut legacy = sample_secrets();
        legacy.master_seed = None;
        let legacy_uuid = derive_inbound_uuid(&legacy, custom_id);
        let legacy_pw = derive_inbound_password(&legacy, custom_id);
        let legacy_ss = derive_inbound_ss2022_key(&legacy, custom_id);
        let legacy_rk = derive_inbound_reality_keys(&legacy, custom_id);

        let mut seeded = sample_secrets();
        seeded.master_seed = Some("stable-master-seed-v1-independent-of-reality-key".into());
        let before_uuid = derive_inbound_uuid(&seeded, custom_id);
        let before_pw = derive_inbound_password(&seeded, custom_id);
        let before_ss = derive_inbound_ss2022_key(&seeded, custom_id);
        let before_rk = derive_inbound_reality_keys(&seeded, custom_id);
        assert_ne!(before_uuid, legacy_uuid);
        assert_ne!(before_pw, legacy_pw);
        assert_ne!(before_ss, legacy_ss);
        assert_ne!(before_rk, legacy_rk);

        // Rotating reality_private_key must NOT churn custom inbound secrets when master_seed is set.
        seeded.reality_private_key = "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg".into();
        assert_eq!(derive_inbound_uuid(&seeded, custom_id), before_uuid);
        assert_eq!(derive_inbound_password(&seeded, custom_id), before_pw);
        assert_eq!(derive_inbound_ss2022_key(&seeded, custom_id), before_ss);
        assert_eq!(derive_inbound_reality_keys(&seeded, custom_id), before_rk);
    }

    #[test]
    fn materialized_config_validates_despite_untouched_legacy_ports_and_transport() {
        let mut cfg = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg);
        // Simulate legacy fields being cleared, overlapping, or colliding after builtins were materialized.
        cfg.ports.reality = 0;
        cfg.transport.xhttp.path = String::new();
        cfg.transport.ws.path = "/nc/".into();
        cfg.transport.reality.path = "/nodes/".into();
        cfg.transport.xhttp.mode = "auto".into();
        cfg.transport.xhttp.socket = String::new();
        cfg.transport.ws.socket = String::new();

        crate::ValidatedConfig::try_new(cfg.clone(), sample_secrets())
            .expect("materialized config must validate against management.inbounds, not stale legacy fields");

        // Negative control: active SharedHttps inbound colliding with /nc/ must still fail validation.
        let mut bad = cfg;
        bad.shared_console = true;
        bad.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&seed_inbound_uuid("xhttp"))
            .unwrap()
            .path = "/nc/hijack/".into();
        assert!(crate::ValidatedConfig::try_new(bad, sample_secrets()).is_err());
    }

    #[test]
    fn inbound_secret_patch_redacts_debug_and_validates_ss2022_key_lengths() {
        let patch = InboundSecretPatch {
            client_uuid: Some("11111111-1111-4111-8111-111111111111".into()),
            password: Some(BASE64_STANDARD.encode([0x42u8; 16])),
            ss_method: Some("2022-blake3-aes-128-gcm".into()),
            reality_private_key: Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into()),
            reality_short_id: Some("0123456789abcdef".into()),
            vless_encryption_key: Some(EncryptionPair {
                decryption: "dec-secret".into(),
                encryption: "enc-secret".into(),
            }),
            wg_private_key: Some(BASE64_STANDARD.encode([0x11u8; 32])),
            mldsa65_seed: Some(URL_SAFE_NO_PAD.encode([0x22u8; 32])),
            ech_server_keys: Some("AQIDBAUGBwg=".into()),
        };
        patch.validate().expect("valid 16-byte SS-2022 key passes");

        let dbg = format!("{patch:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("11111111-1111-4111-8111-111111111111"));
        assert!(!dbg.contains("BwcHBwcHBwc"));
        assert!(!dbg.contains("0123456789abcdef"));
        assert!(!dbg.contains("dec-secret"));
        assert!(!dbg.contains("enc-secret"));
        assert!(dbg.contains("2022-blake3-aes-128-gcm"));

        // 16-byte key rejected for aes-256-gcm (requires 32 bytes)
        let mut wrong_len = InboundSecretPatch {
            ss_method: Some("2022-blake3-aes-256-gcm".into()),
            password: Some(BASE64_STANDARD.encode([0x42u8; 16])),
            ..Default::default()
        };
        assert!(wrong_len.validate().is_err());

        // 32-byte key accepted for aes-256-gcm and chacha20-poly1305
        wrong_len.password = Some(BASE64_STANDARD.encode([0x42u8; 32]));
        wrong_len.validate().unwrap();
        wrong_len.ss_method = Some("2022-blake3-chacha20-poly1305".into());
        wrong_len.validate().unwrap();

        // Non-base64 password rejected for SS-2022
        wrong_len.password = Some("not-valid-base64!!!".into());
        assert!(wrong_len.validate().is_err());
    }

    #[test]
    fn atomic_single_batch_upserts_inbound_and_host_with_client_uuid() {
        let mut cfg = sample_cfg();
        let mut secrets = sample_secrets();
        let new_inbound_id = Uuid::new_v4();

        let new_inbound = Inbound {
            remark: "custom-vless-grpc".into(),
            protocol: Protocol::Vless,
            path: String::new(),
            port: 10443,
            enabled: true,
            transport: Some(Transport::Grpc),
            security: Some(Security::Tls),
            listener: Some(Listener::Dedicated),
            xhttp_mode: None,
            flow: None,
            vless_encryption: None,
            fallback_parent: None,
            expires: None,
            tunnel: None,
            tun: None,
            sniffing: None,
            tag: None,
            uds_socket: None,
            reality_server_names: None,
            reality_target: None,
            xver: None,
            listen: None,
            sniffing_override: None,
            route_only: None,
            stream_extra: None,
            sniffing_metadata_only: None,
            sniffing_domains_excluded: Vec::new(),
            sniffing_ips_excluded: Vec::new(),
            protocol_settings: None,
            transport_settings: None,
            security_settings: None,
        };
        let new_host = Host {
            remark: "custom-vless-grpc-host".into(),
            description: String::new(),
            node: LOCAL_NODE_ID.into(),
            inbound: new_inbound_id.to_string(),
            addresses: vec!["speedtest.example.com".into()],
            port: 10443,
            tags: vec![],
            enabled: true,
            sni: "speedtest.example.com".into(),
            alpn: vec!["h2".into()],
            host_header: String::new(),
            path: "grpc-service".into(),
            fingerprint: "chrome".into(),
            order: 50,
            mihomo_ip_version: IpVersion::Dual,
            mihomo_udp: true,
            formats: default_host_formats(),
            security: HostSecurity::Same,
            weight: 1,
            xhttp_mode: None,
            reality_spider_x: None,
            reality_public_key: None,
            reality_short_id: None,
            pinned_peer_cert_sha256: None,
            mux_enabled: None,
            hidden: false,
            remark_template: None,
            xhttp_extra: None,
            ech_config_list: None,
        };

        let batch = vec![
            CatalogueEdit::Inbound {
                id: Some(new_inbound_id),
                value: Some(new_inbound.clone()),
                secrets: None,
            },
            CatalogueEdit::Host {
                id: None,
                value: Some(new_host),
            },
        ];

        let mut applied_ids = Vec::new();
        for edit in batch {
            let (kind, uid, deleted, _) = edit
                .apply_returning_id(&mut cfg, &mut secrets)
                .expect("atomic upsert batch must apply cleanly");
            assert!(!deleted);
            applied_ids.push((kind, uid));
        }

        assert_eq!(applied_ids[0], ("inbound".to_owned(), new_inbound_id));
        assert_eq!(applied_ids[1].0, "host");
        let host_id = applied_ids[1].1;
        assert!(!host_id.is_nil());
        assert_eq!(
            cfg.management.as_ref().unwrap().hosts[&host_id].inbound,
            new_inbound_id.to_string()
        );
        validate_catalogue(&cfg).expect("atomic inbound + host batch must validate");

        // Negative control 1: deleting a non-existent UUID still returns 404 NotFound.
        let del_err = CatalogueEdit::Inbound {
            id: Some(Uuid::new_v4()),
            value: None,
            secrets: None,
        }
        .apply_returning_id(&mut cfg, &mut secrets)
        .unwrap_err();
        assert_eq!(del_err.code, ErrorCode::NotFound);

        // Negative control 2: nil UUID is still rejected on upsert and delete.
        let nil_upsert_err = CatalogueEdit::Inbound {
            id: Some(Uuid::nil()),
            value: Some(new_inbound),
            secrets: None,
        }
        .apply_returning_id(&mut cfg, &mut secrets)
        .unwrap_err();
        assert_eq!(nil_upsert_err.code, ErrorCode::ValidationFailed);

        let nil_del_err = CatalogueEdit::Host {
            id: Some(Uuid::nil()),
            value: None,
        }
        .apply_returning_id(&mut cfg, &mut secrets)
        .unwrap_err();
        assert_eq!(nil_del_err.code, ErrorCode::ValidationFailed);
    }

    fn make_base_inbound(
        remark: &str,
        protocol: Protocol,
        transport: Transport,
        security: Security,
        listener: Listener,
        port: u16,
        path: &str,
    ) -> Inbound {
        Inbound {
            remark: remark.into(),
            protocol,
            path: path.into(),
            port,
            enabled: true,
            transport: Some(transport),
            security: Some(security),
            listener: Some(listener),
            xhttp_mode: None,
            flow: None,
            vless_encryption: None,
            fallback_parent: None,
            expires: None,
            tunnel: None,
            tun: None,
            sniffing: None,
            tag: None,
            uds_socket: None,
            reality_server_names: None,
            reality_target: None,
            xver: None,
            listen: None,
            sniffing_override: None,
            route_only: None,
            stream_extra: None,
            sniffing_metadata_only: None,
            sniffing_domains_excluded: Vec::new(),
            sniffing_ips_excluded: Vec::new(),
            protocol_settings: None,
            transport_settings: None,
            security_settings: None,
        }
    }

    #[test]
    fn stage0_capability_matrix_and_grpc_reality_and_mkcp_stacks() {
        let matrix = protocol_capability_matrix();
        assert_eq!(matrix.len(), Protocol::MANAGED.len());

        let vless = matrix
            .iter()
            .find(|e| e.protocol == Protocol::Vless)
            .expect("vless entry");
        assert!(vless.supports_vision_flow);
        assert!(vless.supports_vless_encryption);
        assert!(vless.supports_fallbacks);
        assert!(vless.transports.contains(&Transport::Grpc));
        assert!(vless.transports.contains(&Transport::Mkcp));
        assert!(
            vless.securities_by_transport["grpc"].contains(&Security::Reality),
            "VLESS gRPC must support REALITY"
        );
        // REALITY strictly on raw | xhttp | grpc
        for (transport, secs) in &vless.securities_by_transport {
            if secs.contains(&Security::Reality) {
                assert!(
                    matches!(transport.as_str(), "raw" | "xhttp" | "grpc"),
                    "REALITY must be strictly on raw|xhttp|grpc, found on {transport}"
                );
            }
        }

        let ss = matrix
            .iter()
            .find(|e| e.protocol == Protocol::Shadowsocks)
            .expect("ss entry");
        assert_eq!(ss.allowed_ciphers.len(), 4);
        assert!(
            ss.allowed_ciphers
                .contains(&"xchacha20-ietf-poly1305".to_owned())
        );

        let ss2022 = matrix
            .iter()
            .find(|e| e.protocol == Protocol::Shadowsocks2022)
            .expect("ss2022 entry");
        assert_eq!(ss2022.allowed_ciphers.len(), 3);
    }

    #[test]
    fn stage0_inbound_expiry_and_public_subscription_base_url() {
        let mut ib = make_base_inbound(
            "expiring",
            Protocol::Vless,
            Transport::Grpc,
            Security::Reality,
            Listener::Dedicated,
            12443,
            "",
        );
        assert!(!ib.is_expired(1_700_000_000));
        assert!(ib.is_effective_enabled(1_700_000_000));

        ib.expires = Some(1_700_000_000);
        assert!(!ib.is_expired(1_699_999_999));
        assert!(ib.is_expired(1_700_000_000));
        assert!(!ib.is_effective_enabled(1_700_000_000));

        let mut cfg = sample_cfg();
        assert_eq!(
            cfg.public_subscription_base_url(),
            "https://speedtest.example.com"
        );
        cfg.ports.https = 8444;
        assert_eq!(
            cfg.public_subscription_base_url(),
            "https://speedtest.example.com:8444"
        );
        cfg.distribution = Some(crate::config::Distribution {
            enabled: true,
            public_base_url: Some("https://sub.example.org/".into()),
            ..Default::default()
        });
        assert_eq!(
            cfg.public_subscription_base_url(),
            "https://sub.example.org"
        );
    }

    #[test]
    fn stage0_negative_controls_fallbacks_ss_ciphers_and_removed_v26_stream_extra() {
        // 1. Reject fallbacks when vless_encryption == Some(true)
        let mut cfg = sample_cfg();
        let id = Uuid::new_v4();
        let mut ib = make_base_inbound(
            "vless-enc-fb",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10443,
            "",
        );
        ib.vless_encryption = Some(true);
        ib.protocol_settings = Some(InboundProtocolSettings {
            fallbacks: vec![InboundFallback {
                dest: "127.0.0.1:8080".into(),
                xver: Some(1),
                ..Default::default()
            }],
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // Valid when vless_encryption is false/None
        ib.vless_encryption = None;
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .insert(id, ib.clone());
        validate_catalogue(&cfg).expect("vless fallbacks without encryption must pass");

        // Reject fallback xver > 2 or empty dest
        ib.protocol_settings.as_mut().unwrap().fallbacks[0].xver = Some(3);
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .insert(id, ib.clone());
        assert!(validate_catalogue(&cfg).is_err());
        ib.protocol_settings.as_mut().unwrap().fallbacks[0].xver = Some(1);
        ib.protocol_settings.as_mut().unwrap().fallbacks[0].dest = "   ".into();
        cfg.management.as_mut().unwrap().inbounds.insert(id, ib);
        assert!(validate_catalogue(&cfg).is_err());

        // 2. Reject fallbacks on protocol where !supports_fallbacks (VMess)
        let mut vmess_ib = make_base_inbound(
            "vmess-fb",
            Protocol::Vmess,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10444,
            "",
        );
        vmess_ib.protocol_settings = Some(InboundProtocolSettings {
            fallbacks: vec![InboundFallback {
                dest: "127.0.0.1:8080".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, vmess_ib)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // 3. Reject "none"/"plain" SS cipher and require Shadowsocks2022 to use 2022-blake3-*
        for bad_cipher in ["none", "plain", "2022-blake3-aes-128-gcm"] {
            let mut ss_ib = make_base_inbound(
                "ss-bad",
                Protocol::Shadowsocks,
                Transport::Raw,
                Security::None,
                Listener::Dedicated,
                10445,
                "",
            );
            ss_ib.protocol_settings = Some(InboundProtocolSettings {
                ss_method: Some(bad_cipher.into()),
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ss_ib)]),
                ..Default::default()
            });
            assert!(
                validate_catalogue(&cfg).is_err(),
                "classic SS must reject cipher `{bad_cipher}`"
            );
        }
        let mut ss22_bad = make_base_inbound(
            "ss22-bad",
            Protocol::Shadowsocks2022,
            Transport::Raw,
            Security::None,
            Listener::Dedicated,
            10446,
            "",
        );
        ss22_bad.protocol_settings = Some(InboundProtocolSettings {
            ss_method: Some("aes-256-gcm".into()),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ss22_bad)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // 4. Reject forbidden removed Xray v26 keys in stream_extra
        for forbidden in [
            r#"{"tlsSettings":{"allowInsecure":true}}"#,
            r#"{"tlsSettings":{"echForceQuery":"full"}}"#,
            r#"{"nested":{"security":"xtls"}}"#,
            r#"{"nested":{"network":"h2"}}"#,
            r#"{"nested":{"network":"h3"}}"#,
            r#"{"nested":{"network":"http"}}"#,
            r#"{"nested":{"network":"quic"}}"#,
            r#"{"nested":{"network":"domainsocket"}}"#,
        ] {
            let mut ib_ex = make_base_inbound(
                "v26-bad-extra",
                Protocol::Vless,
                Transport::Raw,
                Security::Tls,
                Listener::Dedicated,
                10447,
                "",
            );
            ib_ex.stream_extra = Some(forbidden.into());
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib_ex)]),
                ..Default::default()
            });
            assert!(
                validate_catalogue(&cfg).is_err(),
                "stream_extra must reject removed Xray v26 payload `{forbidden}`"
            );
        }
    }

    #[test]
    fn stage0_negative_controls_mismatched_subconfigs_tls_udphop_sockopt_and_mldsa65() {
        let mut cfg = sample_cfg();
        let id = Uuid::new_v4();

        // Mismatched wg_* on non-WireGuard
        let mut ib = make_base_inbound(
            "bad-wg",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10500,
            "",
        );
        ib.protocol_settings = Some(InboundProtocolSettings {
            wg_mtu: Some(1420),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // Mismatched hy2_* on non-Hysteria2
        let mut ib = make_base_inbound(
            "bad-hy2",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10501,
            "",
        );
        ib.protocol_settings = Some(InboundProtocolSettings {
            hy2_congestion: Some(HysteriaCongestion::Brutal),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // Mismatched kcp_* on non-Mkcp
        let mut ib = make_base_inbound(
            "bad-kcp",
            Protocol::Vless,
            Transport::Grpc,
            Security::Tls,
            Listener::Dedicated,
            10502,
            "",
        );
        ib.transport_settings = Some(InboundTransportSettings {
            kcp_mtu: Some(1350),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // Mismatched tls_* on non-TLS (REALITY)
        let mut ib = make_base_inbound(
            "bad-tls",
            Protocol::Vless,
            Transport::Grpc,
            Security::Reality,
            Listener::Dedicated,
            10503,
            "",
        );
        ib.security_settings = Some(InboundSecuritySettings {
            tls_min_version: Some("1.3".into()),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // Mismatched reality_* on non-REALITY (TLS)
        let mut ib = make_base_inbound(
            "bad-reality",
            Protocol::Vless,
            Transport::Grpc,
            Security::Tls,
            Listener::Dedicated,
            10504,
            "",
        );
        ib.security_settings = Some(InboundSecuritySettings {
            reality_spider_x: Some("/".into()),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // TLS cert/key unpaired, relative path, and min > max rejected
        let mut ib_tls = make_base_inbound(
            "tls-checks",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10505,
            "",
        );
        ib_tls.security_settings = Some(InboundSecuritySettings {
            tls_cert_file: Some("/etc/ssl/cert.pem".into()),
            tls_key_file: None,
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_tls.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        ib_tls.security_settings = Some(InboundSecuritySettings {
            tls_cert_file: Some("relative/cert.pem".into()),
            tls_key_file: Some("relative/key.pem".into()),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_tls.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        ib_tls.security_settings = Some(InboundSecuritySettings {
            tls_min_version: Some("1.3".into()),
            tls_max_version: Some("1.2".into()),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_tls.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // Valid TLS pair + version passes
        ib_tls.security_settings = Some(InboundSecuritySettings {
            tls_cert_file: Some("/etc/ssl/cert.pem".into()),
            tls_key_file: Some("/etc/ssl/key.pem".into()),
            tls_min_version: Some("1.2".into()),
            tls_max_version: Some("1.3".into()),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_tls)]),
            ..Default::default()
        });
        validate_catalogue(&cfg).expect("valid TLS settings must pass");

        // hy2_udphop invalid vs valid
        let mut ib_hy2 = make_base_inbound(
            "hy2-hop",
            Protocol::Hysteria2,
            Transport::Hysteria,
            Security::Tls,
            Listener::Dedicated,
            10506,
            "",
        );
        ib_hy2.protocol_settings = Some(InboundProtocolSettings {
            hy2_udphop: Some(HysteriaUdphop {
                ports: "30000-20000".into(),
                interval: Some("30".into()),
            }),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_hy2.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        ib_hy2.protocol_settings = Some(InboundProtocolSettings {
            hy2_udphop: Some(HysteriaUdphop {
                ports: "20000-30000,40000".into(),
                interval: Some("30".into()),
            }),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_hy2)]),
            ..Default::default()
        });
        validate_catalogue(&cfg).expect("valid hy2_udphop must pass");

        // sockopt tproxy / domain_strategy / sniffing_*_excluded bounds
        let mut ib_sock = make_base_inbound(
            "sockopt-check",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10507,
            "",
        );
        ib_sock.transport_settings = Some(InboundTransportSettings {
            sockopt: Some(SockoptSettings {
                tproxy: Some("invalid-mode".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_sock.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        ib_sock.transport_settings = Some(InboundTransportSettings {
            sockopt: Some(SockoptSettings {
                tproxy: Some("tproxy".into()),
                domain_strategy: Some("BogusStrategy".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_sock.clone())]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        ib_sock.transport_settings = None;
        ib_sock.sniffing_domains_excluded = (0..65).map(|i| format!("d{i}.example.com")).collect();
        cfg.management = Some(Catalogue {
            inbounds: BTreeMap::from([(id, ib_sock)]),
            ..Default::default()
        });
        assert!(validate_catalogue(&cfg).is_err());

        // mldsa65_seed validation, persistence, redaction, and resolution
        let mut secrets = sample_secrets();
        let zero_seed = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let bad_patch = InboundSecretPatch {
            mldsa65_seed: Some(zero_seed),
            ..Default::default()
        };
        assert!(bad_patch.validate().is_err());

        let good_seed = URL_SAFE_NO_PAD.encode([0x5au8; 32]);
        let good_patch = InboundSecretPatch {
            mldsa65_seed: Some(good_seed.clone()),
            ..Default::default()
        };
        good_patch.validate().unwrap();
        assert!(!format!("{good_patch:?}").contains(&good_seed));

        let mut cfg_edit = sample_cfg();
        let ib_edit = make_base_inbound(
            "reality-mldsa",
            Protocol::Vless,
            Transport::Grpc,
            Security::Reality,
            Listener::Dedicated,
            10508,
            "",
        );
        let (_, saved_id, _, changed) = CatalogueEdit::Inbound {
            id: None,
            value: Some(ib_edit),
            secrets: Some(good_patch),
        }
        .apply_returning_id(&mut cfg_edit, &mut secrets)
        .unwrap();
        assert!(changed);
        assert_eq!(
            resolve_inbound_mldsa65_seed(&secrets, saved_id).as_deref(),
            Some(good_seed.as_str())
        );
        assert!(secrets.sensitive().contains(&good_seed.as_str()));

        // ech_server_keys validation, redaction, persistence, and resolution
        let bad_ech = InboundSecretPatch {
            ech_server_keys: Some("has space".into()),
            ..Default::default()
        };
        assert!(bad_ech.validate().is_err());
        let empty_ech = InboundSecretPatch {
            ech_server_keys: Some("   ".into()),
            ..Default::default()
        };
        assert!(empty_ech.validate().is_err());
        let huge_ech = InboundSecretPatch {
            ech_server_keys: Some("A".repeat(8193)),
            ..Default::default()
        };
        assert!(huge_ech.validate().is_err());

        let good_ech = "AQIDBAUGBwgJCgsMDQ4PEA==".to_owned();
        let good_ech_patch = InboundSecretPatch {
            ech_server_keys: Some(good_ech.clone()),
            ..Default::default()
        };
        good_ech_patch.validate().unwrap();
        assert!(!format!("{good_ech_patch:?}").contains(&good_ech));
        let mut cfg_ech = sample_cfg();
        let ib_ech = make_base_inbound(
            "vless-tls-ech",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10509,
            "",
        );
        let (_, ech_id, _, ech_changed) = CatalogueEdit::Inbound {
            id: None,
            value: Some(ib_ech),
            secrets: Some(good_ech_patch),
        }
        .apply_returning_id(&mut cfg_ech, &mut secrets)
        .unwrap();
        assert!(ech_changed);
        assert_eq!(
            resolve_inbound_ech_server_keys(&secrets, ech_id).as_deref(),
            Some(good_ech.as_str())
        );
        assert!(secrets.sensitive().contains(&good_ech.as_str()));
    }

    #[test]
    fn negative_controls_fallback_dest_and_hy2_masquerade_ssrf_and_dir() {
        let id = Uuid::new_v4();

        // 1. fallback.dest negative controls
        for bad_dest in [
            "0",
            "99999",
            "@abstract-socket",
            "/run/nodectl/admin.sock",
            "/run/nodectl",
            "../etc/passwd",
            "not-a-host-or-port",
            "127.0.0.1:0",
            ":8080",
            "[::1]:0",
        ] {
            let mut cfg = sample_cfg();
            let mut ib = make_base_inbound(
                "fb-bad",
                Protocol::Vless,
                Transport::Raw,
                Security::Tls,
                Listener::Dedicated,
                10601,
                "",
            );
            ib.protocol_settings = Some(InboundProtocolSettings {
                fallbacks: vec![InboundFallback {
                    dest: bad_dest.into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib)]),
                ..Default::default()
            });
            assert!(
                validate_catalogue(&cfg).is_err(),
                "fallback dest `{bad_dest}` must be rejected"
            );
        }
        for good_dest in [
            "8080",
            "127.0.0.1:8080",
            "[::1]:8080",
            "backend.example.com:443",
            "/tmp/app-fallback.sock",
        ] {
            let mut cfg = sample_cfg();
            let mut ib = make_base_inbound(
                "fb-good",
                Protocol::Vless,
                Transport::Raw,
                Security::Tls,
                Listener::Dedicated,
                10601,
                "",
            );
            ib.protocol_settings = Some(InboundProtocolSettings {
                fallbacks: vec![InboundFallback {
                    dest: good_dest.into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib)]),
                ..Default::default()
            });
            validate_catalogue(&cfg)
                .unwrap_or_else(|e| panic!("fallback dest `{good_dest}` must pass: {e}"));
        }

        // 2. hy2_masquerade.url SSRF negative controls
        for bad_url in [
            "http://127.0.0.1:8080",
            "https://127.0.0.2/admin",
            "http://localhost:80",
            "https://sub.localhost/",
            "http://[::1]:8080/",
            "http://0.0.0.0/",
            "http://[::]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            let mut cfg = sample_cfg();
            let mut ib = make_base_inbound(
                "hy2-ssrf",
                Protocol::Hysteria2,
                Transport::Hysteria,
                Security::Tls,
                Listener::Dedicated,
                10602,
                "",
            );
            ib.protocol_settings = Some(InboundProtocolSettings {
                hy2_masquerade: Some(HysteriaMasquerade {
                    kind: HysteriaMasqueradeKind::Proxy,
                    url: Some(bad_url.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib)]),
                ..Default::default()
            });
            assert!(
                validate_catalogue(&cfg).is_err(),
                "hy2_masquerade url `{bad_url}` must be rejected"
            );
        }
        {
            let mut cfg = sample_cfg();
            let mut ib = make_base_inbound(
                "hy2-ok-url",
                Protocol::Hysteria2,
                Transport::Hysteria,
                Security::Tls,
                Listener::Dedicated,
                10602,
                "",
            );
            ib.protocol_settings = Some(InboundProtocolSettings {
                hy2_masquerade: Some(HysteriaMasquerade {
                    kind: HysteriaMasqueradeKind::Proxy,
                    url: Some("https://example.org/".into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib)]),
                ..Default::default()
            });
            validate_catalogue(&cfg).expect("public https://example.org/ must pass");
        }

        // 3. hy2_masquerade.dir sensitive prefix negative controls
        for bad_dir in [
            "/etc",
            "/etc/ssl",
            "/proc/self",
            "/sys/kernel",
            "/root",
            "/root/.ssh",
            "/run/nodectl",
            "/var/lib/nodectl",
            "/var/lib/nodectl/secrets",
            "/boot",
            "/dev/shm",
        ] {
            let mut cfg = sample_cfg();
            let mut ib = make_base_inbound(
                "hy2-bad-dir",
                Protocol::Hysteria2,
                Transport::Hysteria,
                Security::Tls,
                Listener::Dedicated,
                10603,
                "",
            );
            ib.protocol_settings = Some(InboundProtocolSettings {
                hy2_masquerade: Some(HysteriaMasquerade {
                    kind: HysteriaMasqueradeKind::File,
                    dir: Some(bad_dir.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib)]),
                ..Default::default()
            });
            assert!(
                validate_catalogue(&cfg).is_err(),
                "hy2_masquerade dir `{bad_dir}` must be rejected"
            );
        }
        {
            let mut cfg = sample_cfg();
            let mut ib = make_base_inbound(
                "hy2-ok-dir",
                Protocol::Hysteria2,
                Transport::Hysteria,
                Security::Tls,
                Listener::Dedicated,
                10603,
                "",
            );
            ib.protocol_settings = Some(InboundProtocolSettings {
                hy2_masquerade: Some(HysteriaMasquerade {
                    kind: HysteriaMasqueradeKind::File,
                    dir: Some("/var/www/decoy".into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            cfg.management = Some(Catalogue {
                inbounds: BTreeMap::from([(id, ib)]),
                ..Default::default()
            });
            validate_catalogue(&cfg).expect("/var/www/decoy must pass");
        }
    }

    #[test]
    fn http_and_mixed_allow_plaintext_default_and_tls() {
        for proto in [Protocol::Http, Protocol::Mixed] {
            let stacks = proto.stacks();
            assert_eq!(
                stacks[0],
                Stack {
                    transport: Transport::Raw,
                    security: Security::None,
                    listener: Listener::Dedicated,
                },
                "{proto:?} must default to (Raw, None, Dedicated)"
            );
            assert!(
                stacks.contains(&Stack {
                    transport: Transport::Raw,
                    security: Security::Tls,
                    listener: Listener::Dedicated,
                }),
                "{proto:?} must also allow (Raw, Tls, Dedicated)"
            );
        }

        let matrix = protocol_capability_matrix();
        for proto in [Protocol::Http, Protocol::Mixed] {
            let entry = matrix
                .iter()
                .find(|e| e.protocol == proto)
                .expect("managed protocol entry");
            assert_eq!(
                entry.securities_by_transport.get("raw").map(Vec::as_slice),
                Some(&[Security::None, Security::Tls][..])
            );
        }
    }

    #[test]
    fn wave1_orthogonal_stacks_negative_controls_and_relaxed_validation() {
        // Positive orthogonal combinations
        for (proto, transport, security, listener) in [
            (
                Protocol::Vless,
                Transport::Ws,
                Security::None,
                Listener::Dedicated,
            ),
            (
                Protocol::Vless,
                Transport::Ws,
                Security::Tls,
                Listener::Dedicated,
            ),
            (
                Protocol::Vmess,
                Transport::Ws,
                Security::None,
                Listener::Dedicated,
            ),
            (
                Protocol::Trojan,
                Transport::Ws,
                Security::None,
                Listener::Dedicated,
            ),
            (
                Protocol::Vless,
                Transport::Xhttp,
                Security::None,
                Listener::Dedicated,
            ),
            (
                Protocol::Vless,
                Transport::Raw,
                Security::None,
                Listener::Dedicated,
            ),
            (
                Protocol::Vless,
                Transport::Grpc,
                Security::None,
                Listener::SharedHttps,
            ),
            (
                Protocol::Vless,
                Transport::Grpc,
                Security::Tls,
                Listener::SharedHttps,
            ),
            (
                Protocol::Trojan,
                Transport::Httpupgrade,
                Security::None,
                Listener::Fallback,
            ),
        ] {
            let stack = Stack {
                transport,
                security,
                listener,
            };
            assert!(
                proto.is_valid_stack(stack),
                "{proto:?} must accept {stack:?}"
            );
            assert!(
                proto.stacks().contains(&stack),
                "{proto:?}.stacks() must include {stack:?}"
            );
        }

        // Negative controls: REALITY over ws/httpupgrade/mkcp, Hysteria2 + None
        for (proto, transport, security, listener) in [
            (
                Protocol::Vless,
                Transport::Ws,
                Security::Reality,
                Listener::Dedicated,
            ),
            (
                Protocol::Vless,
                Transport::Httpupgrade,
                Security::Reality,
                Listener::Dedicated,
            ),
            (
                Protocol::Vless,
                Transport::Mkcp,
                Security::Reality,
                Listener::Dedicated,
            ),
            (
                Protocol::Vmess,
                Transport::Raw,
                Security::Reality,
                Listener::Dedicated,
            ),
            (
                Protocol::Hysteria2,
                Transport::Hysteria,
                Security::None,
                Listener::Dedicated,
            ),
        ] {
            let stack = Stack {
                transport,
                security,
                listener,
            };
            assert!(
                !proto.is_valid_stack(stack),
                "{proto:?} must reject {stack:?}"
            );
        }

        // First listener for VLESS/VMess/Trojan is Dedicated and first security is None
        let matrix = protocol_capability_matrix();
        let vless_entry = matrix
            .iter()
            .find(|e| e.protocol == Protocol::Vless)
            .unwrap();
        assert_eq!(vless_entry.listeners[0], Listener::Dedicated);
        assert_eq!(
            vless_entry
                .securities_by_transport
                .get("ws")
                .map(Vec::as_slice),
            Some(&[Security::None, Security::Tls][..])
        );

        // Multi-address :port parser
        assert_eq!(
            parse_host_address_entry("cdn.example.com", 443).unwrap(),
            ("cdn.example.com".into(), 443)
        );
        assert_eq!(
            parse_host_address_entry("CDN.Example.com:8080", 443).unwrap(),
            ("cdn.example.com".into(), 8080)
        );
        assert_eq!(
            parse_host_address_entry("104.16.1.1:443", 8080).unwrap(),
            ("104.16.1.1".into(), 443)
        );
        assert_eq!(
            parse_host_address_entry("[2606:4700::1]:8443", 443).unwrap(),
            ("2606:4700::1".into(), 8443)
        );
        assert_eq!(
            parse_host_address_entry("2606:4700::1", 443).unwrap(),
            ("2606:4700::1".into(), 443)
        );
        assert!(parse_host_address_entry("cdn.example.com", 0).is_err());
        assert!(parse_host_address_entry("cdn.example.com:0", 443).is_err());

        // Distinct listen IPs on same port allowed; wildcard conflicts; clean paths allowed; Dedicated UDS allowed
        let mut cfg = sample_cfg();
        materialize_legacy_v1_into_catalogue(&mut cfg);
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let id3 = Uuid::new_v4();
        let id_grpc = Uuid::new_v4();
        let make_ws =
            |remark: &str, port: u16, listen: Option<&str>, path: &str, uds: Option<&str>| {
                Inbound {
                    remark: remark.into(),
                    protocol: Protocol::Vless,
                    path: path.into(),
                    port,
                    enabled: true,
                    transport: Some(Transport::Ws),
                    security: Some(Security::None),
                    listener: Some(Listener::Dedicated),
                    xhttp_mode: None,
                    flow: None,
                    vless_encryption: None,
                    fallback_parent: None,
                    expires: None,
                    tunnel: None,
                    tun: None,
                    sniffing: None,
                    tag: None,
                    uds_socket: uds.map(str::to_owned),
                    reality_server_names: None,
                    reality_target: None,
                    xver: None,
                    listen: listen.map(str::to_owned),
                    sniffing_override: None,
                    route_only: None,
                    stream_extra: None,
                    sniffing_metadata_only: None,
                    sniffing_domains_excluded: Vec::new(),
                    sniffing_ips_excluded: Vec::new(),
                    protocol_settings: None,
                    transport_settings: None,
                    security_settings: None,
                }
            };
        let cat = cfg.management.as_mut().unwrap();
        cat.inbounds
            .insert(id1, make_ws("ws-ip1", 2082, Some("10.0.0.1"), "/ws", None));
        cat.inbounds
            .insert(id2, make_ws("ws-ip2", 2082, Some("10.0.0.2"), "/", None));
        cat.inbounds.insert(
            id3,
            make_ws("ws-uds", 0, None, "/ws", Some("/run/xray/in.sock")),
        );
        cat.inbounds.insert(
            id_grpc,
            Inbound {
                transport: Some(Transport::Grpc),
                security: Some(Security::None),
                listener: Some(Listener::SharedHttps),
                path: "/mygrpc".into(),
                port: 0,
                uds_socket: None,
                ..make_ws("shared-grpc", 0, None, "/mygrpc", None)
            },
        );
        // Host with port=0, multi-address :port, security=Tls over plaintext inbound, empty sni (inferred from DNS address / node.domain)
        let host_id = Uuid::new_v4();
        cat.hosts.insert(
            host_id,
            Host {
                remark: "cf-ws".into(),
                description: String::new(),
                node: LOCAL_NODE_ID.into(),
                inbound: id1.to_string(),
                addresses: vec![
                    "cdn.example.com:8080".into(),
                    "104.16.1.1:443".into(),
                    "[2606:4700::1]:8443".into(),
                ],
                port: 0,
                tags: vec![],
                enabled: true,
                sni: String::new(),
                alpn: vec![],
                host_header: String::new(),
                path: String::new(),
                fingerprint: String::new(),
                order: 10,
                mihomo_ip_version: IpVersion::Dual,
                mihomo_udp: true,
                formats: default_host_formats(),
                security: HostSecurity::Tls,
                weight: 10,
                xhttp_mode: None,
                reality_spider_x: None,
                reality_public_key: None,
                reality_short_id: None,
                pinned_peer_cert_sha256: None,
                mux_enabled: None,
                hidden: false,
                remark_template: None,
                xhttp_extra: None,
                ech_config_list: None,
            },
        );
        validate_catalogue(&cfg).expect("distinct IPs, clean paths, Dedicated UDS, SharedHttps gRPC, and multi-port Host must validate");

        // Reserved SharedHttps prefix must still be rejected
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&id_grpc)
            .unwrap()
            .path = "/nc/evil".into();
        assert!(validate_catalogue(&cfg).is_err());
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&id_grpc)
            .unwrap()
            .path = "/mygrpc".into();

        // Wildcard listen on same port must conflict with specific IP
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&id2)
            .unwrap()
            .listen = None;
        assert!(validate_catalogue(&cfg).is_err());
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&id2)
            .unwrap()
            .listen = Some("10.0.0.2".into());

        // Legacy v0.34-v0.36 node.toml files persisted flow=vision on non-raw/plaintext inbounds;
        // validate_catalogue must accept them so in-place upgrades (`verify_binary`) never break
        // (compilers & exporters strictly gate xtls-rprx-vision to VLESS + Raw + Tls|Reality).
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&id1)
            .unwrap()
            .flow = Some(VlessFlow::Vision);
        validate_catalogue(&cfg)
            .expect("legacy flow=vision on non-raw inbound must remain upgrade-compatible");
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&id1)
            .unwrap()
            .flow = None;

        // SharedHttps + Security::None with HostSecurity::Same resolves to Security::Tls
        let grpc_target = Catalogue::resolve_inbound_target(&cfg, &id_grpc.to_string()).unwrap();
        let mut grpc_host = cfg
            .management
            .as_ref()
            .unwrap()
            .hosts
            .get(&host_id)
            .unwrap()
            .clone();
        grpc_host.inbound = id_grpc.to_string();
        grpc_host.security = HostSecurity::Same;
        grpc_host.host_header = "grpc.example.com".into();
        assert_eq!(
            grpc_host.resolve_security(&grpc_target).unwrap(),
            Security::Tls
        );
        cfg.management
            .as_mut()
            .unwrap()
            .hosts
            .insert(Uuid::new_v4(), grpc_host);
        validate_catalogue(&cfg).expect("gRPC host_header and SharedHttps Same->Tls must validate");
    }
}
