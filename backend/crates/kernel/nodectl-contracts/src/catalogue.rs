use crate::{
    config::{self, Config, Secrets},
    egress::{self, Credential, Rule, Upstream},
};
use nodectl_kernel::{DomainError, ErrorCode};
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
const RAW_REALITY: Stack = Stack {
    transport: Transport::Raw,
    ..XHTTP_REALITY
};
const RAW_TLS: Stack = Stack {
    security: Security::Tls,
    ..RAW_REALITY
};
const FALLBACK_TLS: Stack = Stack {
    listener: Listener::Fallback,
    ..RAW_TLS
};
const GRPC_TLS: Stack = Stack {
    transport: Transport::Grpc,
    ..RAW_TLS
};
const UPGRADE_TLS: Stack = Stack {
    transport: Transport::Httpupgrade,
    ..RAW_TLS
};
const MKCP: Stack = Stack {
    transport: Transport::Mkcp,
    security: Security::None,
    ..RAW_TLS
};
const VLESS_STACKS: &[Stack] = &[
    SHARED_XHTTP,
    SHARED_WS,
    XHTTP_REALITY,
    RAW_TLS,
    RAW_REALITY,
    GRPC_TLS,
    UPGRADE_TLS,
];
const STREAM_STACKS: &[Stack] = &[RAW_TLS, SHARED_WS, GRPC_TLS, UPGRADE_TLS, MKCP];
const SS_STACKS: &[Stack] = &[Stack {
    security: Security::None,
    ..RAW_TLS
}];
const WIREGUARD_STACKS: &[Stack] = &[Stack {
    transport: Transport::Wireguard,
    security: Security::None,
    ..RAW_TLS
}];
const AMNEZIA_STACKS: &[Stack] = &[Stack {
    transport: Transport::Amneziawg,
    security: Security::None,
    ..RAW_TLS
}];
const MTPROTO_STACKS: &[Stack] = &[Stack {
    transport: Transport::Mtproto,
    security: Security::None,
    ..RAW_TLS
}];
const TUIC_STACKS: &[Stack] = &[Stack {
    transport: Transport::Tuic,
    ..RAW_TLS
}];
const MASQUE_STACKS: &[Stack] = &[Stack {
    transport: Transport::Masque,
    ..RAW_TLS
}];
const TUN_STACKS: &[Stack] = &[Stack {
    transport: Transport::Tun,
    security: Security::None,
    listener: Listener::Namespace,
}];
const TUNNEL_STACKS: &[Stack] = &[Stack {
    transport: Transport::Tunnel,
    security: Security::None,
    ..RAW_TLS
}];
const HYSTERIA_STACKS: &[Stack] = &[Stack {
    transport: Transport::Hysteria,
    ..RAW_TLS
}];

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

    pub fn stacks(self) -> &'static [Stack] {
        match self {
            Self::Vless => VLESS_STACKS,
            Self::Vmess => STREAM_STACKS,
            Self::Trojan => &[RAW_TLS, GRPC_TLS, FALLBACK_TLS],
            Self::Http | Self::Mixed => &[RAW_TLS],
            Self::Shadowsocks | Self::Shadowsocks2022 => SS_STACKS,
            Self::Hysteria2 => HYSTERIA_STACKS,
            Self::Wireguard => WIREGUARD_STACKS,
            Self::Tuic => TUIC_STACKS,
            Self::Masque => MASQUE_STACKS,
            Self::Tunnel => TUNNEL_STACKS,
            Self::Amneziawg => AMNEZIA_STACKS,
            Self::Mtproto => MTPROTO_STACKS,
            Self::Tun => TUN_STACKS,
            _ => &[],
        }
    }

    pub fn legacy(self) -> Option<Stack> {
        match self {
            Self::Xhttp => Some(SHARED_XHTTP),
            Self::Ws => Some(SHARED_WS),
            Self::Reality => Some(XHTTP_REALITY),
            _ => None,
        }
    }
}

pub fn inbound_capabilities() -> Value {
    let lock = nodectl_kernel::versions_lock();
    let sing_box = lock.version("sing-box").unwrap_or("1.14.12");
    let xray_masque = lock.version("xray-masque").unwrap_or("26.10.21");
    let amneziawg = lock.version("xray-amneziawg").unwrap_or("3.1.20260828");
    let mtg = lock.version("mtg-multi").unwrap_or("1.16.1");

    json!({
        "combinations": Protocol::MANAGED.into_iter().flat_map(|protocol| {
            protocol.stacks().iter().map(move |stack| json!({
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
                self.protocol.stacks().contains(&stack).then_some(stack)
            }
            _ => None,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub remark: String,
    pub description: String,
    pub node: String,
    pub inbound: String,
    pub addresses: Vec<String>,
    pub port: u16,
    pub tags: Vec<String>,
    pub enabled: bool,
    pub sni: String,
    pub alpn: Vec<String>,
    pub host_header: String,
    pub path: String,
    pub fingerprint: String,
    pub order: u16,
    pub mihomo_ip_version: IpVersion,
    pub mihomo_udp: bool,
    pub formats: BTreeSet<Format>,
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

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum CatalogueEdit {
    Inbound {
        id: Option<Uuid>,
        value: Option<Inbound>,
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
}

impl Catalogue {
    pub fn has_target(&self, id: &str) -> bool {
        if matches!(id, "xhttp" | "ws" | "reality") {
            return true;
        }
        Uuid::parse_str(id)
            .ok()
            .is_some_and(|uid| self.inbounds.contains_key(&uid))
    }
}

impl CatalogueEdit {
    pub fn apply(self, config: &mut Config, secrets: &mut Secrets) -> Result<bool, DomainError> {
        fn update<T>(
            rows: &mut BTreeMap<Uuid, T>,
            id: Option<Uuid>,
            value: Option<T>,
        ) -> Result<Uuid, DomainError> {
            if let Some(id) = id
                && !rows.contains_key(&id)
            {
                return Err(DomainError::new(ErrorCode::NotFound, "resource not found"));
            }
            if let Some(value) = value {
                let id = id.unwrap_or_else(Uuid::new_v4);
                rows.insert(id, value);
                Ok(id)
            } else {
                let id = id.ok_or_else(|| DomainError::new(ErrorCode::NotFound, "missing id"))?;
                rows.remove(&id);
                Ok(id)
            }
        }

        let management = config.management.get_or_insert_with(Catalogue::default);
        let mut secrets_changed = false;
        match self {
            Self::Inbound { id, value } => {
                update(&mut management.inbounds, id, value)?;
            }
            Self::Host { id, value } => {
                update(&mut management.hosts, id, value)?;
            }
            Self::Group { id, value } => {
                update(&mut management.groups, id, value)?;
            }
            Self::Upstream {
                id,
                value,
                credential,
                clear_credential,
            } => {
                let deleted = value.is_none();
                let uid = update(&mut management.upstreams, id, value)?;
                if deleted || clear_credential.unwrap_or(false) {
                    secrets_changed |= secrets.upstreams.remove(&uid).is_some();
                } else if let Some(cred) = credential {
                    secrets.upstreams.insert(uid, cred);
                    secrets_changed = true;
                }
            }
            Self::Rule { id, value } => {
                update(&mut management.rules, id, value)?;
            }
        }
        Ok(secrets_changed)
    }
}

pub fn validate_catalogue(c: &Config) -> Result<(), DomainError> {
    let Some(m) = &c.management else {
        return Ok(());
    };
    if m.inbounds.len() > 64 || m.hosts.len() > 128 || m.groups.len() > 64 {
        return Err(DomainError::validation("catalogue item limit exceeded"));
    }
    let mut tcp_ports = BTreeSet::from([c.ports.http, c.ports.https, c.ports.reality]);
    if let Some(web) = &c.web_services {
        tcp_ports.insert(web.librespeed_port);
        tcp_ports.insert(web.openlist_port);
    }
    let mut udp_ports = BTreeSet::new();
    if c.tls.http3 {
        udp_ports.insert(c.ports.https);
    }
    let mut paths: Vec<String> = vec![
        c.transport.xhttp.path.clone(),
        c.transport.ws.path.clone(),
        c.transport.reality.path.clone(),
    ];

    for (&id, inbound) in &m.inbounds {
        if id.is_nil() || inbound.remark.trim().is_empty() || inbound.remark.len() > 120 {
            return Err(DomainError::validation("invalid inbound id or remark"));
        }
        let stack = inbound
            .checked_stack()
            .ok_or_else(|| DomainError::validation("unsupported protocol/transport stack"))?;
        if let Some(tunnel) = &inbound.tunnel {
            tunnel.validate()?;
        }
        if let Some(tun) = &inbound.tun {
            tun.validate()?;
        }
        if stack.listener == Listener::Dedicated && inbound.port == 0 {
            return Err(DomainError::validation(
                "dedicated listener requires nonzero port",
            ));
        }
        if stack.listener == Listener::SharedHttps {
            if !config::route(&inbound.path, stack.transport == Transport::Xhttp) {
                return Err(DomainError::validation("invalid shared-https inbound path"));
            }
            if paths.iter().any(|p| config::overlap(p, &inbound.path)) {
                return Err(DomainError::validation(
                    "inbound path overlaps existing route",
                ));
            }
            paths.push(inbound.path.clone());
        } else if stack.listener == Listener::Dedicated {
            if !stack.uses_udp_socket() && !tcp_ports.insert(inbound.port) {
                return Err(DomainError::validation("duplicate TCP inbound port"));
            }
            if stack.uses_udp_socket() && !udp_ports.insert(inbound.port) {
                return Err(DomainError::validation("duplicate UDP inbound port"));
            }
        }
    }

    for (&id, host) in &m.hosts {
        if id.is_nil() || host.remark.trim().is_empty() || host.remark.len() > 120 {
            return Err(DomainError::validation("invalid host id or remark"));
        }
        if !m.has_target(&host.inbound) {
            return Err(DomainError::validation(
                "host references an unknown inbound",
            ));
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
