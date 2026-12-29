use crate::config::{self, Config, Secrets};
use base64::{Engine, engine::general_purpose::STANDARD};
use nodectl_kernel::DomainError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EgressProtocol {
    Socks5,
    Socks5Tls,
    HttpsConnect,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    #[serde(rename = "shadowsocks-2022")]
    Shadowsocks2022,
    Hysteria2,
    RoundRobin,
}

impl EgressProtocol {
    pub fn uses_tls(self) -> bool {
        !matches!(
            self,
            Self::Socks5 | Self::Shadowsocks | Self::Shadowsocks2022
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub name: String,
    pub enabled: bool,
    pub protocol: EgressProtocol,
    pub address: String,
    pub port: u16,
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub via: Option<Uuid>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    #[schemars(with = "BTreeSet<String>")]
    pub members: BTreeSet<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Credential {
    Password { username: String, password: String },
    Vless { id: String },
    Vmess { id: String },
    Secret { secret: String },
}

impl Credential {
    pub fn sensitive(&self) -> Vec<&str> {
        match self {
            Self::Password { username, password } => vec![username, password],
            Self::Vless { id } | Self::Vmess { id } => vec![id],
            Self::Secret { secret } => vec![secret],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub order: u16,
    pub enabled: bool,
    pub inbounds: BTreeSet<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub port_min: Option<u16>,
    pub port_max: Option<u16>,
    pub network: Option<Network>,
    pub outbound: String,
}

pub fn read_cidr(entry: &str) -> Option<(IpAddr, u8)> {
    if let Some((ip, prefix)) = entry.split_once('/') {
        let addr: IpAddr = ip.parse().ok()?;
        let bits: u8 = prefix.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some((addr, bits))
    } else {
        let addr: IpAddr = entry.parse().ok()?;
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        Some((addr, bits))
    }
}

pub fn upstream_chain(config: &Config, start: Uuid) -> Result<Vec<Uuid>, DomainError> {
    let management = config
        .management
        .as_ref()
        .ok_or_else(|| DomainError::validation("missing management catalogue"))?;
    let mut chain = Vec::new();
    let mut seen = BTreeSet::new();
    let mut cursor = Some(start);
    while let Some(id) = cursor {
        if !seen.insert(id) || chain.len() >= 8 {
            return Err(DomainError::validation(
                "upstream chain contains cycle or exceeds maximum depth",
            ));
        }
        let upstream = management
            .upstreams
            .get(&id)
            .ok_or_else(|| DomainError::validation("unknown upstream in chain"))?;
        if upstream.protocol == EgressProtocol::RoundRobin {
            return Err(DomainError::validation(
                "round-robin pool cannot be chained via `via`",
            ));
        }
        chain.push(id);
        cursor = upstream.via;
    }
    Ok(chain)
}

pub fn validate_egress(config: &Config, secrets: &Secrets) -> Result<(), DomainError> {
    let Some(management) = &config.management else {
        if !secrets.upstreams.is_empty() {
            return Err(DomainError::validation("unknown upstream credential"));
        }
        return Ok(());
    };
    if management.upstreams.len() > 32 || management.rules.len() > 128 {
        return Err(DomainError::validation("egress limit exceeded"));
    }
    if !secrets
        .upstreams
        .keys()
        .all(|id| management.upstreams.contains_key(id))
    {
        return Err(DomainError::validation("unknown upstream credential"));
    }

    let valid_name = |name: &str| {
        !name.trim().is_empty() && name.len() <= 120 && !name.chars().any(char::is_control)
    };

    for (id, upstream) in &management.upstreams {
        if id.is_nil() || !valid_name(&upstream.name) {
            return Err(DomainError::validation("invalid upstream name"));
        }
        if upstream.protocol == EgressProtocol::RoundRobin {
            let valid_pool = upstream.via.is_none()
                && upstream.address.is_empty()
                && upstream.port == 0
                && upstream.server_name.is_empty()
                && !secrets.upstreams.contains_key(id)
                && (!upstream.enabled || upstream.members.len() >= 2)
                && upstream.members.iter().all(|member| {
                    management.upstreams.get(member).is_some_and(|candidate| {
                        candidate.protocol != EgressProtocol::RoundRobin
                            && (!upstream.enabled || candidate.enabled)
                    })
                });
            if !valid_pool {
                return Err(DomainError::validation("invalid_upstream_pool"));
            }
            continue;
        }
        if !upstream.members.is_empty() {
            return Err(DomainError::validation("invalid_upstream_pool"));
        }
        upstream_chain(config, *id)?;
        if !(upstream.port > 0
            && (config::domain(&upstream.address)
                || upstream
                    .address
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !ip.is_multicast() && !ip.is_unspecified())))
        {
            return Err(DomainError::validation("invalid upstream address"));
        }
        let tls_ok = if upstream.protocol.uses_tls() {
            config::domain(&upstream.server_name)
        } else {
            upstream.server_name.is_empty()
        };
        if !tls_ok {
            return Err(DomainError::validation(
                "TLS upstream needs a verified server_name",
            ));
        }
        match (upstream.protocol, secrets.upstreams.get(id)) {
            (EgressProtocol::Vless, Some(Credential::Vless { id }))
            | (EgressProtocol::Vmess, Some(Credential::Vmess { id })) => {
                if !Uuid::parse_str(id).is_ok_and(|uid| !uid.is_nil()) {
                    return Err(DomainError::validation("invalid upstream UUID"));
                }
            }
            (_, None) if !upstream.enabled => {}
            (
                EgressProtocol::Socks5 | EgressProtocol::Socks5Tls | EgressProtocol::HttpsConnect,
                Some(Credential::Password { username, password }),
            ) => {
                if username.is_empty()
                    || password.is_empty()
                    || username.len() > 128
                    || password.len() > 128
                    || username.contains(':')
                    || username.chars().any(char::is_control)
                    || password.chars().any(char::is_control)
                {
                    return Err(DomainError::validation("invalid upstream credential"));
                }
            }
            (
                EgressProtocol::Socks5 | EgressProtocol::Socks5Tls | EgressProtocol::HttpsConnect,
                None,
            ) => {}
            (
                EgressProtocol::Trojan | EgressProtocol::Shadowsocks | EgressProtocol::Hysteria2,
                Some(Credential::Secret { secret }),
            ) => {
                if secret.is_empty() || secret.len() > 256 || secret.chars().any(char::is_control) {
                    return Err(DomainError::validation("invalid upstream secret"));
                }
            }
            (EgressProtocol::Shadowsocks2022, Some(Credential::Secret { secret })) => {
                let keys: Vec<_> = secret.split(':').collect();
                if keys.len() > 2
                    || !keys
                        .iter()
                        .all(|k| STANDARD.decode(k).is_ok_and(|raw| raw.len() == 16))
                {
                    return Err(DomainError::validation(
                        "Shadowsocks-2022 requires 1 or 2 base64 AES-128 keys",
                    ));
                }
            }
            _ => {
                return Err(DomainError::validation(
                    "invalid credential for upstream protocol",
                ));
            }
        }
    }

    let mut orders = BTreeSet::new();
    for (&id, rule) in &management.rules {
        if id.is_nil() || !valid_name(&rule.name) || !orders.insert(rule.order) {
            return Err(DomainError::validation(
                "invalid or duplicate routing rule order",
            ));
        }
        if !rule
            .inbounds
            .iter()
            .all(|target| management.has_target(target))
        {
            return Err(DomainError::validation(
                "rule references an unknown inbound",
            ));
        }
        if rule.domains.len() > 32 || !rule.domains.iter().all(|d| config::domain(d)) {
            return Err(DomainError::validation("invalid routing rule domain"));
        }
        if rule.ips.len() > 32 || !rule.ips.iter().all(|ip| read_cidr(ip).is_some()) {
            return Err(DomainError::validation("invalid routing rule IP/CIDR"));
        }
        if let (Some(min), Some(max)) = (rule.port_min, rule.port_max)
            && (min == 0 || min > max)
        {
            return Err(DomainError::validation("invalid routing rule port range"));
        }
    }
    Ok(())
}
