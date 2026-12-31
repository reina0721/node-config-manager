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
    LeastPing,
}

impl EgressProtocol {
    pub const fn is_balancer(self) -> bool {
        matches!(self, Self::RoundRobin | Self::LeastPing)
    }

    pub fn uses_tls(self) -> bool {
        !matches!(
            self,
            Self::Socks5
                | Self::Shadowsocks
                | Self::Shadowsocks2022
                | Self::RoundRobin
                | Self::LeastPing
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OutboundTransport {
    Raw,
    Ws,
    Grpc,
    Xhttp,
    Httpupgrade,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OutboundSecurity {
    None,
    Tls,
    Reality,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamStreamSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<OutboundTransport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<OutboundSecurity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<crate::catalogue::XhttpMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<crate::catalogue::VlessFlow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<UpstreamStreamSettings>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    pub outbound: String,
}

pub fn valid_routing_domain(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return false;
    }
    if let Some(tag) = trimmed.strip_prefix("geosite:") {
        return !tag.is_empty()
            && tag.len() <= 64
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@' | '!'));
    }
    if let Some(d) = trimmed
        .strip_prefix("domain:")
        .or_else(|| trimmed.strip_prefix("full:"))
    {
        return config::domain(d);
    }
    if let Some(kw) = trimmed.strip_prefix("keyword:") {
        return !kw.is_empty() && !kw.chars().any(char::is_whitespace);
    }
    if let Some(re) = trimmed.strip_prefix("regexp:") {
        return !re.is_empty() && re.len() <= 192;
    }
    config::domain(trimmed)
}

pub fn valid_routing_ip(entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Some(tag) = trimmed.strip_prefix("geoip:") {
        return !tag.is_empty()
            && tag.len() <= 64
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '!'));
    }
    read_cidr(trimmed).is_some()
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
        if upstream.protocol.is_balancer() {
            return Err(DomainError::validation(
                "balancer pool cannot be chained via `via`",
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
        if upstream.protocol.is_balancer() {
            let valid_pool = upstream.via.is_none()
                && upstream.address.is_empty()
                && upstream.port == 0
                && upstream.server_name.is_empty()
                && upstream.stream.is_none()
                && !secrets.upstreams.contains_key(id)
                && (!upstream.enabled || upstream.members.len() >= 2)
                && upstream.members.iter().all(|member| {
                    management.upstreams.get(member).is_some_and(|candidate| {
                        !candidate.protocol.is_balancer()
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
        let effective_security = upstream.stream.as_ref().and_then(|s| s.security).unwrap_or(
            if upstream.protocol.uses_tls() {
                OutboundSecurity::Tls
            } else {
                OutboundSecurity::None
            },
        );
        let tls_ok = if effective_security != OutboundSecurity::None {
            config::domain(&upstream.server_name)
        } else {
            upstream.server_name.is_empty() || config::domain(&upstream.server_name)
        };
        if !tls_ok {
            return Err(DomainError::validation(
                "TLS/REALITY upstream needs a verified server_name",
            ));
        }
        if let Some(stream) = &upstream.stream {
            if let Some(path) = &stream.path
                && (path.len() > 256 || path.chars().any(char::is_control))
            {
                return Err(DomainError::validation("invalid upstream stream path"));
            }
            if let Some(host) = &stream.host
                && !host.is_empty()
                && !config::domain(host)
            {
                return Err(DomainError::validation("invalid upstream stream host"));
            }
            if effective_security == OutboundSecurity::Reality {
                if !matches!(
                    upstream.protocol,
                    EgressProtocol::Vless | EgressProtocol::Trojan
                ) {
                    return Err(DomainError::validation(
                        "REALITY upstream requires VLESS or Trojan",
                    ));
                }
                let tr = stream.transport.unwrap_or(OutboundTransport::Raw);
                if !matches!(
                    tr,
                    OutboundTransport::Raw | OutboundTransport::Grpc | OutboundTransport::Xhttp
                ) {
                    return Err(DomainError::validation(
                        "REALITY upstream requires raw, grpc, or xhttp transport",
                    ));
                }
                let Some(pbk) = stream.reality_public_key.as_deref() else {
                    return Err(DomainError::validation(
                        "REALITY upstream requires reality_public_key",
                    ));
                };
                config::key_bytes(pbk.trim())?;
                if let Some(sid) = &stream.reality_short_id {
                    let s = sid.trim();
                    if s.len() > 16 || !s.len().is_multiple_of(2) || hex::decode(s).is_err() {
                        return Err(DomainError::validation("invalid upstream reality_short_id"));
                    }
                }
            }
            if let Some(fp) = &stream.fingerprint
                && (fp.len() > 64 || fp.chars().any(char::is_control))
            {
                return Err(DomainError::validation(
                    "invalid upstream stream fingerprint",
                ));
            }
            if let Some(alpn) = &stream.alpn
                && (alpn.len() > 8
                    || alpn
                        .iter()
                        .any(|a| a.is_empty() || a.len() > 32 || a.chars().any(char::is_control)))
            {
                return Err(DomainError::validation("invalid upstream stream alpn"));
            }
            if stream.flow == Some(crate::catalogue::VlessFlow::Vision)
                && (upstream.protocol != EgressProtocol::Vless
                    || stream.transport.unwrap_or(OutboundTransport::Raw) != OutboundTransport::Raw
                    || effective_security == OutboundSecurity::None)
            {
                return Err(DomainError::validation(
                    "upstream flow requires VLESS over raw TLS/REALITY",
                ));
            }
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
                let lens: Option<Vec<usize>> = keys
                    .iter()
                    .map(|k| STANDARD.decode(k).ok().map(|raw| raw.len()))
                    .collect();
                let uniform_ok = lens.is_some_and(|ls| {
                    !ls.is_empty()
                        && ls.len() <= 2
                        && matches!(ls[0], 16 | 32)
                        && ls.iter().all(|&l| l == ls[0])
                });
                if !uniform_ok {
                    return Err(DomainError::validation(
                        "Shadowsocks-2022 requires 1 or 2 uniform base64 16-byte or 32-byte keys",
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
        if rule.domains.len() > 64 || !rule.domains.iter().all(|d| valid_routing_domain(d)) {
            return Err(DomainError::validation("invalid routing rule domain"));
        }
        if rule.ips.len() > 64 || !rule.ips.iter().all(|ip| valid_routing_ip(ip)) {
            return Err(DomainError::validation("invalid routing rule IP/CIDR"));
        }
        if let (Some(min), Some(max)) = (rule.port_min, rule.port_max)
            && (min == 0 || min > max)
        {
            return Err(DomainError::validation("invalid routing rule port range"));
        }
        if rule.protocols.len() > 8
            || !rule
                .protocols
                .iter()
                .all(|p| matches!(p.as_str(), "bittorrent" | "http" | "tls" | "quic"))
        {
            return Err(DomainError::validation(
                "invalid routing rule protocol matcher",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_domain_and_ip_matchers_accept_xray_prefixes() {
        for d in [
            "example.com",
            "geosite:cn",
            "geosite:category-ads-all",
            "geosite:geolocation-!cn",
            "domain:openai.com",
            "full:api.github.com",
            "keyword:google",
            "regexp:^ads\\..*\\.com$",
        ] {
            assert!(valid_routing_domain(d), "should accept domain matcher: {d}");
        }
        for bad in [
            "",
            "geosite:",
            "domain:not a domain",
            "keyword:has space",
            "geosite:bad;cmd",
        ] {
            assert!(
                !valid_routing_domain(bad),
                "should reject domain matcher: {bad}"
            );
        }

        for ip in [
            "10.0.0.0/8",
            "2001:db8::/32",
            "1.1.1.1",
            "geoip:cn",
            "geoip:private",
            "geoip:!cn",
        ] {
            assert!(valid_routing_ip(ip), "should accept ip matcher: {ip}");
        }
        for bad in ["", "geoip:", "geoip:bad;cmd", "999.999.999.999"] {
            assert!(!valid_routing_ip(bad), "should reject ip matcher: {bad}");
        }
    }
}
