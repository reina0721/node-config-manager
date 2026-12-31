#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: egress upstreams, post-authentication routing rules,
//! deterministic route-match simulator, and async outbound diagnostics.

pub mod dto;
pub mod http;

pub use dto::{
    EgressProbeRequest, EgressProbeResponse, EgressProbeTarget, OutboundProbeResult,
    OutboundTestRequest, RoutingMatchRequest, RoutingMatchResponse,
};
pub use http::{EgressApiDoc, EgressHttpContributor};

use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, HealthCheck, HealthContributor, RenderContributor,
    catalogue::{
        Catalogue, Inbound, Listener, VlessFlow, XhttpMode, adapt_legacy_v1_to_catalogue,
        seed_inbound_uuid,
    },
    egress::{
        Credential, EgressProtocol, OutboundSecurity, OutboundTransport, Upstream, read_cidr,
    },
    spi::RenderContext,
};
use nodectl_kernel::DomainError;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BalancerStrategy {
    RoundRobin,
    LeastPing,
}

impl BalancerStrategy {
    const fn as_xray_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "roundRobin",
            Self::LeastPing => "leastPing",
        }
    }
}

pub fn upstream_tag(id: Uuid) -> String {
    format!("upstream-{}", id.simple())
}

pub fn balancer_tag(id: Uuid) -> String {
    format!("balancer-{}", id.simple())
}

pub fn inbound_tag(id: Uuid, inbound: &Inbound) -> String {
    inbound
        .tag
        .clone()
        .unwrap_or_else(|| format!("managed-{}", id.simple()))
}

/// Resolve a `Rule.inbounds` entry (legacy slot `"xhttp"`/`"ws"`/`"reality"`, UUID string, or
/// raw Xray tag) into the exact compiled Xray `inboundTag` value(s) emitted by `compile_xray_inbounds`.
pub fn resolve_rule_inbound_tags(
    config: &Config,
    effective: &Catalogue,
    target: &str,
) -> Vec<String> {
    let uid_opt = match target {
        "xhttp" | "ws" | "reality" => Some(seed_inbound_uuid(target)),
        other => Uuid::parse_str(other).ok(),
    };
    let Some(uid) = uid_opt else {
        return vec![target.to_owned()];
    };
    let Some(ib) = effective.inbounds.get(&uid) else {
        return vec![target.to_owned()];
    };
    let base_tag = inbound_tag(uid, ib);
    let needs_v6_clone = ib
        .checked_stack()
        .is_some_and(|s| s.listener == Listener::Dedicated)
        && ib.listen.is_none()
        && !config.node.ipv6.is_empty();
    if needs_v6_clone {
        vec![base_tag.clone(), format!("{base_tag}-ipv6")]
    } else {
        vec![base_tag]
    }
}

fn ss2022_method_for_secret(secret: &str) -> &'static str {
    let first_key = secret.split(':').next().unwrap_or("").trim();
    let padding = first_key
        .bytes()
        .rev()
        .take(2)
        .filter(|&b| b == b'=')
        .count();
    let decoded_len = if first_key.len() >= padding && first_key.len().is_multiple_of(4) {
        (first_key.len() / 4) * 3 - padding
    } else {
        0
    };
    if decoded_len == 32 {
        "2022-blake3-aes-256-gcm"
    } else {
        "2022-blake3-aes-128-gcm"
    }
}

fn compile_upstream_stream(
    upstream: &Upstream,
    default_network: &str,
    default_stream: Option<Value>,
) -> Option<Value> {
    let Some(st) = &upstream.stream else {
        return default_stream;
    };

    if upstream.protocol == EgressProtocol::Hysteria2 {
        let mut base = default_stream?;
        if let Some(tls) = base.get_mut("tlsSettings").and_then(Value::as_object_mut) {
            tls.insert("allowInsecure".into(), json!(st.allow_insecure));
            if let Some(fp) = st.fingerprint.as_deref().filter(|f| !f.is_empty()) {
                tls.insert("fingerprint".into(), json!(fp));
            }
            if let Some(alpn) = &st.alpn
                && !alpn.is_empty()
            {
                tls.insert("alpn".into(), json!(alpn));
            }
        }
        return Some(base);
    }

    let network = match st.transport {
        Some(OutboundTransport::Raw) => "raw",
        Some(OutboundTransport::Ws) => "ws",
        Some(OutboundTransport::Grpc) => "grpc",
        Some(OutboundTransport::Xhttp) => "xhttp",
        Some(OutboundTransport::Httpupgrade) => "httpupgrade",
        None => default_network,
    };
    let effective_security = st.security.unwrap_or(if upstream.protocol.uses_tls() {
        OutboundSecurity::Tls
    } else {
        OutboundSecurity::None
    });
    let sec_str = match effective_security {
        OutboundSecurity::None => "none",
        OutboundSecurity::Tls => "tls",
        OutboundSecurity::Reality => "reality",
    };

    let mut stream = json!({
        "network": network,
        "security": sec_str
    });

    match st.transport {
        Some(OutboundTransport::Ws) => {
            let mut ws =
                json!({ "path": st.path.as_deref().filter(|p| !p.is_empty()).unwrap_or("/") });
            if let Some(h) = st.host.as_deref().filter(|h| !h.is_empty()) {
                ws["headers"] = json!({ "Host": h });
            }
            stream["wsSettings"] = ws;
        }
        Some(OutboundTransport::Grpc) => {
            let svc = st.path.as_deref().unwrap_or("").trim_matches('/');
            stream["grpcSettings"] = json!({ "serviceName": svc });
        }
        Some(OutboundTransport::Xhttp) => {
            let mode = st.xhttp_mode.unwrap_or(XhttpMode::StreamOne).as_str();
            let mut xhttp = json!({
                "path": st.path.as_deref().filter(|p| !p.is_empty()).unwrap_or("/"),
                "mode": mode
            });
            if let Some(h) = st.host.as_deref().filter(|h| !h.is_empty()) {
                xhttp["host"] = json!(h);
            }
            stream["xhttpSettings"] = xhttp;
        }
        Some(OutboundTransport::Httpupgrade) => {
            let mut hu =
                json!({ "path": st.path.as_deref().filter(|p| !p.is_empty()).unwrap_or("/") });
            if let Some(h) = st.host.as_deref().filter(|h| !h.is_empty()) {
                hu["host"] = json!(h);
            }
            stream["httpupgradeSettings"] = hu;
        }
        Some(OutboundTransport::Raw) | None => {}
    }

    match effective_security {
        OutboundSecurity::Tls => {
            let mut tls = json!({
                "serverName": upstream.server_name,
                "allowInsecure": st.allow_insecure
            });
            if let Some(fp) = st.fingerprint.as_deref().filter(|f| !f.is_empty()) {
                tls["fingerprint"] = json!(fp);
            }
            if let Some(alpn) = &st.alpn
                && !alpn.is_empty()
            {
                tls["alpn"] = json!(alpn);
            }
            stream["tlsSettings"] = tls;
        }
        OutboundSecurity::Reality => {
            let mut reality = json!({
                "serverName": upstream.server_name,
                "fingerprint": st
                    .fingerprint
                    .as_deref()
                    .filter(|f| !f.is_empty())
                    .unwrap_or("chrome"),
                "password": st.reality_public_key.as_deref().map(str::trim).unwrap_or(""),
                "shortId": st.reality_short_id.as_deref().map(str::trim).unwrap_or("")
            });
            if let Some(spx) = st.path.as_deref().filter(|p| !p.is_empty())
                && matches!(st.transport, None | Some(OutboundTransport::Raw))
            {
                reality["spiderX"] = json!(spx);
            }
            stream["realitySettings"] = reality;
        }
        OutboundSecurity::None => {}
    }

    Some(stream)
}

fn compile_upstream_outbound(
    id: Uuid,
    upstream: &Upstream,
    credential: Option<&Credential>,
    upstreams: &BTreeMap<Uuid, Upstream>,
) -> Option<Value> {
    if !upstream.enabled || upstream.protocol.is_balancer() {
        return None;
    }

    let tag = upstream_tag(id);
    let tls_stream = |network: &str| {
        json!({
            "network": network,
            "security": "tls",
            "tlsSettings": {
                "serverName": upstream.server_name,
                "allowInsecure": false
            }
        })
    };

    let (protocol, settings, default_network, default_stream): (&str, Value, &str, Option<Value>) =
        match upstream.protocol {
            EgressProtocol::Socks5 => {
                let mut server = json!({
                    "address": upstream.address,
                    "port": upstream.port
                });
                if let Some(Credential::Password { username, password }) = credential {
                    server["users"] = json!([{ "user": username, "pass": password }]);
                }
                ("socks", json!({ "servers": [server] }), "raw", None)
            }
            EgressProtocol::Socks5Tls => {
                let mut server = json!({
                    "address": upstream.address,
                    "port": upstream.port
                });
                if let Some(Credential::Password { username, password }) = credential {
                    server["users"] = json!([{ "user": username, "pass": password }]);
                }
                (
                    "socks",
                    json!({ "servers": [server] }),
                    "tcp",
                    Some(tls_stream("tcp")),
                )
            }
            EgressProtocol::HttpsConnect => {
                let mut server = json!({
                    "address": upstream.address,
                    "port": upstream.port
                });
                if let Some(Credential::Password { username, password }) = credential {
                    server["users"] = json!([{ "user": username, "pass": password }]);
                }
                (
                    "http",
                    json!({ "servers": [server] }),
                    "tcp",
                    Some(tls_stream("tcp")),
                )
            }
            EgressProtocol::Vless => {
                let client_id = match credential {
                    Some(Credential::Vless { id }) => id.as_str(),
                    _ => "",
                };
                let mut st = json!({
                    "address": upstream.address,
                    "port": upstream.port,
                    "id": client_id,
                    "encryption": "none"
                });
                if upstream.stream.as_ref().and_then(|s| s.flow) == Some(VlessFlow::Vision) {
                    st["flow"] = json!("xtls-rprx-vision");
                }
                ("vless", st, "raw", Some(tls_stream("raw")))
            }
            EgressProtocol::Vmess => {
                let client_id = match credential {
                    Some(Credential::Vmess { id }) => id.as_str(),
                    _ => "",
                };
                (
                    "vmess",
                    json!({
                        "address": upstream.address,
                        "port": upstream.port,
                        "id": client_id
                    }),
                    "raw",
                    Some(tls_stream("raw")),
                )
            }
            EgressProtocol::Trojan => {
                let password = match credential {
                    Some(Credential::Secret { secret }) => secret.as_str(),
                    _ => "",
                };
                (
                    "trojan",
                    json!({
                        "address": upstream.address,
                        "port": upstream.port,
                        "password": password
                    }),
                    "raw",
                    Some(tls_stream("raw")),
                )
            }
            EgressProtocol::Shadowsocks => {
                let password = match credential {
                    Some(Credential::Secret { secret }) => secret.as_str(),
                    _ => "",
                };
                (
                    "shadowsocks",
                    json!({
                        "address": upstream.address,
                        "port": upstream.port,
                        "method": "chacha20-ietf-poly1305",
                        "password": password
                    }),
                    "raw",
                    None,
                )
            }
            EgressProtocol::Shadowsocks2022 => {
                let password = match credential {
                    Some(Credential::Secret { secret }) => secret.as_str(),
                    _ => "",
                };
                let method = ss2022_method_for_secret(password);
                (
                    "shadowsocks",
                    json!({
                        "address": upstream.address,
                        "port": upstream.port,
                        "method": method,
                        "password": password
                    }),
                    "raw",
                    None,
                )
            }
            EgressProtocol::Hysteria2 => {
                let auth = match credential {
                    Some(Credential::Secret { secret }) => secret.as_str(),
                    _ => "",
                };
                (
                    "hysteria",
                    json!({
                        "version": 2,
                        "address": upstream.address,
                        "port": upstream.port
                    }),
                    "hysteria",
                    Some(json!({
                        "network": "hysteria",
                        "hysteriaSettings": {
                            "version": 2,
                            "auth": auth
                        },
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": upstream.server_name,
                            "allowInsecure": false
                        }
                    })),
                )
            }
            EgressProtocol::RoundRobin | EgressProtocol::LeastPing => return None,
        };

    let stream_settings = compile_upstream_stream(upstream, default_network, default_stream);

    let mut outbound = json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings
    });
    if let Some(stream) = stream_settings {
        outbound["streamSettings"] = stream;
    }
    if let Some(via_id) = upstream.via
        && upstreams
            .get(&via_id)
            .is_some_and(|u| u.enabled && !u.protocol.is_balancer())
    {
        outbound["proxySettings"] = json!({
            "tag": upstream_tag(via_id)
        });
    }
    Some(outbound)
}

pub(crate) fn merge_balancer_entry(
    xray_json: &mut Value,
    tag: String,
    selector: Vec<String>,
    strategy: BalancerStrategy,
) {
    if selector.is_empty() {
        return;
    }
    if !xray_json["routing"].is_object() {
        xray_json["routing"] = json!({
            "domainStrategy": "IPIfNonMatch",
            "rules": []
        });
    }
    let balancers_val = xray_json["routing"]
        .as_object_mut()
        .expect("routing object")
        .entry("balancers".to_owned())
        .or_insert_with(|| json!([]));
    if !balancers_val.is_array() {
        *balancers_val = json!([]);
    }
    let entry = json!({
        "tag": tag,
        "selector": selector,
        "strategy": { "type": strategy.as_xray_str() }
    });
    if let Some(balancers) = balancers_val.as_array_mut() {
        if let Some(existing) = balancers.iter_mut().find(|b| b["tag"] == entry["tag"]) {
            *existing = entry;
        } else {
            balancers.push(entry);
        }
    }

    if strategy == BalancerStrategy::LeastPing {
        if !xray_json["observatory"].is_object() {
            xray_json["observatory"] = json!({
                "subjectSelector": [],
                "probeURL": "https://www.gstatic.com/generate_204",
                "probeInterval": "1m"
            });
        }
        if let Some(obs) = xray_json["observatory"].as_object_mut() {
            let subj_val = obs
                .entry("subjectSelector".to_owned())
                .or_insert_with(|| json!([]));
            if !subj_val.is_array() {
                *subj_val = json!([]);
            }
            if let Some(subjects) = subj_val.as_array_mut() {
                for sel in selector {
                    if !subjects.iter().any(|s| s.as_str() == Some(sel.as_str())) {
                        subjects.push(json!(sel));
                    }
                }
            }
        }
    }
}

fn resolve_rule_target(
    raw_outbound: &str,
    upstreams: &BTreeMap<Uuid, Upstream>,
    active_balancers: &BTreeSet<Uuid>,
) -> Option<(&'static str, String)> {
    if let Ok(uid) = Uuid::parse_str(raw_outbound) {
        if active_balancers.contains(&uid) {
            return Some(("balancerTag", balancer_tag(uid)));
        }
        if let Some(u) = upstreams.get(&uid)
            && u.enabled
            && !u.protocol.is_balancer()
        {
            return Some(("outboundTag", upstream_tag(uid)));
        }
        return None;
    }
    for (&id, u) in upstreams {
        let btag = balancer_tag(id);
        let utag = upstream_tag(id);
        if raw_outbound == btag || raw_outbound == utag {
            if active_balancers.contains(&id) {
                return Some(("balancerTag", btag));
            }
            if u.enabled && !u.protocol.is_balancer() {
                return Some(("outboundTag", utag));
            }
            return None;
        }
    }
    Some(("outboundTag", raw_outbound.to_owned()))
}

fn matches_ip_pattern(req_ip: &str, rule_ip: &str) -> bool {
    let req_trimmed = req_ip.trim();
    let rule_trimmed = rule_ip.trim();
    if req_trimmed.is_empty() || rule_trimmed.is_empty() {
        return false;
    }
    if req_trimmed.eq_ignore_ascii_case(rule_trimmed) {
        return true;
    }
    let Ok(target_ip) = req_trimmed.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Some((net_ip, prefix)) = read_cidr(rule_trimmed) else {
        return false;
    };
    match (target_ip, net_ip) {
        (std::net::IpAddr::V4(t), std::net::IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (std::net::IpAddr::V6(t), std::net::IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn matches_domain_pattern(domain_lower: &str, raw_pattern: &str) -> bool {
    let pat = raw_pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Some(exact) = pat.strip_prefix("full:") {
        !exact.is_empty() && domain_lower == exact
    } else if let Some(sub) = pat.strip_prefix("domain:") {
        !sub.is_empty() && (domain_lower == sub || domain_lower.ends_with(&format!(".{sub}")))
    } else if let Some(kw) = pat.strip_prefix("keyword:") {
        !kw.is_empty() && domain_lower.contains(kw)
    } else {
        domain_lower == pat || domain_lower.ends_with(&format!(".{pat}"))
    }
}

#[derive(Clone, Debug)]
pub struct EgressDomain {
    probe_semaphore: Arc<tokio::sync::Semaphore>,
}

impl Default for EgressDomain {
    fn default() -> Self {
        Self::new()
    }
}

impl EgressDomain {
    pub fn new() -> Self {
        Self {
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
        }
    }

    pub fn probe_semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.probe_semaphore
    }

    pub fn needs_ingress(config: &Config) -> bool {
        config.management.as_ref().is_some_and(|m| {
            m.rules.values().any(|r| r.enabled) || m.upstreams.values().any(|u| u.enabled)
        })
    }

    /// Deterministic first-match routing preview evaluating `config.management.rules`
    /// in ascending `order`, falling back to configured CN-WARP / WARP / direct policy.
    pub fn match_route(config: &Config, req: &RoutingMatchRequest) -> RoutingMatchResponse {
        let domain_lower = req.domain.trim().to_ascii_lowercase();
        if let Some(m) = &config.management {
            let effective = adapt_legacy_v1_to_catalogue(config);
            let mut ordered: Vec<(Uuid, &nodectl_contracts::egress::Rule)> = m
                .rules
                .iter()
                .filter(|(_, r)| r.enabled)
                .map(|(&id, r)| (id, r))
                .collect();
            ordered.sort_by_key(|(id, r)| (r.order, *id));

            for (id, rule) in ordered {
                if !rule.inbounds.is_empty() {
                    let inbound_matched = rule.inbounds.iter().any(|target| {
                        target == &req.inbound
                            || resolve_rule_inbound_tags(config, &effective, target)
                                .iter()
                                .any(|tag| tag == &req.inbound)
                    });
                    if !inbound_matched {
                        continue;
                    }
                }
                if let Some(net) = rule.network
                    && net != req.network
                {
                    continue;
                }
                if let Some(min) = rule.port_min
                    && req.port < min
                {
                    continue;
                }
                if let Some(max) = rule.port_max
                    && req.port > max
                {
                    continue;
                }
                if !rule.protocols.is_empty() {
                    // Protocol-specific rules (e.g. bittorrent) do not match generic L4/domain probes
                    // unless an explicit application protocol is supplied.
                    continue;
                }
                if !rule.domains.is_empty()
                    && !rule
                        .domains
                        .iter()
                        .any(|d| matches_domain_pattern(&domain_lower, d))
                {
                    continue;
                }
                if !rule.ips.is_empty()
                    && !rule.ips.iter().any(|ip| matches_ip_pattern(&req.ip, ip))
                {
                    continue;
                }
                return RoutingMatchResponse {
                    matched_rule: Some(id),
                    rule_name: Some(rule.name.clone()),
                    outbound: rule.outbound.clone(),
                };
            }
        }

        if config.cn_warp.as_ref().is_some_and(|w| w.enabled) && domain_lower.ends_with(".cn") {
            return RoutingMatchResponse {
                matched_rule: None,
                rule_name: Some("cn-warp-geosite".into()),
                outbound: "cn-warp".into(),
            };
        }

        RoutingMatchResponse {
            matched_rule: None,
            rule_name: Some("direct-default".into()),
            outbound: "direct".into(),
        }
    }
}

impl DomainModule for EgressDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.egress",
            depends_on: &["sys.store"],
            owned_state_paths: &[],
            managed_systemd_units: &[],
            config_sections: &["management"],
        }
    }

    fn render(&self) -> Option<Arc<dyn RenderContributor>> {
        Some(Arc::new(self.clone()))
    }

    fn health(&self) -> Option<Arc<dyn HealthContributor>> {
        Some(Arc::new(self.clone()))
    }
}

impl RenderContributor for EgressDomain {
    fn id(&self) -> &'static str {
        "dom.egress"
    }

    fn contribute_xray(
        &self,
        ctx: &RenderContext<'_>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        let config = ctx.validated.config();
        let secrets = ctx.validated.secrets();
        let Some(m) = &config.management else {
            return Ok(());
        };

        // 1. Compile enabled non-balancer upstreams into `outbounds` (non-destructively).
        if !xray_json["outbounds"].is_array() {
            xray_json["outbounds"] = json!([]);
        }
        if let Some(outbounds) = xray_json["outbounds"].as_array_mut() {
            for (&id, upstream) in &m.upstreams {
                let cred = secrets.upstreams.get(&id);
                let Some(entry) = compile_upstream_outbound(id, upstream, cred, &m.upstreams)
                else {
                    continue;
                };
                if let Some(existing) = outbounds.iter_mut().find(|o| o["tag"] == entry["tag"]) {
                    *existing = entry;
                } else {
                    outbounds.push(entry);
                }
            }
        }

        // 2. Compile enabled balancer pools (RoundRobin / LeastPing) into `routing.balancers`.
        let mut active_balancers = BTreeSet::new();
        for (&id, upstream) in &m.upstreams {
            if !upstream.enabled || !upstream.protocol.is_balancer() {
                continue;
            }
            let selector: Vec<String> = upstream
                .members
                .iter()
                .filter(|member_id| {
                    m.upstreams
                        .get(member_id)
                        .is_some_and(|u| u.enabled && !u.protocol.is_balancer())
                })
                .map(|member_id| upstream_tag(*member_id))
                .collect();
            if selector.is_empty() {
                continue;
            }
            let strategy = match upstream.protocol {
                EgressProtocol::LeastPing => BalancerStrategy::LeastPing,
                _ => BalancerStrategy::RoundRobin,
            };
            active_balancers.insert(id);
            merge_balancer_entry(xray_json, balancer_tag(id), selector, strategy);
        }

        // 3. Compile enabled routing rules in ascending `(order, id)` without clobbering existing rules.
        let mut ordered_rules: Vec<(Uuid, &nodectl_contracts::egress::Rule)> = m
            .rules
            .iter()
            .filter(|(_, r)| r.enabled)
            .map(|(&id, r)| (id, r))
            .collect();
        ordered_rules.sort_by_key(|(id, r)| (r.order, *id));

        if !ordered_rules.is_empty() {
            let effective = adapt_legacy_v1_to_catalogue(config);
            let configured_strategy = config
                .xray
                .as_ref()
                .map(|x| x.domain_strategy.as_str())
                .unwrap_or("IPIfNonMatch");
            if !xray_json["routing"].is_object() {
                xray_json["routing"] = json!({
                    "domainStrategy": configured_strategy,
                    "rules": []
                });
            }
            if let Some(routing_obj) = xray_json["routing"].as_object_mut() {
                routing_obj
                    .entry("domainStrategy".to_owned())
                    .or_insert_with(|| json!(configured_strategy));
                let rules_val = routing_obj
                    .entry("rules".to_owned())
                    .or_insert_with(|| json!([]));
                if !rules_val.is_array() {
                    *rules_val = json!([]);
                }
                if let Some(rules_arr) = rules_val.as_array_mut() {
                    for (_, rule) in ordered_rules {
                        let Some((target_key, target_val)) =
                            resolve_rule_target(&rule.outbound, &m.upstreams, &active_balancers)
                        else {
                            continue;
                        };
                        let mut entry = json!({
                            "type": "field",
                            target_key: target_val,
                        });
                        if !rule.inbounds.is_empty() {
                            let mut mapped_tags = Vec::new();
                            for raw_ib in &rule.inbounds {
                                for tag in resolve_rule_inbound_tags(config, &effective, raw_ib) {
                                    if !mapped_tags.contains(&tag) {
                                        mapped_tags.push(tag);
                                    }
                                }
                            }
                            entry["inboundTag"] = json!(mapped_tags);
                        }
                        if !rule.protocols.is_empty() {
                            // Protocol-specific rules (e.g. bittorrent) do not match generic L4/domain probes
                            // unless an explicit application protocol is supplied.
                            continue;
                        }
                        if !rule.domains.is_empty() {
                            entry["domain"] = json!(rule.domains);
                        }
                        if !rule.ips.is_empty() {
                            entry["ip"] = json!(rule.ips);
                        }
                        if let Some(net) = rule.network {
                            entry["network"] = json!(format!("{net:?}").to_ascii_lowercase());
                        }
                        if !rule.protocols.is_empty() {
                            entry["protocol"] = json!(rule.protocols);
                        }
                        match (rule.port_min, rule.port_max) {
                            (Some(min), Some(max)) => entry["port"] = json!(format!("{min}-{max}")),
                            (Some(p), None) | (None, Some(p)) => {
                                entry["port"] = json!(p.to_string())
                            }
                            (None, None) => {}
                        }
                        if !rules_arr.iter().any(|existing| existing == &entry) {
                            rules_arr.push(entry);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl HealthContributor for EgressDomain {
    fn id(&self) -> &'static str {
        "dom.egress"
    }

    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        let active_upstreams = config
            .management
            .as_ref()
            .map(|m| m.upstreams.values().filter(|u| u.enabled).count())
            .unwrap_or(0);
        let active_rules = config
            .management
            .as_ref()
            .map(|m| m.rules.values().filter(|r| r.enabled).count())
            .unwrap_or(0);
        Ok(vec![
            HealthCheck::new(
                "egress",
                true,
                format!("{active_upstreams} upstream(s), {active_rules} routing rule(s)"),
            )
            .with_check_id("egress_summary")
            .with_param("upstreams", active_upstreams.to_string())
            .with_param("rules", active_rules.to_string()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        Secrets, ValidatedConfig,
        catalogue::{Catalogue, Inbound, Listener, Protocol, Security, Transport},
        config::{
            Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp, Website,
            Ws, Xhttp,
        },
        egress::{Network, Rule, UpstreamStreamSettings},
    };

    fn base_config_and_secrets() -> (Config, Secrets) {
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: "2001:db8::10".into(),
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
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: BTreeMap::from([("chrome".into(), 5)]),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        (cfg, secrets)
    }

    #[test]
    fn compiles_upstreams_credentials_chaining_hysteria2_balancers_and_inbound_tags() {
        let (mut cfg, mut secrets) = base_config_and_secrets();

        let hop1_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let hy2_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let socks_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let pool_id = Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap();
        let custom_ib_id = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
        let rule_id = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();

        let mut cat = Catalogue::default();
        cat.inbounds.insert(
            custom_ib_id,
            Inbound {
                remark: "Custom Trojan".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 18443,
                enabled: true,
                transport: Some(Transport::Raw),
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
                listen: Some("0.0.0.0".into()),
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
            },
        );
        cat.upstreams.insert(
            hop1_id,
            Upstream {
                name: "VLESS Exit".into(),
                enabled: true,
                protocol: EgressProtocol::Vless,
                address: "exit1.example.com".into(),
                port: 443,
                server_name: "exit1.example.com".into(),
                via: None,
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.upstreams.insert(
            hy2_id,
            Upstream {
                name: "Hysteria2 Chained".into(),
                enabled: true,
                protocol: EgressProtocol::Hysteria2,
                address: "hy2.example.com".into(),
                port: 8443,
                server_name: "hy2.example.com".into(),
                via: Some(hop1_id),
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.upstreams.insert(
            socks_id,
            Upstream {
                name: "SOCKS5 TLS".into(),
                enabled: true,
                protocol: EgressProtocol::Socks5Tls,
                address: "socks.example.com".into(),
                port: 1080,
                server_name: "socks.example.com".into(),
                via: None,
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.upstreams.insert(
            pool_id,
            Upstream {
                name: "EU Pool".into(),
                enabled: true,
                protocol: EgressProtocol::RoundRobin,
                address: String::new(),
                port: 0,
                server_name: String::new(),
                via: None,
                members: BTreeSet::from([hop1_id, hy2_id]),
                stream: None,
            },
        );
        cat.rules.insert(
            rule_id,
            Rule {
                name: "Route Reality + Custom to Pool".into(),
                order: 10,
                enabled: true,
                inbounds: BTreeSet::from(["reality".into(), custom_ib_id.to_string()]),
                domains: vec!["example.org".into()],
                ips: vec!["198.51.100.0/24".into()],
                port_min: Some(80),
                port_max: Some(443),
                network: Some(Network::Tcp),
                protocols: Vec::new(),
                outbound: pool_id.to_string(),
            },
        );
        cfg.management = Some(cat);

        secrets.upstreams.insert(
            hop1_id,
            Credential::Vless {
                id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            },
        );
        secrets.upstreams.insert(
            hy2_id,
            Credential::Secret {
                secret: "hy2-auth-secret".into(),
            },
        );
        secrets.upstreams.insert(
            socks_id,
            Credential::Password {
                username: "alice".into(),
                password: "secret-password".into(),
            },
        );

        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let ctx = RenderContext {
            validated: &validated,
            template_version: "8",
        };
        let mut xray_json = json!({
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    { "type": "field", "domain": ["preexisting.example"], "outboundTag": "direct" }
                ]
            }
        });

        let dom = EgressDomain::new();
        dom.contribute_xray(&ctx, &mut xray_json).unwrap();

        let outbounds = xray_json["outbounds"].as_array().unwrap();
        let vless_out = outbounds
            .iter()
            .find(|o| o["tag"] == upstream_tag(hop1_id))
            .expect("vless upstream");
        assert_eq!(vless_out["protocol"], "vless");
        assert_eq!(
            vless_out["settings"]["id"],
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        );
        assert_eq!(
            vless_out["streamSettings"]["tlsSettings"]["serverName"],
            "exit1.example.com"
        );

        let hy2_out = outbounds
            .iter()
            .find(|o| o["tag"] == upstream_tag(hy2_id))
            .expect("hysteria2 upstream");
        assert_eq!(hy2_out["protocol"], "hysteria");
        assert_eq!(hy2_out["settings"]["version"], 2);
        assert_eq!(hy2_out["streamSettings"]["network"], "hysteria");
        assert_eq!(
            hy2_out["streamSettings"]["hysteriaSettings"]["auth"],
            "hy2-auth-secret"
        );
        assert_eq!(hy2_out["proxySettings"]["tag"], upstream_tag(hop1_id));

        let socks_out = outbounds
            .iter()
            .find(|o| o["tag"] == upstream_tag(socks_id))
            .expect("socks5-tls upstream");
        assert_eq!(socks_out["protocol"], "socks");
        assert_eq!(
            socks_out["settings"]["servers"][0]["users"][0]["user"],
            "alice"
        );
        assert_eq!(socks_out["streamSettings"]["security"], "tls");

        // RoundRobin pool must compile to routing.balancers, NOT outbounds.
        assert!(!outbounds.iter().any(|o| o["tag"] == upstream_tag(pool_id)));
        let balancers = xray_json["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 1);
        assert_eq!(balancers[0]["tag"], balancer_tag(pool_id));
        assert_eq!(balancers[0]["strategy"]["type"], "roundRobin");
        assert_eq!(
            balancers[0]["selector"],
            json!([upstream_tag(hop1_id), upstream_tag(hy2_id)])
        );

        // Pre-existing rule preserved; new rule maps inbound UUIDs/slots to Xray tags and uses balancerTag.
        let rules = xray_json["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["domain"], json!(["preexisting.example"]));
        assert_eq!(rules[1]["balancerTag"], balancer_tag(pool_id));
        assert!(rules[1].get("outboundTag").is_none());
        let ib_tags = rules[1]["inboundTag"].as_array().unwrap();
        assert!(ib_tags.contains(&json!("vless-reality")));
        assert!(ib_tags.contains(&json!("vless-reality-ipv6")));
        assert!(ib_tags.contains(&json!(format!("managed-{}", custom_ib_id.simple()))));
        assert_eq!(rules[1]["port"], "80-443");
        assert_eq!(rules[1]["network"], "tcp");
    }

    #[test]
    fn least_ping_balancer_merges_observatory_subjects_non_destructively() {
        let mut xray_json = json!({ "routing": { "rules": [] } });
        merge_balancer_entry(
            &mut xray_json,
            "balancer-fast".into(),
            vec!["upstream-a".into(), "upstream-b".into()],
            BalancerStrategy::LeastPing,
        );
        assert_eq!(
            xray_json["routing"]["balancers"][0]["strategy"]["type"],
            "leastPing"
        );
        assert_eq!(
            xray_json["observatory"]["subjectSelector"],
            json!(["upstream-a", "upstream-b"])
        );
    }

    #[test]
    fn skips_rules_pointing_to_disabled_upstreams_or_empty_balancers_and_matches_domain_prefixes() {
        let (mut cfg, secrets) = base_config_and_secrets();
        let disabled_up_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let disabled_up_id_2 = Uuid::parse_str("11111111-1111-4111-8111-222222222222").unwrap();
        let empty_pool_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let active_up_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let rule_disabled = Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap();
        let rule_empty_pool = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
        let rule_active = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();

        let mut cat = Catalogue::default();
        cat.upstreams.insert(
            disabled_up_id,
            Upstream {
                name: "Disabled".into(),
                enabled: false,
                protocol: EgressProtocol::Socks5,
                address: "198.51.100.1".into(),
                port: 1080,
                server_name: String::new(),
                via: None,
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.upstreams.insert(
            disabled_up_id_2,
            Upstream {
                name: "Disabled 2".into(),
                enabled: false,
                protocol: EgressProtocol::Socks5,
                address: "198.51.100.3".into(),
                port: 1080,
                server_name: String::new(),
                via: None,
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.upstreams.insert(
            empty_pool_id,
            Upstream {
                name: "Disabled Pool".into(),
                enabled: false,
                protocol: EgressProtocol::RoundRobin,
                address: String::new(),
                port: 0,
                server_name: String::new(),
                via: None,
                members: BTreeSet::from([disabled_up_id, disabled_up_id_2]),
                stream: None,
            },
        );
        cat.upstreams.insert(
            active_up_id,
            Upstream {
                name: "Active".into(),
                enabled: true,
                protocol: EgressProtocol::Socks5,
                address: "198.51.100.2".into(),
                port: 1080,
                server_name: String::new(),
                via: None,
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.rules.insert(
            rule_disabled,
            Rule {
                name: "Disabled target".into(),
                order: 1,
                enabled: true,
                inbounds: BTreeSet::new(),
                domains: vec!["full:exact.example.com".into()],
                ips: Vec::new(),
                port_min: None,
                port_max: None,
                network: None,
                protocols: Vec::new(),
                outbound: disabled_up_id.to_string(),
            },
        );
        cat.rules.insert(
            rule_empty_pool,
            Rule {
                name: "Empty pool target".into(),
                order: 2,
                enabled: true,
                inbounds: BTreeSet::new(),
                domains: vec!["keyword:streaming".into()],
                ips: Vec::new(),
                port_min: None,
                port_max: None,
                network: None,
                protocols: Vec::new(),
                outbound: empty_pool_id.to_string(),
            },
        );
        cat.rules.insert(
            rule_active,
            Rule {
                name: "Active target".into(),
                order: 3,
                enabled: true,
                inbounds: BTreeSet::new(),
                domains: vec!["domain:active.example.org".into()],
                ips: Vec::new(),
                port_min: None,
                port_max: None,
                network: None,
                protocols: Vec::new(),
                outbound: active_up_id.to_string(),
            },
        );
        cfg.management = Some(cat);

        // P2-4: match_route supports full:, keyword:, domain: prefixes
        let m_full = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: "exact.example.com".into(),
                ip: String::new(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_full.matched_rule, Some(rule_disabled));

        let m_full_sub = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: "sub.exact.example.com".into(),
                ip: String::new(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_full_sub.matched_rule, None);

        let m_kw = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: "my-streaming-cdn.net".into(),
                ip: String::new(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_kw.matched_rule, Some(rule_empty_pool));

        let m_dom = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: "api.active.example.org".into(),
                ip: String::new(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_dom.matched_rule, Some(rule_active));

        // Direct unit check: resolve_rule_target returns None for disabled upstream, inactive balancer,
        // and unknown UUID, while resolving active upstreams and built-in tags.
        let upstreams_map = &cfg.management.as_ref().unwrap().upstreams;
        let empty_balancers = BTreeSet::new();
        assert_eq!(
            resolve_rule_target(&disabled_up_id.to_string(), upstreams_map, &empty_balancers),
            None
        );
        assert_eq!(
            resolve_rule_target(&empty_pool_id.to_string(), upstreams_map, &empty_balancers),
            None
        );
        assert_eq!(
            resolve_rule_target(
                &balancer_tag(empty_pool_id),
                upstreams_map,
                &empty_balancers
            ),
            None
        );
        assert_eq!(
            resolve_rule_target(&Uuid::new_v4().to_string(), upstreams_map, &empty_balancers),
            None
        );
        assert_eq!(
            resolve_rule_target("direct", upstreams_map, &empty_balancers),
            Some(("outboundTag", "direct".to_owned()))
        );

        // P1-3: contribute_xray skips dangling rules for disabled upstream and inactive balancer
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let ctx = RenderContext {
            validated: &validated,
            template_version: "8",
        };
        let mut xray_json = json!({
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
            "routing": { "domainStrategy": "IPIfNonMatch", "rules": [] }
        });
        EgressDomain::new()
            .contribute_xray(&ctx, &mut xray_json)
            .unwrap();
        let rules = xray_json["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["outboundTag"], upstream_tag(active_up_id));
    }

    #[test]
    fn compiles_least_ping_stream_settings_ss2022_256_protocols_and_cidr_match() {
        let (mut cfg, mut secrets) = base_config_and_secrets();
        let ws_tls_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let reality_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let ss256_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let lp_pool_id = Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap();
        let bt_rule_id = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
        let cidr_rule_id = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();

        let mut cat = Catalogue::default();
        cat.upstreams.insert(
            ws_tls_id,
            Upstream {
                name: "VMess WS TLS".into(),
                enabled: true,
                protocol: EgressProtocol::Vmess,
                address: "ws.example.com".into(),
                port: 443,
                server_name: "ws.example.com".into(),
                via: None,
                members: BTreeSet::new(),
                stream: Some(UpstreamStreamSettings {
                    transport: Some(OutboundTransport::Ws),
                    security: Some(OutboundSecurity::Tls),
                    path: Some("/ws-egress".into()),
                    host: Some("cdn.example.com".into()),
                    fingerprint: Some("firefox".into()),
                    alpn: Some(vec!["http/1.1".into()]),
                    allow_insecure: true,
                    ..Default::default()
                }),
            },
        );
        cat.upstreams.insert(
            reality_id,
            Upstream {
                name: "VLESS REALITY Vision".into(),
                enabled: true,
                protocol: EgressProtocol::Vless,
                address: "reality.example.com".into(),
                port: 443,
                server_name: "www.microsoft.com".into(),
                via: None,
                members: BTreeSet::new(),
                stream: Some(UpstreamStreamSettings {
                    transport: Some(OutboundTransport::Raw),
                    security: Some(OutboundSecurity::Reality),
                    flow: Some(VlessFlow::Vision),
                    fingerprint: Some("chrome".into()),
                    reality_public_key: Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into()),
                    reality_short_id: Some("a1b2c3d4".into()),
                    ..Default::default()
                }),
            },
        );
        cat.upstreams.insert(
            ss256_id,
            Upstream {
                name: "SS2022 256".into(),
                enabled: true,
                protocol: EgressProtocol::Shadowsocks2022,
                address: "198.51.100.50".into(),
                port: 8388,
                server_name: String::new(),
                via: None,
                members: BTreeSet::new(),
                stream: None,
            },
        );
        cat.upstreams.insert(
            lp_pool_id,
            Upstream {
                name: "Fastest Pool".into(),
                enabled: true,
                protocol: EgressProtocol::LeastPing,
                address: String::new(),
                port: 0,
                server_name: String::new(),
                via: None,
                members: BTreeSet::from([ws_tls_id, reality_id]),
                stream: None,
            },
        );
        cat.rules.insert(
            bt_rule_id,
            Rule {
                name: "Block BitTorrent".into(),
                order: 1,
                enabled: true,
                inbounds: BTreeSet::new(),
                domains: Vec::new(),
                ips: Vec::new(),
                port_min: None,
                port_max: None,
                network: None,
                protocols: vec!["bittorrent".into()],
                outbound: "block".into(),
            },
        );
        cat.rules.insert(
            cidr_rule_id,
            Rule {
                name: "CIDR to LeastPing".into(),
                order: 2,
                enabled: true,
                inbounds: BTreeSet::new(),
                domains: Vec::new(),
                ips: vec!["198.51.100.0/24".into(), "2001:db8:abcd::/48".into()],
                port_min: None,
                port_max: None,
                network: None,
                protocols: Vec::new(),
                outbound: lp_pool_id.to_string(),
            },
        );
        cfg.management = Some(cat);

        secrets.upstreams.insert(
            ws_tls_id,
            Credential::Vmess {
                id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            },
        );
        secrets.upstreams.insert(
            reality_id,
            Credential::Vless {
                id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
            },
        );
        secrets.upstreams.insert(
            ss256_id,
            Credential::Secret {
                // 32-byte key in standard base64 (44 chars)
                secret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            },
        );

        // Protocol-only bt_rule_id (order 1) must NOT shadow generic L4/CIDR rule (order 2)
        let m_v4 = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: String::new(),
                ip: "198.51.100.42".into(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_v4.matched_rule, Some(cidr_rule_id));

        // Disable bt_rule_id to verify CIDR rule directly
        cfg.management
            .as_mut()
            .unwrap()
            .rules
            .get_mut(&bt_rule_id)
            .unwrap()
            .enabled = false;
        let m_v4_cidr = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: String::new(),
                ip: "198.51.100.42".into(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_v4_cidr.matched_rule, Some(cidr_rule_id));
        let m_v6_cidr = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: String::new(),
                ip: "2001:db8:abcd:1::99".into(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_v6_cidr.matched_rule, Some(cidr_rule_id));
        let m_miss = EgressDomain::match_route(
            &cfg,
            &RoutingMatchRequest {
                inbound: String::new(),
                domain: String::new(),
                ip: "198.51.101.42".into(),
                port: 443,
                network: Network::Tcp,
            },
        );
        assert_eq!(m_miss.matched_rule, None);

        // Re-enable bt_rule_id for Xray compilation check
        cfg.management
            .as_mut()
            .unwrap()
            .rules
            .get_mut(&bt_rule_id)
            .unwrap()
            .enabled = true;

        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let ctx = RenderContext {
            validated: &validated,
            template_version: "8",
        };
        let mut xray_json = json!({
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
            "routing": { "domainStrategy": "IPIfNonMatch", "rules": [] }
        });
        EgressDomain::new()
            .contribute_xray(&ctx, &mut xray_json)
            .unwrap();

        let outbounds = xray_json["outbounds"].as_array().unwrap();

        let ws_out = outbounds
            .iter()
            .find(|o| o["tag"] == upstream_tag(ws_tls_id))
            .expect("ws tls outbound");
        assert_eq!(ws_out["streamSettings"]["network"], "ws");
        assert_eq!(ws_out["streamSettings"]["security"], "tls");
        assert_eq!(ws_out["streamSettings"]["wsSettings"]["path"], "/ws-egress");
        assert_eq!(
            ws_out["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example.com"
        );
        assert_eq!(
            ws_out["streamSettings"]["tlsSettings"]["fingerprint"],
            "firefox"
        );
        assert_eq!(
            ws_out["streamSettings"]["tlsSettings"]["alpn"],
            json!(["http/1.1"])
        );
        assert_eq!(
            ws_out["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );

        let real_out = outbounds
            .iter()
            .find(|o| o["tag"] == upstream_tag(reality_id))
            .expect("reality outbound");
        assert_eq!(real_out["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(real_out["streamSettings"]["network"], "raw");
        assert_eq!(real_out["streamSettings"]["security"], "reality");
        assert_eq!(
            real_out["streamSettings"]["realitySettings"]["serverName"],
            "www.microsoft.com"
        );
        assert_eq!(
            real_out["streamSettings"]["realitySettings"]["password"],
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
        );
        assert_eq!(
            real_out["streamSettings"]["realitySettings"]["shortId"],
            "a1b2c3d4"
        );

        let ss_out = outbounds
            .iter()
            .find(|o| o["tag"] == upstream_tag(ss256_id))
            .expect("ss2022 256 outbound");
        assert_eq!(ss_out["settings"]["method"], "2022-blake3-aes-256-gcm");

        // LeastPing balancer + observatory emitted
        let balancers = xray_json["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 1);
        assert_eq!(balancers[0]["tag"], balancer_tag(lp_pool_id));
        assert_eq!(balancers[0]["strategy"]["type"], "leastPing");
        assert_eq!(
            xray_json["observatory"]["subjectSelector"],
            json!([upstream_tag(ws_tls_id), upstream_tag(reality_id)])
        );

        // Rule protocols emitted
        let rules = xray_json["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["protocol"], json!(["bittorrent"]));
        assert_eq!(rules[0]["outboundTag"], "block");
        assert_eq!(rules[1]["balancerTag"], balancer_tag(lp_pool_id));
    }
}
