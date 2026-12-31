use nodectl_contracts::{
    Config, Secrets, ValidatedConfig,
    spi::{NginxFragments, RenderContext, RenderContributor},
};
use nodectl_kernel::{DomainError, ErrorCode};
pub use nodectl_sys_store::{
    canonical_artifact_mode, compute_merkle_tree_digest, compute_merkle_tree_digest_from_hashes,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub const TEMPLATE_VERSION: &str = "8";

pub fn trusted_transport_origin(template_version: &str) -> bool {
    matches!(template_version, "5" | "6" | "7" | "8")
}

pub fn xray_stats_enabled(template_version: &str) -> bool {
    matches!(template_version, "6" | "7" | "8")
}

pub fn unified_inbounds_enabled(template_version: &str) -> bool {
    matches!(template_version, "7" | "8")
}

pub fn edge_sites_enabled(template_version: &str) -> bool {
    template_version == "8"
}

pub fn render_template(source: &str, vars: &BTreeMap<&str, String>) -> Result<String, DomainError> {
    let mut env = minijinja::Environment::new();
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    let tpl = env
        .template_from_str(source)
        .map_err(|e| DomainError::new(ErrorCode::Internal, "parse template").with_source(e))?;
    let rendered = tpl
        .render(vars)
        .map_err(|e| DomainError::new(ErrorCode::Internal, "render template").with_source(e))?;
    if rendered.contains("@@") {
        return Err(DomainError::new(
            ErrorCode::Internal,
            "unresolved template variable marker",
        ));
    }
    Ok(rendered)
}

fn vless_inbound(tag: &str, id: &str, stream: Value) -> Value {
    json!({
        "tag": tag,
        "protocol": "vless",
        "settings": { "clients": [{ "id": id }], "decryption": "none" },
        "streamSettings": stream
    })
}

pub fn render_xray(
    validated: &ValidatedConfig,
    contributors: &[Arc<dyn RenderContributor>],
    template_version: &str,
) -> Result<Value, DomainError> {
    let c = validated.config();
    let s = validated.secrets();

    let inbounds = if unified_inbounds_enabled(template_version) {
        crate::inbound_compile::compile_xray_inbounds(c, s, xray_stats_enabled(template_version))?
    } else {
        let mut xhttp = vless_inbound(
            "vless-xhttp",
            &s.xhttp_uuid,
            json!({
                "network": "xhttp",
                "xhttpSettings": { "path": c.transport.xhttp.path, "mode": c.transport.xhttp.mode }
            }),
        );
        xhttp["listen"] = json!(format!("{},0660", c.transport.xhttp.socket));

        let mut ws = vless_inbound(
            "vless-ws",
            &s.ws_uuid,
            json!({
                "network": "ws",
                "wsSettings": { "path": c.transport.ws.path }
            }),
        );
        ws["listen"] = json!(format!("{},0660", c.transport.ws.socket));

        let mut reality = vless_inbound(
            "vless-reality",
            &s.reality_uuid,
            json!({
                "network": "xhttp",
                "security": "reality",
                "xhttpSettings": { "path": c.transport.reality.path, "mode": c.transport.reality.mode },
                "realitySettings": {
                    "show": false,
                    "target": format!("127.0.0.1:{}", c.ports.https),
                    "xver": 0,
                    "serverNames": c.sans(),
                    "privateKey": s.reality_private_key,
                    "shortIds": [s.reality_short_id],
                    "minClientVer": ""
                }
            }),
        );
        reality["listen"] = json!("0.0.0.0");
        reality["port"] = json!(c.ports.reality);

        let mut legacy = vec![xhttp, ws, reality.clone()];
        if !c.node.ipv6.is_empty() {
            reality["tag"] = json!("vless-reality-ipv6");
            reality["listen"] = json!("::");
            reality["streamSettings"]["sockopt"] = json!({ "v6only": true });
            legacy.push(reality);
        }

        if c.encrypted() {
            let keys = s.vless.as_ref().ok_or_else(|| {
                DomainError::validation("validated config missing VLESS encryption keys")
            })?;
            for inbound in &mut legacy {
                let kind = if inbound["tag"] == "vless-xhttp" {
                    "xhttp"
                } else if inbound["tag"] == "vless-ws" {
                    "ws"
                } else {
                    "reality"
                };
                if let Some(pair) = keys.pair(kind) {
                    inbound["settings"]["decryption"] = json!(pair.decryption);
                    inbound["settings"]["clients"][0]["flow"] = json!("xtls-rprx-vision");
                }
            }
        }

        if xray_stats_enabled(template_version) {
            for inbound in &mut legacy {
                let tag = inbound["tag"].as_str().unwrap_or_default().to_owned();
                if let Some(clients) = inbound["settings"]["clients"].as_array_mut()
                    && let Some(first) = clients.first_mut()
                {
                    first["email"] = json!(format!("node-default:{tag}"));
                    first["level"] = json!(0);
                }
                inbound["sniffing"] = json!({
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                });
            }
        }

        legacy
    };

    #[cfg(feature = "integration-test")]
    let direct = json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {
            "finalRules": [
                { "action": "allow", "ip": ["127.0.0.1/32"], "port": "9443" },
                { "action": "allow", "ip": ["198.18.0.2/32"], "port": "53,443,14444" }
            ]
        }
    });
    #[cfg(not(feature = "integration-test"))]
    let direct = json!({ "tag": "direct", "protocol": "freedom" });

    let mut rendered = json!({
        "log": {
            "loglevel": "warning",
            "access": format!("{}/xray/access.log", c.runtime.log_root),
            "error": format!("{}/xray/error.log", c.runtime.log_root)
        },
        "inbounds": inbounds,
        "outbounds": [direct, { "tag": "block", "protocol": "blackhole" }]
    });

    if xray_stats_enabled(template_version) {
        rendered["stats"] = json!({});
        rendered["api"] = json!({
            "tag": "api",
            "listen": "127.0.0.1:10085",
            "services": ["StatsService"]
        });
        rendered["policy"] = json!({
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true,
                    "statsUserOnline": true
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        });
    }

    if edge_sites_enabled(template_version)
        && let Some(xray_cfg) = &c.xray
    {
        rendered["log"]["loglevel"] = json!(xray_cfg.log_level.as_str());
        if let Some(log_cfg) = &xray_cfg.log {
            if let Some(lvl) = log_cfg.loglevel {
                rendered["log"]["loglevel"] = json!(lvl.as_str());
            }
            if let Some(access) = &log_cfg.access {
                rendered["log"]["access"] = json!(access);
            }
            if let Some(error) = &log_cfg.error {
                rendered["log"]["error"] = json!(error);
            }
            if log_cfg.dns_log {
                rendered["log"]["dnsLog"] = json!(true);
            }
            if let Some(mask) = log_cfg.mask_address {
                rendered["log"]["maskAddress"] = json!(mask.as_str());
            }
        }
        if let Some(pol) = &xray_cfg.policy {
            if !rendered["policy"].is_object() {
                rendered["policy"] = json!({
                    "levels": { "0": {} },
                    "system": {}
                });
            }
            if let Some(lvl0) = rendered["policy"]["levels"]["0"].as_object_mut() {
                if let Some(v) = pol.handshake {
                    lvl0.insert("handshake".into(), json!(v));
                }
                if let Some(v) = pol.conn_idle {
                    lvl0.insert("connIdle".into(), json!(v));
                }
                if let Some(v) = pol.uplink_only {
                    lvl0.insert("uplinkOnly".into(), json!(v));
                }
                if let Some(v) = pol.downlink_only {
                    lvl0.insert("downlinkOnly".into(), json!(v));
                }
                if let Some(v) = pol.buffer_size {
                    lvl0.insert("bufferSize".into(), json!(v));
                }
            }
            if let Some(sys) = rendered["policy"]["system"].as_object_mut() {
                sys.insert("statsInboundUplink".into(), json!(pol.stats_inbound_uplink));
                sys.insert(
                    "statsInboundDownlink".into(),
                    json!(pol.stats_inbound_downlink),
                );
                sys.insert(
                    "statsOutboundUplink".into(),
                    json!(pol.stats_outbound_uplink),
                );
                sys.insert(
                    "statsOutboundDownlink".into(),
                    json!(pol.stats_outbound_downlink),
                );
            }
        }
        if let Some(fd) = &xray_cfg.fakedns
            && fd.enabled
            && !fd.pools.is_empty()
        {
            let pools: Vec<Value> = fd
                .pools
                .iter()
                .map(|p| {
                    json!({
                        "ipPool": p.ip_pool.trim(),
                        "poolSize": p.pool_size
                    })
                })
                .collect();
            rendered["fakedns"] = Value::Array(pools);
        }
        if xray_cfg.domain_strategy != Default::default()
            || xray_cfg.domain_matcher != Default::default()
        {
            rendered["routing"] = json!({
                "domainStrategy": xray_cfg.domain_strategy.as_str(),
                "domainMatcher": xray_cfg.domain_matcher.as_str(),
                "rules": []
            });
        }
        if let Some(dns) = &xray_cfg.dns
            && dns.enabled
        {
            let mut dns_obj = serde_json::Map::new();
            dns_obj.insert("queryStrategy".into(), json!(dns.query_strategy.as_str()));
            if dns.disable_cache {
                dns_obj.insert("disableCache".into(), json!(true));
            }
            if dns.disable_fallback {
                dns_obj.insert("disableFallback".into(), json!(true));
            }
            if dns.disable_fallback_if_match {
                dns_obj.insert("disableFallbackIfMatch".into(), json!(true));
            }
            if let Some(tag) = &dns.tag {
                dns_obj.insert("tag".into(), json!(tag));
            }
            if let Some(cip) = dns
                .client_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                dns_obj.insert("clientIp".into(), json!(cip));
            }
            if dns.enable_parallel_query {
                dns_obj.insert("enableParallelQuery".into(), json!(true));
            }
            if dns.use_system_hosts {
                dns_obj.insert("useSystemHosts".into(), json!(true));
            }
            if dns.serve_stale {
                dns_obj.insert("serveStale".into(), json!(true));
            }
            if let Some(ttl) = dns.serve_expired_ttl {
                dns_obj.insert("serveExpiredTTL".into(), json!(ttl));
            }
            if !dns.hosts.is_empty() {
                dns_obj.insert("hosts".into(), json!(dns.hosts));
            }
            let servers: Vec<Value> = dns
                .servers
                .iter()
                .map(|srv| {
                    if srv.port.is_none()
                        && srv.domains.is_empty()
                        && srv.expect_ips.is_empty()
                        && !srv.skip_fallback
                        && !srv.final_query
                        && srv.timeout_ms.is_none()
                        && srv.unexpected_ips.is_empty()
                    {
                        json!(srv.address)
                    } else {
                        let mut s_obj = serde_json::Map::new();
                        s_obj.insert("address".into(), json!(srv.address));
                        if let Some(port) = srv.port {
                            s_obj.insert("port".into(), json!(port));
                        }
                        if !srv.domains.is_empty() {
                            s_obj.insert("domains".into(), json!(srv.domains));
                        }
                        if !srv.expect_ips.is_empty() {
                            s_obj.insert("expectIPs".into(), json!(srv.expect_ips));
                        }
                        if srv.skip_fallback {
                            s_obj.insert("skipFallback".into(), json!(true));
                        }
                        if let Some(t) = srv.timeout_ms {
                            s_obj.insert("timeoutMs".into(), json!(t));
                        }
                        if srv.final_query {
                            s_obj.insert("finalQuery".into(), json!(true));
                        }
                        if !srv.unexpected_ips.is_empty() {
                            s_obj.insert("unexpectedIPs".into(), json!(srv.unexpected_ips));
                        }
                        Value::Object(s_obj)
                    }
                })
                .collect();
            dns_obj.insert("servers".into(), Value::Array(servers));
            rendered["dns"] = Value::Object(dns_obj);
        }
    }

    let ctx = RenderContext {
        validated,
        template_version,
    };
    for contributor in contributors {
        contributor.contribute_xray(&ctx, &mut rendered)?;
    }

    if edge_sites_enabled(template_version)
        && let Some(xray_cfg) = &c.xray
    {
        if !xray_cfg.stats_enabled
            && let Some(obj) = rendered.as_object_mut()
        {
            obj.remove("stats");
            obj.remove("api");
            let has_level0_policy = xray_cfg.policy.as_ref().is_some_and(|p| {
                p.handshake.is_some()
                    || p.conn_idle.is_some()
                    || p.uplink_only.is_some()
                    || p.downlink_only.is_some()
                    || p.buffer_size.is_some()
            });
            if has_level0_policy {
                if let Some(pol_obj) = obj.get_mut("policy").and_then(Value::as_object_mut) {
                    pol_obj.remove("system");
                    if let Some(lvl0) = pol_obj
                        .get_mut("levels")
                        .and_then(|v| v.get_mut("0"))
                        .and_then(Value::as_object_mut)
                    {
                        lvl0.remove("statsUserUplink");
                        lvl0.remove("statsUserDownlink");
                        lvl0.remove("statsUserOnline");
                    }
                }
            } else {
                obj.remove("policy");
            }
        }
        if rendered["routing"].is_object() {
            rendered["routing"]["domainStrategy"] = json!(xray_cfg.domain_strategy.as_str());
            rendered["routing"]["domainMatcher"] = json!(xray_cfg.domain_matcher.as_str());
        }
    }

    Ok(rendered)
}

pub fn render_outbound(
    c: &Config,
    s: &Secrets,
    kind: &str,
    fingerprint: &str,
) -> Result<Value, DomainError> {
    let (id, port, path, security, sni, network) = match kind {
        "xhttp" => (
            &s.xhttp_uuid,
            c.ports.https,
            &c.transport.xhttp.path,
            "tls",
            &c.node.domain,
            "xhttp",
        ),
        "ws" => (
            &s.ws_uuid,
            c.ports.https,
            &c.transport.ws.path,
            "tls",
            &c.node.domain,
            "ws",
        ),
        "reality" => (
            &s.reality_uuid,
            c.ports.reality,
            &c.transport.reality.path,
            "reality",
            &c.node.reality_domain,
            "xhttp",
        ),
        _ => {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("unknown core outbound kind: {kind}"),
            ));
        }
    };

    let mut stream = json!({ "network": network, "security": security });
    if network == "ws" {
        stream["wsSettings"] = json!({ "path": path, "headers": { "Host": c.node.domain } });
    } else {
        stream["xhttpSettings"] = json!({ "path": path, "mode": "stream-one", "host": sni });
    }

    if security == "tls" {
        stream["tlsSettings"] = json!({
            "serverName": sni,
            "fingerprint": fingerprint,
            "alpn": if network == "ws" { vec!["http/1.1"] } else { vec!["h2", "http/1.1"] },
            "minVersion": "1.3"
        });
    } else {
        stream["realitySettings"] = json!({
            "serverName": sni,
            "fingerprint": fingerprint,
            "password": s.public_key()?,
            "shortId": s.reality_short_id
        });
    }

    // Xray-core v26.12.22+ removed legacy nested `settings.vnext`; emit flat VLESS outbound settings.
    let mut settings = json!({
        "address": c.node.domain,
        "port": port,
        "id": id,
        "encryption": "none"
    });

    if c.encrypted()
        && let Some(pair) = s.vless.as_ref().and_then(|v| v.pair(kind))
    {
        settings["encryption"] = json!(pair.encryption);
        settings["flow"] = json!("xtls-rprx-vision-udp443");
    }

    Ok(json!({
        "tag": format!("{kind}-{fingerprint}"),
        "protocol": "vless",
        "settings": settings,
        "streamSettings": stream
    }))
}

/// Whether `protocol` is supported by `render_host_outbound` for Xray client outbound export.
pub fn protocol_supports_xray_host_export(
    protocol: nodectl_contracts::catalogue::Protocol,
) -> bool {
    use nodectl_contracts::catalogue::Protocol;
    matches!(
        protocol,
        Protocol::Vless
            | Protocol::Xhttp
            | Protocol::Ws
            | Protocol::Reality
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::Shadowsocks2022
            | Protocol::Hysteria2
            | Protocol::Wireguard
    )
}

pub(crate) fn wg_public_key_from_private(private_key: &str) -> Result<String, DomainError> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
    };
    let trimmed = private_key.trim();
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| DomainError::validation("invalid WireGuard private key encoding"))?;
    let url_safe = URL_SAFE_NO_PAD.encode(&decoded);
    let pub_url_safe = nodectl_contracts::config::public_key_from_private(&url_safe)?;
    let pub_bytes = URL_SAFE_NO_PAD.decode(&pub_url_safe).map_err(|_| {
        DomainError::new(ErrorCode::Internal, "decode derived WireGuard public key")
    })?;
    Ok(BASE64_STANDARD.encode(pub_bytes))
}

pub(crate) fn derive_wg_client_keypair(
    s: &Secrets,
    inbound_id: &str,
) -> Result<(String, String), DomainError> {
    use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
    let uid = inbound_id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    let client_priv = BASE64_STANDARD.encode(
        nodectl_contracts::catalogue::derive_inbound_secret_bytes(s, uid, "wireguard-client-key"),
    );
    let client_pub = wg_public_key_from_private(&client_priv)?;
    Ok((client_priv, client_pub))
}

/// Derive distinct client peer CIDR addresses from server `wg_addresses` (host +1 inside the
/// configured IPv4/IPv6 subnet, falling back to `10.66.0.2/32`) so client configs never collide
/// with the server's own WireGuard interface address.
pub(crate) fn derive_wg_client_addresses(server_addresses: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in server_addresses {
        let trimmed = raw.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, p)) => (ip, p.parse::<u8>().ok()),
            None => (trimmed, None),
        };
        if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    let bits = u32::from(v4);
                    let prefix = prefix_opt.unwrap_or(32).min(32);
                    let candidate = if prefix < 31 {
                        let mask = if prefix == 0 {
                            0u32
                        } else {
                            !0u32 << (32 - prefix)
                        };
                        let net = bits & mask;
                        let bcast = net | !mask;
                        let next = bits.wrapping_add(1);
                        if next > net && next < bcast {
                            next
                        } else {
                            bits.wrapping_sub(1)
                        }
                    } else if bits == u32::MAX {
                        bits - 1
                    } else {
                        bits + 1
                    };
                    out.push(format!("{}/32", std::net::Ipv4Addr::from(candidate)));
                }
                std::net::IpAddr::V6(v6) => {
                    let bits = u128::from(v6);
                    let candidate = if bits == u128::MAX {
                        bits - 1
                    } else {
                        bits + 1
                    };
                    out.push(format!("{}/128", std::net::Ipv6Addr::from(candidate)));
                }
            }
        }
    }
    if out.is_empty() {
        out.push("10.66.0.2/32".to_owned());
    }
    out
}

/// Synthesize an Xray outbound JSON object for one explicit `(Host, address)` target.
pub fn render_host_outbound(
    c: &Config,
    s: &Secrets,
    host: &nodectl_contracts::catalogue::Host,
    address: &str,
    tag: &str,
) -> Result<Value, DomainError> {
    render_host_outbound_with_identity(c, s, host, address, tag, None)
}

/// Synthesize an Xray outbound JSON object for one explicit `(Host, address)` target
/// with an optional `ShareClientIdentity` (supporting per-device `transit_uuid` across all VLESS inbounds).
pub fn render_host_outbound_with_identity(
    c: &Config,
    s: &Secrets,
    host: &nodectl_contracts::catalogue::Host,
    address: &str,
    tag: &str,
    identity: Option<&crate::share_uri::ShareClientIdentity>,
) -> Result<Value, DomainError> {
    use nodectl_contracts::catalogue::{
        Catalogue, HysteriaCongestion, Protocol, Security, Transport, VlessFlow, XhttpMode,
        parse_host_address_entry, resolve_host_effective_sni, resolve_inbound_client_uuid,
        resolve_inbound_password, resolve_inbound_reality_keys, resolve_inbound_ss_method,
        resolve_inbound_ss2022_key, resolve_inbound_vless_pair, resolve_inbound_wg_private_key,
    };

    let target = Catalogue::resolve_inbound_target(c, &host.inbound)
        .ok_or_else(|| DomainError::validation("host references an unknown inbound"))?;
    let target_uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;

    if target.protocol == Protocol::Wireguard {
        let fallback_port = host.fallback_port(c, &target, Security::None);
        let (addr_host, addr_port) = parse_host_address_entry(address, fallback_port)?;
        let server_priv = resolve_inbound_wg_private_key(s, target_uid);
        let server_pub = wg_public_key_from_private(&server_priv)?;
        let (client_priv, _) = derive_wg_client_keypair(s, &target.id)?;
        let ps = target.protocol_settings.as_ref();
        let addresses =
            derive_wg_client_addresses(ps.map(|p| p.wg_addresses.as_slice()).unwrap_or(&[]));
        let endpoint = crate::share_uri::format_uri_authority(&addr_host, addr_port);
        let mut peer = json!({
            "publicKey": server_pub,
            "endpoint": endpoint,
            "allowedIPs": ["0.0.0.0/0", "::/0"]
        });
        if let Some(psk) = ps
            .and_then(|p| p.wg_peers.first())
            .and_then(|peer| peer.pre_shared_key.as_deref())
            .filter(|v| !v.is_empty())
        {
            peer["preSharedKey"] = json!(psk);
        }
        let mut settings = json!({
            "secretKey": client_priv,
            "address": addresses,
            "peers": [peer],
            "mtu": ps.and_then(|p| p.wg_mtu).unwrap_or(1420)
        });
        if let Some(reserved) = ps.and_then(|p| p.wg_reserved) {
            settings["reserved"] = json!(reserved);
        }
        return Ok(json!({
            "tag": tag,
            "protocol": "wireguard",
            "settings": settings
        }));
    }

    let eff_sec = host.resolve_security(&target)?;
    let fallback_port = host.fallback_port(c, &target, eff_sec);
    let (addr_host, addr_port) = parse_host_address_entry(address, fallback_port)?;
    let eff_sni = if eff_sec == Security::None {
        ""
    } else {
        resolve_host_effective_sni(c, host, &target, &addr_host)
    };
    let eff_fp = if host.fingerprint.is_empty() {
        "chrome"
    } else {
        host.fingerprint.as_str()
    };
    let eff_path = if host.path.is_empty() {
        target.path.as_str()
    } else {
        host.path.as_str()
    };
    let eff_host_header = if host.host_header.is_empty() {
        eff_sni
    } else {
        host.host_header.as_str()
    };

    let network = match target.stack.transport {
        Transport::Raw => "raw",
        Transport::Xhttp => "xhttp",
        Transport::Ws => "ws",
        Transport::Grpc => "grpc",
        Transport::Httpupgrade => "httpupgrade",
        Transport::Mkcp => "kcp",
        Transport::Hysteria => "hysteria",
        _ => "raw",
    };
    let sec_str = match eff_sec {
        Security::None => "none",
        Security::Tls => "tls",
        Security::Reality => "reality",
    };

    let mut stream = json!({ "network": network, "security": sec_str });
    match target.stack.transport {
        Transport::Ws => {
            let mut ws_obj = json!({ "path": eff_path });
            if !eff_host_header.is_empty() {
                ws_obj["headers"] = json!({ "Host": eff_host_header });
            }
            stream["wsSettings"] = ws_obj;
        }
        Transport::Xhttp => {
            let mode = match host
                .xhttp_mode
                .or(target.xhttp_mode)
                .unwrap_or(XhttpMode::StreamOne)
            {
                XhttpMode::Auto => "auto",
                XhttpMode::PacketUp => "packet-up",
                XhttpMode::StreamUp => "stream-up",
                XhttpMode::StreamOne => "stream-one",
            };
            let mut xhttp_obj = json!({ "path": eff_path, "mode": mode });
            if !eff_host_header.is_empty() {
                xhttp_obj["host"] = json!(eff_host_header);
            }
            if let Some(extra_raw) = &host.xhttp_extra
                && let Ok(extra_val @ Value::Object(_)) = serde_json::from_str::<Value>(extra_raw)
            {
                xhttp_obj["extra"] = extra_val;
            }
            stream["xhttpSettings"] = xhttp_obj;
        }
        Transport::Grpc => {
            let svc_name = if !host.path.is_empty() {
                host.path.trim_matches('/')
            } else {
                target
                    .transport_settings
                    .as_ref()
                    .and_then(|ts| ts.grpc_service_name.as_deref())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| target.path.trim_matches('/'))
            };
            let mut grpc_obj = json!({ "serviceName": svc_name });
            let authority = if !host.host_header.is_empty() {
                Some(host.host_header.as_str())
            } else {
                target
                    .transport_settings
                    .as_ref()
                    .and_then(|ts| ts.grpc_authority.as_deref())
                    .filter(|v| !v.is_empty())
            };
            if let Some(auth) = authority {
                grpc_obj["authority"] = json!(auth);
            }
            if let Some(mm) = target
                .transport_settings
                .as_ref()
                .and_then(|ts| ts.grpc_multi_mode)
            {
                grpc_obj["multiMode"] = json!(mm);
            }
            stream["grpcSettings"] = grpc_obj;
        }
        Transport::Httpupgrade => {
            let mut hu_obj = json!({ "path": eff_path });
            if !eff_host_header.is_empty() {
                hu_obj["host"] = json!(eff_host_header);
            }
            stream["httpupgradeSettings"] = hu_obj;
        }
        Transport::Mkcp => {
            let mut kcp_obj = serde_json::Map::new();
            if let Some(ts) = target.transport_settings.as_ref() {
                if let Some(v) = ts.kcp_mtu {
                    kcp_obj.insert("mtu".into(), json!(v));
                }
                if let Some(v) = ts.kcp_tti {
                    kcp_obj.insert("tti".into(), json!(v));
                }
                if let Some(v) = ts.kcp_uplink_capacity {
                    kcp_obj.insert("uplinkCapacity".into(), json!(v));
                }
                if let Some(v) = ts.kcp_downlink_capacity {
                    kcp_obj.insert("downlinkCapacity".into(), json!(v));
                }
                if let Some(v) = ts.kcp_cwnd_multiplier {
                    kcp_obj.insert("cwndMultiplier".into(), json!(v));
                }
                if let Some(v) = ts.kcp_max_sending_window {
                    kcp_obj.insert("maxSendingWindow".into(), json!(v));
                }
                let udp_masks = crate::inbound_compile::mkcp_finalmask_udp_entries(
                    ts.kcp_header_type,
                    ts.kcp_seed.as_deref(),
                );
                if !udp_masks.is_empty() {
                    stream["finalmask"] = json!({ "udp": udp_masks });
                }
            }
            stream["kcpSettings"] = Value::Object(kcp_obj);
        }
        Transport::Hysteria => {
            let mut hy_obj = json!({ "auth": resolve_inbound_password(s, target_uid) });
            if let Some(ps) = target.protocol_settings.as_ref() {
                if let Some(hop) = ps.hy2_udphop.as_ref().filter(|h| !h.ports.is_empty()) {
                    let mut hop_obj = json!({ "port": hop.ports });
                    if let Some(iv) = hop.interval.as_deref().filter(|v| !v.is_empty()) {
                        hop_obj["interval"] = json!(iv);
                    }
                    hy_obj["udphop"] = hop_obj;
                }
                let mut fm = serde_json::Map::new();
                if ps.hy2_congestion.is_some()
                    || ps.hy2_brutal_up_mbps.is_some()
                    || ps.hy2_brutal_down_mbps.is_some()
                {
                    let mut qp = serde_json::Map::new();
                    if let Some(cc) = ps.hy2_congestion {
                        let cc_str = match cc {
                            HysteriaCongestion::Bbr => "bbr",
                            HysteriaCongestion::Brutal => "brutal",
                            HysteriaCongestion::ForceBrutal => "force-brutal",
                            HysteriaCongestion::Reno => "reno",
                        };
                        qp.insert("congestion".into(), json!(cc_str));
                    }
                    if let Some(up) = ps.hy2_brutal_up_mbps {
                        qp.insert("brutalUp".into(), json!(format!("{up} mbps")));
                    }
                    if let Some(down) = ps.hy2_brutal_down_mbps {
                        qp.insert("brutalDown".into(), json!(format!("{down} mbps")));
                    }
                    fm.insert("quicParams".into(), Value::Object(qp));
                }
                if let Some(pw) = ps
                    .hy2_salamander_password
                    .as_deref()
                    .filter(|v| !v.is_empty())
                {
                    fm.insert(
                        "udp".into(),
                        json!([{
                            "type": "salamander",
                            "settings": { "password": pw }
                        }]),
                    );
                }
                if !fm.is_empty() {
                    stream["finalmask"] = Value::Object(fm);
                }
            }
            stream["hysteriaSettings"] = hy_obj;
        }
        _ => {}
    }

    if eff_sec == Security::Tls {
        let alpn: Vec<&str> = if !host.alpn.is_empty() {
            host.alpn.iter().map(String::as_str).collect()
        } else {
            match target.stack.transport {
                Transport::Ws | Transport::Httpupgrade => vec!["http/1.1"],
                Transport::Grpc => vec!["h2"],
                Transport::Hysteria => vec!["h3"],
                _ => vec!["h2", "http/1.1"],
            }
        };
        let mut tls_obj = json!({
            "serverName": eff_sni,
            "fingerprint": eff_fp,
            "alpn": alpn,
            "minVersion": "1.3"
        });
        if let Some(pcs) = &host.pinned_peer_cert_sha256 {
            tls_obj["pinnedPeerCertSha256"] = json!(pcs.to_ascii_lowercase());
        }
        if let Some(ech) = &host.ech_config_list {
            tls_obj["echConfigList"] = json!(ech);
        }
        stream["tlsSettings"] = tls_obj;
    } else if eff_sec == Security::Reality {
        let (priv_key, default_sid) = resolve_inbound_reality_keys(s, target_uid);
        let pbk = match &host.reality_public_key {
            Some(v) => v.clone(),
            None => nodectl_contracts::config::public_key_from_private(&priv_key)?,
        };
        let sid = host
            .reality_short_id
            .as_deref()
            .unwrap_or(default_sid.as_str());
        let mut real_obj = json!({
            "serverName": eff_sni,
            "fingerprint": eff_fp,
            "password": pbk,
            "shortId": sid
        });
        if let Some(spx) = &host.reality_spider_x {
            real_obj["spiderX"] = json!(spx);
        }
        stream["realitySettings"] = real_obj;
    }

    let (protocol_str, settings) = match target.protocol {
        Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality => {
            let uuid = match identity {
                Some(crate::share_uri::ShareClientIdentity::Device { transit_uuid, .. }) => {
                    transit_uuid.clone()
                }
                _ => resolve_inbound_client_uuid(s, target_uid),
            };
            let mut st = json!({
                "address": addr_host,
                "port": addr_port,
                "id": uuid,
                "encryption": "none"
            });
            let vless_pair = if target.vless_encryption {
                resolve_inbound_vless_pair(s, target_uid)
            } else {
                None
            };
            let supports_vision = target.stack.transport == Transport::Raw
                && matches!(target.stack.security, Security::Tls | Security::Reality)
                && matches!(eff_sec, Security::Tls | Security::Reality);
            if let Some(pair) = vless_pair {
                st["encryption"] = json!(pair.encryption);
                if supports_vision {
                    st["flow"] = json!("xtls-rprx-vision-udp443");
                }
            } else if supports_vision && target.flow == Some(VlessFlow::Vision) {
                st["flow"] = json!("xtls-rprx-vision-udp443");
            }
            ("vless", st)
        }
        Protocol::Vmess => (
            "vmess",
            json!({
                "address": addr_host,
                "port": addr_port,
                "id": resolve_inbound_client_uuid(s, target_uid)
            }),
        ),
        Protocol::Trojan => (
            "trojan",
            json!({
                "address": addr_host,
                "port": addr_port,
                "password": resolve_inbound_password(s, target_uid)
            }),
        ),
        Protocol::Shadowsocks => (
            "shadowsocks",
            json!({
                "address": addr_host,
                "port": addr_port,
                "method": resolve_inbound_ss_method(s, target_uid, target.protocol),
                "password": resolve_inbound_password(s, target_uid)
            }),
        ),
        Protocol::Shadowsocks2022 => (
            "shadowsocks",
            json!({
                "address": addr_host,
                "port": addr_port,
                "method": resolve_inbound_ss_method(s, target_uid, target.protocol),
                "password": resolve_inbound_ss2022_key(s, target_uid)
            }),
        ),
        Protocol::Hysteria2 => (
            "hysteria",
            json!({
                "address": addr_host,
                "port": addr_port
            }),
        ),
        _ => {
            return Err(DomainError::validation(
                "unsupported protocol for xray outbound host export",
            ));
        }
    };

    let mut out = json!({
        "tag": tag,
        "protocol": protocol_str,
        "settings": settings,
        "streamSettings": stream
    });
    if let Some(mux) = host.mux_enabled {
        out["mux"] = json!({ "enabled": mux });
    }
    Ok(out)
}

/// Expand optional `Host::remark_template` tokens:
/// `{REMARK}`, `{PROTOCOL}`, `{NODE}`, `{HOST}`, `{ADDRESS}`, `{PORT}`, `{USERNAME}`.
pub fn format_host_remark(
    c: &Config,
    host: &nodectl_contracts::catalogue::Host,
    target: &nodectl_contracts::catalogue::InboundTargetSpec,
    address: &str,
    base_remark: &str,
    username: Option<&str>,
) -> String {
    let Some(tpl) = host.remark_template.as_deref().filter(|s| !s.is_empty()) else {
        return base_remark.to_owned();
    };
    let eff_sec = host
        .resolve_security(target)
        .unwrap_or(target.stack.security);
    let fallback_port = host.fallback_port(c, target, eff_sec);
    // allow-fallback: display remark template formatting preserves raw address string on unvalidated inputs
    let (addr_host, addr_port) =
        nodectl_contracts::catalogue::parse_host_address_entry(address, fallback_port)
            .unwrap_or_else(|_| (address.to_owned(), host.port));
    let eff_sni =
        nodectl_contracts::catalogue::resolve_host_effective_sni(c, host, target, &addr_host);
    let eff_host = if host.host_header.is_empty() {
        if eff_sni.is_empty() {
            addr_host.as_str()
        } else {
            eff_sni
        }
    } else {
        host.host_header.as_str()
    };
    let node_name = if host.node == nodectl_contracts::catalogue::LOCAL_NODE_ID {
        c.node.domain.as_str()
    } else {
        host.node.as_str()
    };
    let protocol_str = serde_json::to_value(target.protocol)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{:?}", target.protocol).to_ascii_lowercase());
    let port_str = addr_port.to_string();
    let user_str = username.unwrap_or("default");

    tpl.replace("{REMARK}", base_remark)
        .replace("{PROTOCOL}", &protocol_str)
        .replace("{NODE}", node_name)
        .replace("{HOST}", eff_host)
        .replace("{ADDRESS}", &addr_host)
        .replace("{PORT}", &port_str)
        .replace("{USERNAME}", user_str)
}

pub fn render_profiles(c: &Config, s: &Secrets) -> Result<Value, DomainError> {
    if let Some(m) = c
        .management
        .as_ref()
        .filter(|m| m.materialized_builtins || !m.hosts.is_empty())
    {
        use nodectl_contracts::catalogue::{Catalogue, Format, SubSortMode};
        use std::{
            collections::BTreeSet,
            time::{SystemTime, UNIX_EPOCH},
        };

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let mut attached_inbounds = BTreeSet::new();
        for h in m.hosts.values() {
            if let Some(target) = Catalogue::resolve_inbound_target(c, &h.inbound) {
                attached_inbounds.insert(target.id);
            } else {
                attached_inbounds.insert(h.inbound.clone());
            }
        }

        let mut enabled: Vec<_> = m
            .hosts
            .iter()
            .filter(|(_, h)| h.enabled && !h.hidden)
            .collect();
        match m.sub_sort_mode {
            SubSortMode::HostOrder => enabled.sort_by_key(|(id, h)| (h.order, **id)),
            SubSortMode::InboundGrouped => {
                enabled.sort_by_key(|(id, h)| (h.inbound.as_str(), h.order, **id));
            }
        }

        let mut seen_names = BTreeSet::new();
        let mut list = Vec::new();
        for (host_id, host) in enabled {
            if !host.formats.contains(&Format::Xray) {
                continue;
            }
            let Some(target) = Catalogue::resolve_inbound_target(c, &host.inbound) else {
                continue;
            };
            if !target.is_effective_enabled(now_unix)
                || !protocol_supports_xray_host_export(target.protocol)
            {
                continue;
            }
            let multi = host.addresses.len() > 1;
            for (idx, addr) in host.addresses.iter().enumerate() {
                let raw_base = if multi {
                    format!("{}-{}", host.remark, idx + 1)
                } else {
                    host.remark.clone()
                };
                let base = format_host_remark(c, host, &target, addr, &raw_base, None);
                let display_name = if seen_names.insert(base.clone()) {
                    base
                } else {
                    let disambig = format!("{base}-{}", &host_id.simple().to_string()[..6]);
                    seen_names.insert(disambig.clone());
                    disambig
                };
                let fp = if host.fingerprint.is_empty() {
                    "chrome"
                } else {
                    host.fingerprint.as_str()
                };
                list.push(json!({
                    "name": display_name,
                    "transport": host.inbound,
                    "fingerprint": fp,
                    "weight": host.weight,
                    "outbound": render_host_outbound(c, s, host, addr, &display_name)?
                }));
            }
        }

        // Direct Host fallback for standalone enabled inbounds with zero attached hosts.
        for (ib_id, ib) in &m.inbounds {
            if !ib.is_effective_enabled(now_unix) {
                continue;
            }
            let id_str = ib_id.to_string();
            if attached_inbounds.contains(&id_str) {
                continue;
            }
            let Some(target) = Catalogue::resolve_inbound_target(c, &id_str) else {
                continue;
            };
            if !target.is_effective_enabled(now_unix)
                || !protocol_supports_xray_host_export(target.protocol)
            {
                continue;
            }
            let Some(direct_host) = crate::share_uri::synthesize_direct_host(c, &target) else {
                continue;
            };
            if let Some(addr) = direct_host.addresses.first() {
                let base =
                    format_host_remark(c, &direct_host, &target, addr, &direct_host.remark, None);
                let display_name = if seen_names.insert(base.clone()) {
                    base
                } else {
                    let disambig = format!("{base}-{}", &ib_id.simple().to_string()[..6]);
                    seen_names.insert(disambig.clone());
                    disambig
                };
                let fp = if direct_host.fingerprint.is_empty() {
                    "chrome"
                } else {
                    direct_host.fingerprint.as_str()
                };
                list.push(json!({
                    "name": display_name,
                    "transport": direct_host.inbound,
                    "fingerprint": fp,
                    "weight": direct_host.weight,
                    "outbound": render_host_outbound(c, s, &direct_host, addr, &display_name)?
                }));
            }
        }

        return Ok(json!({
            "schema_version": 2,
            "node": c.node.domain,
            "profiles": list
        }));
    }

    let mut list = Vec::new();
    let weights = [
        ("xhttp", c.clients.xhttp_weight),
        ("ws", c.clients.ws_weight),
        ("reality", c.clients.reality_weight),
    ];
    let fp_total: u32 = c.clients.fingerprint_weights.values().copied().sum();
    for (kind, transport_w) in weights {
        if transport_w == 0 {
            continue;
        }
        if kind == "xhttp" {
            for (fp, &fp_w) in &c.clients.fingerprint_weights {
                if fp_w == 0 {
                    continue;
                }
                list.push(json!({
                    "name": format!("{kind}-{fp}"),
                    "transport": kind,
                    "fingerprint": fp,
                    "weight": transport_w * fp_w,
                    "outbound": render_outbound(c, s, kind, fp)?
                }));
            }
        } else {
            // WS and REALITY use `chrome` fingerprint so Mihomo uTLS always advertises
            // the X25519MLKEM768 hybrid key share required by modern Xray REALITY servers.
            list.push(json!({
                "name": kind,
                "transport": kind,
                "fingerprint": "chrome",
                "weight": transport_w * fp_total.max(1),
                "outbound": render_outbound(c, s, kind, "chrome")?
            }));
        }
    }
    Ok(json!({
        "schema_version": 2,
        "node": c.node.domain,
        "profiles": list
    }))
}

pub fn render_operations(c: &Config, template_version: &str) -> Value {
    let p = &c.ports;
    let mut domain_issue = vec![
        "--issue".to_owned(),
        "--server".into(),
        "letsencrypt".into(),
        "--dns".into(),
        "DNS_PROVIDER".into(),
        "--keylength".into(),
        "ec-384".into(),
    ];
    domain_issue.extend(["-d".into(), c.node.domain.clone()]);
    for d in c.domains().into_iter().filter(|d| d != &c.node.domain) {
        domain_issue.extend(["-d".into(), d]);
    }
    let mut ip_issue = vec![
        "--issue".to_owned(),
        "--server".into(),
        "letsencrypt".into(),
        "--webroot".into(),
        "/var/www/acme".into(),
        "--certificate-profile".into(),
        "shortlived".into(),
        "--days".into(),
        "3".into(),
        "--keylength".into(),
        "ec-384".into(),
    ];
    for ip in c.ips() {
        ip_issue.extend(["-d".into(), ip]);
    }
    let install = |domain: &str, dir: &str| {
        vec![
            "--install-cert".to_owned(),
            "--ecc".into(),
            "-d".into(),
            domain.into(),
            "--key-file".into(),
            format!("{dir}/privkey.pem"),
            "--fullchain-file".into(),
            format!("{dir}/fullchain.pem"),
            "--reloadcmd".into(),
            "/usr/local/bin/nodectl renew-hook".into(),
        ]
    };
    let (tcp_listeners, udp_listeners, uds_sockets) = if unified_inbounds_enabled(template_version)
    {
        crate::inbound_compile::compile_effective_listeners_and_uds(c)
    } else {
        (
            vec![p.http, p.https, p.reality],
            if c.tls.http3 { vec![p.https] } else { vec![] },
            vec![
                c.transport.xhttp.socket.clone(),
                c.transport.ws.socket.clone(),
            ],
        )
    };
    json!({
        "schema_version": 1,
        "template_version": template_version,
        "dns": c.domains().iter().flat_map(|d| c.ips().iter().map(|ip| json!({
            "name": d,
            "type": if ip.contains(':') { "AAAA" } else { "A" },
            "value": ip
        })).collect::<Vec<_>>()).collect::<Vec<_>>(),
        "certificates": {
            "domain": {
                "sans": c.domains(),
                "keylength": "ec-384",
                "directory": c.tls.domain_cert_dir,
                "acme_issue_args": domain_issue,
                "acme_install_args": install(&c.node.domain, &c.tls.domain_cert_dir)
            },
            "ip": {
                "sans": c.ips(),
                "profile": "shortlived",
                "directory": c.tls.ip_cert_dir,
                "acme_issue_args": ip_issue,
                "acme_install_args": install(&c.node.ipv4, &c.tls.ip_cert_dir)
            }
        },
        "listeners": {
            "tcp": tcp_listeners,
            "udp": udp_listeners
        },
        "uds": uds_sockets,
        "reality_target": format!("127.0.0.1:{}", p.https),
        "addresses": c.ips(),
        "warp": {
            "enabled": c.warp.enabled,
            "config_file": c.warp.config_file,
            "take_over_default_route": c.warp.take_over_default_route,
            "registration_command": [c.runtime.usque_binary, "-c", c.warp.config_file, "register"]
        },
        "client_transport_weights": {
            "xhttp": c.clients.xhttp_weight,
            "ws": c.clients.ws_weight,
            "reality": c.clients.reality_weight
        }
    })
}

/// Pure deterministic snapshot synthesis aggregating registered `RenderContributor` leaves.
pub fn render_files(
    validated: &ValidatedConfig,
    contributors: &[Arc<dyn RenderContributor>],
    template_version: &str,
) -> Result<BTreeMap<String, Vec<u8>>, DomainError> {
    let c = validated.config();
    let s = validated.secrets();
    let p = &c.ports;
    let addresses = if c.node.ipv6.is_empty() {
        vec!["".to_owned()]
    } else {
        vec!["".to_owned(), "[::]:".to_owned()]
    };
    let listeners = |default: bool| {
        let mut lines = Vec::new();
        for addr in &addresses {
            let suffix = if default { " default_server" } else { "" };
            lines.push(format!("        listen {addr}{} ssl{suffix};", p.https));
            if c.tls.http3 {
                lines.push(format!(
                    "        listen {addr}{} quic{}{suffix};",
                    p.https,
                    if default { " reuseport" } else { "" }
                ));
            }
        }
        lines.join("\n")
    };

    let ctx = RenderContext {
        validated,
        template_version,
    };
    let mut fragments = NginxFragments::default();
    for contributor in contributors {
        contributor.contribute_nginx(&ctx, &mut fragments)?;
    }

    let mut transport_blocks = if unified_inbounds_enabled(template_version) {
        crate::inbound_compile::compile_nginx_transports(c)
    } else {
        let base_transports = render_template(
            include_str!("../templates/nginx-transports.conf.tpl"),
            &BTreeMap::from([
                ("XHTTP_PATH", c.transport.xhttp.path.clone()),
                ("WS_PATH", c.transport.ws.path.clone()),
                ("XHTTP_SOCKET", c.transport.xhttp.socket.clone()),
                ("WS_SOCKET", c.transport.ws.socket.clone()),
                (
                    "TRUSTED_ORIGIN",
                    if trusted_transport_origin(template_version) {
                        "proxy_set_header X-Forwarded-For $remote_addr;".into()
                    } else {
                        String::new()
                    },
                ),
            ]),
        )?;
        vec![base_transports]
    };
    transport_blocks.extend(fragments.transport_routes);

    let mut share_limit = if c.distributes() {
        "limit_req_zone $binary_remote_addr zone=node_distribution:1m rate=5r/s;\n    limit_conn_zone $binary_remote_addr zone=node_distribution_connections:1m;".to_owned()
    } else {
        String::new()
    };
    if c.shared_console {
        share_limit.push_str(
            "\n    limit_req_zone $binary_remote_addr zone=nc_requests:1m rate=10r/s;\n    limit_req_zone $binary_remote_addr zone=nc_login:1m rate=10r/m;",
        );
        fragments
            .server_locations
            .push("include /etc/nodectl-admin/shared.d/*.conf;".into());
    }
    if let Some(host) = c.auth_domain() {
        fragments.extra_servers.push(format!(
            "    server {{\n{}\n        server_name {host};\n        ssl_reject_handshake on;\n        return 421;\n    }}",
            listeners(false)
        ));
    }

    let share_route = fragments.share_route.unwrap_or_else(|| {
        if c.distribution.is_some() {
            "location ^~ /nodes/ { access_log off; return 404; }".into()
        } else {
            String::new()
        }
    });

    let warp_dir = Path::new(&c.warp.config_file)
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|| "/etc/usque".into());

    let primary_domains: Vec<String> = c
        .domains()
        .into_iter()
        .filter(|d| !fragments.exclude_primary_domains.iter().any(|ex| ex == d))
        .collect();
    let safe_logs = c.distribution.is_some() || fragments.force_safe_log_format;

    let mut vars = BTreeMap::from([
        ("NGINX_USER", c.runtime.nginx_user.clone()),
        ("XRAY_USER", c.runtime.xray_user.clone()),
        ("LOG_ROOT", c.runtime.log_root.clone()),
        ("HTTP3", if c.tls.http3 { "http3 on;" } else { "" }.into()),
        (
            "HTTP_LISTEN",
            addresses
                .iter()
                .map(|a| format!("        listen {a}{} default_server;", p.http))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        ("DEFAULT_LISTEN", listeners(true)),
        ("DOMAIN_LISTEN", listeners(false)),
        (
            "REDIRECT_PORT",
            if p.https == 443 {
                String::new()
            } else {
                format!(":{}", p.https)
            },
        ),
        ("IP_CERT", c.tls.ip_cert_dir.clone()),
        ("DOMAIN_CERT", c.tls.domain_cert_dir.clone()),
        (
            "ALT_SVC",
            if c.tls.http3 {
                format!(
                    "add_header Alt-Svc 'h3=\":{}\"; ma={}' always;",
                    p.https, c.tls.alt_svc_max_age
                )
            } else {
                String::new()
            },
        ),
        ("WEB_ROOT", c.website.root.clone()),
        ("DOMAINS", primary_domains.join(" ")),
        ("XHTTP_PATH", c.transport.xhttp.path.clone()),
        ("WS_PATH", c.transport.ws.path.clone()),
        ("XHTTP_SOCKET", c.transport.xhttp.socket.clone()),
        ("WS_SOCKET", c.transport.ws.socket.clone()),
        (
            "SHARE_LOG_FORMAT",
            if safe_logs {
                "log_format node_safe '$remote_addr [$time_local] \"$request_method $uri\" $status $body_bytes_sent';".into()
            } else {
                String::new()
            },
        ),
        (
            "SHARE_LOG_TYPE",
            if safe_logs {
                "node_safe".into()
            } else {
                String::new()
            },
        ),
        (
            "SHARE_HTTP",
            if c.distribution.is_some() {
                "error_log /dev/null;\n        location ^~ /nodes/ { access_log off; return 404; }"
                    .into()
            } else {
                String::new()
            },
        ),
        (
            "SHARE_ERROR",
            if safe_logs {
                "error_log /dev/null;".into()
            } else {
                String::new()
            },
        ),
        ("SHARE_LIMIT", share_limit),
        ("SHARE_ROUTE", share_route),
        (
            "SHARE_IP",
            if c.distribution.is_some() {
                "location ^~ /nodes/ { access_log off; return 404; }".into()
            } else {
                String::new()
            },
        ),
        ("WEB_LIMITS", fragments.http_limits.join("\n    ")),
        ("WEB_ROUTES", fragments.server_locations.join("\n        ")),
        ("TRANSPORT_ROUTES", transport_blocks.join("\n")),
        ("FILES_SERVER", String::new()),
        ("XRAY_BINARY", c.runtime.xray_binary.clone()),
        ("NGINX_BINARY", c.runtime.nginx_binary.clone()),
        ("USQUE_BINARY", c.runtime.usque_binary.clone()),
        ("WARP_CONFIG", c.warp.config_file.clone()),
        ("WARP_DIR", warp_dir),
        ("CN_UNIT", fragments.xray_unit_deps.join("\n")),
        ("CN_ASSETS", fragments.xray_unit_env.join("\n")),
    ]);

    let mut rendered_extra_servers = fragments.extra_servers;
    for tpl in &fragments.extra_server_templates {
        rendered_extra_servers.push(render_template(tpl, &vars)?);
    }
    vars.insert("FILES_SERVER", rendered_extra_servers.join("\n"));

    let xray_json = render_xray(validated, contributors, template_version)?;
    let profiles_json = render_profiles(c, s)?;
    let operations_json = render_operations(c, template_version);

    let mut files = BTreeMap::from([
        (
            "xray.json".into(),
            serde_json::to_vec_pretty(&xray_json).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode xray.json").with_source(e)
            })?,
        ),
        (
            "clients/profiles.json".into(),
            serde_json::to_vec_pretty(&profiles_json).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode profiles.json").with_source(e)
            })?,
        ),
        (
            "operations.json".into(),
            serde_json::to_vec_pretty(&operations_json).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode operations.json").with_source(e)
            })?,
        ),
        (
            "source/node.toml".into(),
            toml::to_string_pretty(c)
                .map_err(|e| {
                    DomainError::new(ErrorCode::Internal, "encode node.toml").with_source(e)
                })?
                .into_bytes(),
        ),
        (
            "source/secrets.json".into(),
            serde_json::to_vec_pretty(s).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode secrets.json").with_source(e)
            })?,
        ),
    ]);

    if edge_sites_enabled(template_version) {
        let mut edge_fragments = NginxFragments::default();
        for contributor in contributors {
            contributor.contribute_nginx(&ctx, &mut edge_fragments)?;
        }
        files.insert(
            "nginx.conf".into(),
            crate::edge_compile::compile_nginx_from_edge(c, &edge_fragments).into_bytes(),
        );
    } else {
        files.insert(
            "nginx.conf".into(),
            render_template(include_str!("../templates/nginx.conf.tpl"), &vars)?.into_bytes(),
        );
    }

    for (name, tpl) in [
        (
            "systemd/xray.service",
            include_str!("../templates/xray.v4.service.tpl"),
        ),
        (
            "systemd/nginx.service",
            include_str!("../templates/nginx.service.tpl"),
        ),
    ] {
        files.insert(name.into(), render_template(tpl, &vars)?.into_bytes());
    }

    if c.warp.enabled {
        files.insert(
            "systemd/usque-warp.service".into(),
            render_template(include_str!("../templates/usque-warp.service.tpl"), &vars)?
                .into_bytes(),
        );
    }

    for contributor in contributors {
        contributor.contribute_files(&ctx, &mut files)?;
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::config::{
        Clients, Node, Ports, Reality, Runtime, Tls, Transport, Warp, Website, Ws, Xhttp,
    };

    fn sample_generic_config() -> Config {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        Config {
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
            transport: Transport {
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
                reserved_paths: vec!["/.well-known/".into()],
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
                fingerprint_weights: fp,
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
        }
    }

    #[test]
    fn renders_deterministic_snapshot_with_zero_contributors() {
        let cfg = sample_generic_config();
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };
        let validated = ValidatedConfig::try_new(cfg.clone(), secrets.clone()).unwrap();
        let a = render_files(&validated, &[], TEMPLATE_VERSION).unwrap();
        let b = render_files(&validated, &[], TEMPLATE_VERSION).unwrap();
        assert_eq!(a, b);
        assert!(a.contains_key("nginx.conf"));
        assert!(a.contains_key("xray.json"));
        assert!(a.contains_key("clients/profiles.json"));
        assert!(
            !a.contains_key("systemd/usque-warp.service"),
            "usque-warp.service must not be emitted when warp.enabled is false"
        );

        let mut with_warp = cfg;
        with_warp.warp.enabled = true;
        let validated_warp = ValidatedConfig::try_new(with_warp, secrets).unwrap();
        let w = render_files(&validated_warp, &[], TEMPLATE_VERSION).unwrap();
        assert!(w.contains_key("systemd/usque-warp.service"));
        assert_ne!(
            compute_merkle_tree_digest(&a),
            compute_merkle_tree_digest(&w)
        );
    }

    #[test]
    fn render_template_and_transport_render_fail_closed_without_silent_fallback() {
        let mut vars = BTreeMap::new();
        vars.insert("XHTTP_PATH", "/bad/@@UNRESOLVED@@/stream/".to_owned());
        vars.insert("WS_PATH", "/ws".to_owned());
        vars.insert("XHTTP_SOCKET", "/tmp/x.sock".to_owned());
        vars.insert("WS_SOCKET", "/tmp/w.sock".to_owned());
        vars.insert("TRUSTED_ORIGIN", String::new());
        let err = render_template(
            include_str!("../templates/nginx-transports.conf.tpl"),
            &vars,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
    }

    #[test]
    fn template_v5_vs_v6_xray_stats_and_sniffing_parity() {
        assert_eq!(TEMPLATE_VERSION, "8");
        assert!(trusted_transport_origin("5"));
        assert!(trusted_transport_origin("6"));
        assert!(trusted_transport_origin("7"));
        assert!(trusted_transport_origin("8"));
        assert!(!trusted_transport_origin("4"));
        assert!(!xray_stats_enabled("5"));
        assert!(xray_stats_enabled("6"));
        assert!(xray_stats_enabled("7"));
        assert!(xray_stats_enabled("8"));
        assert!(!unified_inbounds_enabled("6"));
        assert!(unified_inbounds_enabled("7"));
        assert!(unified_inbounds_enabled("8"));
        assert!(!edge_sites_enabled("7"));
        assert!(edge_sites_enabled("8"));

        let cfg = sample_generic_config();
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();

        let v5 = render_xray(&validated, &[], "5").unwrap();
        assert!(v5.get("stats").is_none());
        assert!(v5.get("api").is_none());
        assert!(v5.get("policy").is_none());
        for ib in v5["inbounds"].as_array().unwrap() {
            assert!(ib.get("sniffing").is_none());
            assert!(ib["settings"]["clients"][0].get("email").is_none());
            assert!(ib["settings"]["clients"][0].get("level").is_none());
        }

        let v6 = render_xray(&validated, &[], "6").unwrap();
        assert_eq!(v6["stats"], json!({}));
        assert_eq!(v6["api"]["listen"], "127.0.0.1:10085");
        assert_eq!(v6["api"]["services"], json!(["StatsService"]));
        assert_eq!(v6["policy"]["levels"]["0"]["statsUserUplink"], true);
        assert_eq!(v6["policy"]["system"]["statsInboundDownlink"], true);
        for ib in v6["inbounds"].as_array().unwrap() {
            let tag = ib["tag"].as_str().unwrap();
            assert_eq!(
                ib["settings"]["clients"][0]["email"],
                format!("node-default:{tag}")
            );
            assert_eq!(ib["settings"]["clients"][0]["level"], 0);
            assert_eq!(
                ib["sniffing"],
                json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] })
            );
        }
    }

    #[test]
    fn render_profiles_respects_hidden_remark_template_xhttp_extra_ech_and_sub_sort_mode() {
        use nodectl_contracts::catalogue::{
            SubSortMode, seed_default_hosts, seed_host_uuid, seed_inbound_uuid,
        };

        let mut cfg = sample_generic_config();
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };
        seed_default_hosts(&mut cfg, false);
        let xhttp_id = seed_host_uuid("xhttp:chrome");
        let ws_id = seed_host_uuid("ws:default");
        let reality_id = seed_host_uuid("reality:default");
        let xhttp_ib = seed_inbound_uuid("xhttp").to_string();
        let reality_ib = seed_inbound_uuid("reality").to_string();
        assert!(xhttp_ib < reality_ib);

        {
            let m = cfg.management.as_mut().unwrap();
            m.sub_sort_mode = SubSortMode::InboundGrouped;
            m.hosts.get_mut(&ws_id).unwrap().hidden = true;
            let xh = m.hosts.get_mut(&xhttp_id).unwrap();
            xh.order = 100;
            xh.remark_template = Some("{REMARK}|{PROTOCOL}|{NODE}|{PORT}".into());
            xh.xhttp_extra = Some(r#"{"noGRPCHeader":true}"#.into());
            xh.ech_config_list = Some("ech-test-list".into());
            m.hosts.get_mut(&reality_id).unwrap().order = 50;
        }

        let profiles = render_profiles(&cfg, &secrets).unwrap();
        let arr = profiles["profiles"].as_array().unwrap();
        assert_eq!(arr.len(), 2, "hidden ws host must be excluded");
        // InboundGrouped sorts by canonical inbound UUID even though xhttp has higher order (100 > 50)
        assert_eq!(arr[0]["transport"], xhttp_ib);
        assert_eq!(arr[1]["transport"], reality_ib);
        assert_eq!(arr[0]["name"], "xhttp-chrome|vless|node.example.com|443");
        assert_eq!(
            arr[0]["outbound"]["streamSettings"]["xhttpSettings"]["extra"],
            json!({ "noGRPCHeader": true })
        );
        assert_eq!(
            arr[0]["outbound"]["streamSettings"]["tlsSettings"]["echConfigList"],
            "ech-test-list"
        );
    }

    #[test]
    fn v7_deleting_materialized_default_inbound_stays_deleted_and_omitted_from_xray_and_nginx() {
        use nodectl_contracts::catalogue::{CatalogueEdit, seed_inbound_uuid};

        let mut cfg = sample_generic_config();
        let mut secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };

        let ws_uid = seed_inbound_uuid("ws");
        let (_, deleted_id, deleted, _) = CatalogueEdit::Inbound {
            id: Some(ws_uid),
            value: None,
            secrets: None,
        }
        .apply_returning_id(&mut cfg, &mut secrets)
        .unwrap();
        assert!(deleted);
        assert_eq!(deleted_id, ws_uid);
        assert!(cfg.management.as_ref().unwrap().materialized_builtins);
        assert!(
            !cfg.management
                .as_ref()
                .unwrap()
                .inbounds
                .contains_key(&ws_uid)
        );

        // Remove the host referencing the deleted WS inbound so validation succeeds
        cfg.management
            .as_mut()
            .unwrap()
            .hosts
            .retain(|_, h| h.inbound != ws_uid.to_string());

        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();

        // v7 omits the deleted WS inbound from xray.json, nginx.conf, and operations.json
        let v7_files = render_files(&validated, &[], "7").unwrap();
        let v7_xray: Value = serde_json::from_slice(&v7_files["xray.json"]).unwrap();
        let v7_tags: Vec<&str> = v7_xray["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["tag"].as_str())
            .collect();
        assert!(v7_tags.contains(&"vless-xhttp"));
        assert!(v7_tags.contains(&"vless-reality"));
        assert!(v7_tags.contains(&"vless-reality-ipv6"));
        assert!(
            !v7_tags.contains(&"vless-ws"),
            "deleted default WS inbound must never resurrect in v7 xray.json"
        );

        let v7_nginx = std::str::from_utf8(&v7_files["nginx.conf"]).unwrap();
        assert!(v7_nginx.contains(&validated.config().transport.xhttp.path));
        assert!(
            !v7_nginx.contains(&validated.config().transport.ws.path),
            "deleted default WS inbound must be omitted from v7 nginx.conf"
        );

        let v7_ops: Value = serde_json::from_slice(&v7_files["operations.json"]).unwrap();
        let uds = v7_ops["uds"].as_array().unwrap();
        assert_eq!(uds.len(), 1);
        assert_eq!(uds[0], "/tmp/vless-xhttp.socket");

        // v6 legacy path remains untouched for historical snapshot verification
        let v6_xray = render_xray(&validated, &[], "6").unwrap();
        let v6_tags: Vec<&str> = v6_xray["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["tag"].as_str())
            .collect();
        assert!(v6_tags.contains(&"vless-ws"));
    }

    #[test]
    fn v7_custom_vless_inbounds_get_full_stream_settings_hardened_nginx_and_device_identity() {
        use nodectl_contracts::catalogue::{
            Inbound, Listener, Protocol, Security, Transport as CatTransport,
            materialize_legacy_v1_into_catalogue,
        };

        let mut cfg = sample_generic_config();
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };
        materialize_legacy_v1_into_catalogue(&mut cfg);

        let custom_ws_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".parse().unwrap();
        let custom_tls_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".parse().unwrap();
        {
            let m = cfg.management.as_mut().unwrap();
            m.inbounds.insert(
                custom_ws_id,
                Inbound {
                    remark: "custom-ws-uds".into(),
                    protocol: Protocol::Vless,
                    path: "/custom/edge/ws".into(),
                    port: 0,
                    enabled: true,
                    transport: Some(CatTransport::Ws),
                    security: Some(Security::Tls),
                    listener: Some(Listener::SharedHttps),
                    xhttp_mode: None,
                    flow: None,
                    vless_encryption: None,
                    fallback_parent: None,
                    expires: None,
                    tunnel: None,
                    tun: None,
                    sniffing: Some(true),
                    tag: Some("custom-ws".into()),
                    uds_socket: None,
                    reality_server_names: None,
                    reality_target: None,
                    xver: None,
                    listen: None,
                    sniffing_override: Some(vec!["http".into(), "tls".into()]),
                    route_only: Some(true),
                    stream_extra: Some(r#"{"sockopt":{"tcpFastOpen":true}}"#.into()),
                    sniffing_metadata_only: None,
                    sniffing_domains_excluded: Vec::new(),
                    sniffing_ips_excluded: Vec::new(),
                    protocol_settings: None,
                    transport_settings: None,
                    security_settings: None,
                },
            );
            m.inbounds.insert(
                custom_tls_id,
                Inbound {
                    remark: "custom-grpc-tls".into(),
                    protocol: Protocol::Vless,
                    path: "/svc/grpc".into(),
                    port: 10443,
                    enabled: true,
                    transport: Some(CatTransport::Grpc),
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
                    tag: Some("custom-grpc".into()),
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
            );
        }

        let validated = ValidatedConfig::try_new(cfg.clone(), secrets.clone()).unwrap();
        let files = render_files(&validated, &[], "7").unwrap();
        let xray: Value = serde_json::from_slice(&files["xray.json"]).unwrap();
        let inbounds = xray["inbounds"].as_array().unwrap();

        let ws_ib = inbounds.iter().find(|i| i["tag"] == "custom-ws").unwrap();
        assert_eq!(ws_ib["streamSettings"]["network"], "ws");
        assert_eq!(
            ws_ib["streamSettings"]["wsSettings"]["path"],
            "/custom/edge/ws"
        );
        assert_eq!(ws_ib["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        assert_eq!(ws_ib["sniffing"]["routeOnly"], true);
        assert_eq!(ws_ib["sniffing"]["destOverride"], json!(["http", "tls"]));
        assert_eq!(
            ws_ib["listen"],
            "/tmp/nodectl-ib-aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa.sock,0660"
        );

        let grpc_ib = inbounds.iter().find(|i| i["tag"] == "custom-grpc").unwrap();
        assert_eq!(grpc_ib["streamSettings"]["network"], "grpc");
        assert_eq!(
            grpc_ib["streamSettings"]["grpcSettings"]["serviceName"],
            "svc/grpc"
        );
        assert_eq!(grpc_ib["streamSettings"]["security"], "tls");
        assert_eq!(
            grpc_ib["streamSettings"]["tlsSettings"]["minVersion"],
            "1.3"
        );
        assert!(
            grpc_ib["settings"]["clients"][0].get("flow").is_none(),
            "xtls-rprx-vision must be gated strictly to Raw + (Tls|Reality), never gRPC"
        );
        // Dual-stack IPv6 clone emitted automatically
        let grpc_v6 = inbounds
            .iter()
            .find(|i| i["tag"] == "custom-grpc-ipv6")
            .unwrap();
        assert_eq!(grpc_v6["listen"], "::");
        assert_eq!(grpc_v6["streamSettings"]["sockopt"]["v6only"], true);
        assert_eq!(
            grpc_v6["settings"]["clients"][0]["email"],
            "node-default:custom-grpc-ipv6"
        );

        let nginx = std::str::from_utf8(&files["nginx.conf"]).unwrap();
        assert!(nginx.contains("location = /custom/edge/ws {"));
        assert!(nginx.contains("proxy_buffering off;"));
        assert!(nginx.contains("proxy_read_timeout 1h;"));
        assert!(
            nginx.contains(
                "proxy_pass http://unix:/tmp/nodectl-ib-aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa.sock:;"
            ),
            "WS UDS location must include trailing colon and hardened directives"
        );

        // ShareClientIdentity::Device works for custom VLESS inbound in render_host_outbound_with_identity
        let custom_host = nodectl_contracts::catalogue::Host {
            remark: "custom-ws-edge".into(),
            description: String::new(),
            node: "local".into(),
            inbound: custom_ws_id.to_string(),
            addresses: vec!["node.example.com".into()],
            port: 443,
            tags: vec![],
            enabled: true,
            sni: "node.example.com".into(),
            alpn: vec!["http/1.1".into()],
            host_header: "node.example.com".into(),
            path: "/custom/edge/ws".into(),
            fingerprint: "chrome".into(),
            order: 10,
            mihomo_ip_version: nodectl_contracts::catalogue::IpVersion::Dual,
            mihomo_udp: true,
            formats: Default::default(),
            security: nodectl_contracts::catalogue::HostSecurity::Same,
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
        let dev = crate::share_uri::ShareClientIdentity::Device {
            device_id: "dev-1".into(),
            label: "laptop".into(),
            transit_uuid: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".into(),
        };
        let outbound = render_host_outbound_with_identity(
            &cfg,
            &secrets,
            &custom_host,
            "node.example.com",
            "custom-ws-edge",
            Some(&dev),
        )
        .unwrap();
        assert_eq!(
            outbound["settings"]["id"],
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        );
    }

    #[test]
    fn render_xray_applies_custom_dns_before_contributors_preserving_cn_warp_dns() {
        use nodectl_contracts::config::{
            XrayDnsConfig, XrayDnsQueryStrategy, XrayDnsServer, XrayRuntimeConfig,
        };

        struct CnWarpDnsStub;
        impl RenderContributor for CnWarpDnsStub {
            fn id(&self) -> &'static str {
                "test.cn_warp_stub"
            }
            fn contribute_xray(
                &self,
                _ctx: &RenderContext<'_>,
                xray_json: &mut Value,
            ) -> Result<(), DomainError> {
                if !xray_json["dns"].is_object() {
                    xray_json["dns"] = json!({ "servers": [] });
                }
                let servers = xray_json["dns"]["servers"].as_array_mut().unwrap();
                servers.push(json!({
                    "tag": "dns-cn",
                    "address": "https://223.5.5.5/dns-query",
                    "domains": ["geosite:cn"]
                }));
                servers.push(json!({
                    "tag": "dns-direct",
                    "address": "1.1.1.1"
                }));
                Ok(())
            }
        }

        let mut cfg = sample_generic_config();
        cfg.xray = Some(XrayRuntimeConfig {
            dns: Some(XrayDnsConfig {
                enabled: true,
                query_strategy: XrayDnsQueryStrategy::UseIPv4,
                hosts: BTreeMap::from([("internal.example".into(), "127.0.0.1".into())]),
                servers: vec![XrayDnsServer {
                    address: "https://9.9.9.9/dns-query".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        });
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };

        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors: Vec<Arc<dyn RenderContributor>> = vec![Arc::new(CnWarpDnsStub)];
        let rendered = render_xray(&validated, &contributors, "8").unwrap();

        assert_eq!(rendered["dns"]["queryStrategy"], "UseIPv4");
        assert_eq!(rendered["dns"]["hosts"]["internal.example"], "127.0.0.1");
        let servers = rendered["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0], "https://9.9.9.9/dns-query");
        assert_eq!(servers[1]["tag"], "dns-cn");
        assert_eq!(servers[2]["tag"], "dns-direct");
    }

    #[test]
    fn wave_g_xray_global_config_validation_and_compilation() {
        use nodectl_contracts::config::{
            XrayDnsConfig, XrayDnsQueryStrategy, XrayDnsServer, XrayFakeDnsConfig, XrayFakeDnsPool,
            XrayLogConfig, XrayLogLevel, XrayMaskAddress, XrayObservatoryConfig, XrayPolicyConfig,
            XrayRuntimeConfig,
        };

        let base_cfg = sample_generic_config();
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };

        // Negative control: log path outside log_root or not ending in .log must be rejected
        let mut bad_log = base_cfg.clone();
        bad_log.xray = Some(XrayRuntimeConfig {
            log: Some(XrayLogConfig {
                access: Some("/etc/passwd".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(ValidatedConfig::try_new(bad_log, secrets.clone()).is_err());

        let mut bad_ext = base_cfg.clone();
        bad_ext.xray = Some(XrayRuntimeConfig {
            log: Some(XrayLogConfig {
                error: Some("/var/log/xray/error.txt".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(ValidatedConfig::try_new(bad_ext, secrets.clone()).is_err());

        // Negative control: fakedns invalid CIDR or > 8 pools rejected
        let mut bad_fd = base_cfg.clone();
        bad_fd.xray = Some(XrayRuntimeConfig {
            fakedns: Some(XrayFakeDnsConfig {
                enabled: true,
                pools: vec![XrayFakeDnsPool {
                    ip_pool: "198.18.0.1".into(),
                    pool_size: 65535,
                }],
            }),
            ..Default::default()
        });
        assert!(ValidatedConfig::try_new(bad_fd, secrets.clone()).is_err());

        // Full valid Wave G global Xray config
        let mut cfg = base_cfg;
        cfg.xray = Some(XrayRuntimeConfig {
            log_level: XrayLogLevel::Warning,
            log: Some(XrayLogConfig {
                access: Some("none".into()),
                error: Some("/var/log/xray/custom-error.log".into()),
                loglevel: Some(XrayLogLevel::Info),
                dns_log: true,
                mask_address: Some(XrayMaskAddress::Half),
            }),
            policy: Some(XrayPolicyConfig {
                handshake: Some(6),
                conn_idle: Some(600),
                uplink_only: Some(2),
                downlink_only: Some(5),
                buffer_size: Some(10240),
                stats_inbound_uplink: true,
                stats_inbound_downlink: true,
                stats_outbound_uplink: false,
                stats_outbound_downlink: false,
            }),
            fakedns: Some(XrayFakeDnsConfig {
                enabled: true,
                pools: vec![
                    XrayFakeDnsPool {
                        ip_pool: "198.18.0.0/15".into(),
                        pool_size: 65535,
                    },
                    XrayFakeDnsPool {
                        ip_pool: "fc00::/18".into(),
                        pool_size: 65535,
                    },
                ],
            }),
            observatory: Some(XrayObservatoryConfig {
                probe_url: Some("https://cp.cloudflare.com/generate_204".into()),
                probe_interval: Some("30s".into()),
                enable_concurrency: true,
            }),
            dns: Some(XrayDnsConfig {
                enabled: true,
                query_strategy: XrayDnsQueryStrategy::UseIP,
                client_ip: Some("203.0.113.1".into()),
                enable_parallel_query: true,
                use_system_hosts: true,
                serve_stale: true,
                serve_expired_ttl: Some(3600),
                servers: vec![
                    XrayDnsServer {
                        address: "1.1.1.1".into(),
                        ..Default::default()
                    },
                    XrayDnsServer {
                        address: "https://8.8.8.8/dns-query".into(),
                        timeout_ms: Some(2500),
                        final_query: true,
                        unexpected_ips: vec!["geoip:cn".into()],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        });

        let val = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let rendered = render_xray(&val, &[], "8").unwrap();

        assert_eq!(rendered["log"]["access"], "none");
        assert_eq!(rendered["log"]["error"], "/var/log/xray/custom-error.log");
        assert_eq!(rendered["log"]["loglevel"], "info");
        assert_eq!(rendered["log"]["dnsLog"], true);
        assert_eq!(rendered["log"]["maskAddress"], "half");

        assert_eq!(rendered["policy"]["levels"]["0"]["handshake"], 6);
        assert_eq!(rendered["policy"]["levels"]["0"]["connIdle"], 600);
        assert_eq!(rendered["policy"]["levels"]["0"]["uplinkOnly"], 2);
        assert_eq!(rendered["policy"]["levels"]["0"]["downlinkOnly"], 5);
        assert_eq!(rendered["policy"]["levels"]["0"]["bufferSize"], 10240);
        assert_eq!(rendered["policy"]["system"]["statsOutboundUplink"], false);

        assert_eq!(rendered["fakedns"][0]["ipPool"], "198.18.0.0/15");
        assert_eq!(rendered["fakedns"][0]["poolSize"], 65535);
        assert_eq!(rendered["fakedns"][1]["ipPool"], "fc00::/18");

        assert_eq!(rendered["dns"]["clientIp"], "203.0.113.1");
        assert_eq!(rendered["dns"]["enableParallelQuery"], true);
        assert_eq!(rendered["dns"]["useSystemHosts"], true);
        assert_eq!(rendered["dns"]["serveStale"], true);
        assert_eq!(rendered["dns"]["serveExpiredTTL"], 3600);
        assert_eq!(rendered["dns"]["servers"][0], "1.1.1.1");
        assert_eq!(
            rendered["dns"]["servers"][1]["address"],
            "https://8.8.8.8/dns-query"
        );
        assert_eq!(rendered["dns"]["servers"][1]["timeoutMs"], 2500);
        assert_eq!(rendered["dns"]["servers"][1]["finalQuery"], true);
        assert_eq!(
            rendered["dns"]["servers"][1]["unexpectedIPs"],
            json!(["geoip:cn"])
        );
    }

    #[test]
    fn stats_disabled_preserves_level0_policy_and_omits_stats_fields() {
        use nodectl_contracts::config::{
            XrayFakeDnsConfig, XrayFakeDnsPool, XrayObservatoryConfig, XrayPolicyConfig,
            XrayRuntimeConfig,
        };

        let base_cfg = sample_generic_config();
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        };

        // 1. stats_enabled: false + policy.conn_idle: Some(120) keeps policy.levels["0"]["connIdle"]
        //    while omitting stats, api, policy.system, and statsUser* flags.
        let mut cfg = base_cfg.clone();
        cfg.xray = Some(XrayRuntimeConfig {
            stats_enabled: false,
            policy: Some(XrayPolicyConfig {
                conn_idle: Some(120),
                ..Default::default()
            }),
            fakedns: Some(XrayFakeDnsConfig {
                enabled: true,
                pools: vec![XrayFakeDnsPool {
                    ip_pool: " 198.18.0.0/15 ".into(),
                    pool_size: 256,
                }],
            }),
            ..Default::default()
        });
        let val = ValidatedConfig::try_new(cfg, secrets.clone()).unwrap();
        let rendered = render_xray(&val, &[], "8").unwrap();
        assert!(rendered.get("stats").is_none());
        assert!(rendered.get("api").is_none());
        assert!(rendered["policy"].get("system").is_none());
        assert_eq!(rendered["policy"]["levels"]["0"]["connIdle"], 120);
        assert!(
            rendered["policy"]["levels"]["0"]
                .get("statsUserUplink")
                .is_none()
        );
        assert!(
            rendered["policy"]["levels"]["0"]
                .get("statsUserDownlink")
                .is_none()
        );
        assert!(
            rendered["policy"]["levels"]["0"]
                .get("statsUserOnline")
                .is_none()
        );
        assert_eq!(rendered["fakedns"][0]["ipPool"], "198.18.0.0/15");

        // 2. stats_enabled: false + policy: None removes policy entirely.
        let mut cfg_no_pol = base_cfg.clone();
        cfg_no_pol.xray = Some(XrayRuntimeConfig {
            stats_enabled: false,
            policy: None,
            ..Default::default()
        });
        let val_no_pol = ValidatedConfig::try_new(cfg_no_pol, secrets.clone()).unwrap();
        let rendered_no_pol = render_xray(&val_no_pol, &[], "8").unwrap();
        assert!(rendered_no_pol.get("stats").is_none());
        assert!(rendered_no_pol.get("api").is_none());
        assert!(rendered_no_pol.get("policy").is_none());

        // 3. Negative controls for P2 #1, #2, #3:
        // pool_size exceeding CIDR capacity (/24 -> max 256)
        let mut bad_pool_cap = base_cfg.clone();
        bad_pool_cap.xray = Some(XrayRuntimeConfig {
            fakedns: Some(XrayFakeDnsConfig {
                enabled: true,
                pools: vec![XrayFakeDnsPool {
                    ip_pool: "198.18.0.0/24".into(),
                    pool_size: 257,
                }],
            }),
            ..Default::default()
        });
        assert!(ValidatedConfig::try_new(bad_pool_cap, secrets.clone()).is_err());

        // pool_size exceeding 65535
        let mut bad_pool_max = base_cfg.clone();
        bad_pool_max.xray = Some(XrayRuntimeConfig {
            fakedns: Some(XrayFakeDnsConfig {
                enabled: true,
                pools: vec![XrayFakeDnsPool {
                    ip_pool: "198.18.0.0/15".into(),
                    pool_size: 65536,
                }],
            }),
            ..Default::default()
        });
        assert!(ValidatedConfig::try_new(bad_pool_max, secrets.clone()).is_err());

        // buffer_size > 65536
        let mut bad_buf = base_cfg.clone();
        bad_buf.xray = Some(XrayRuntimeConfig {
            policy: Some(XrayPolicyConfig {
                buffer_size: Some(65537),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(ValidatedConfig::try_new(bad_buf, secrets.clone()).is_err());

        // invalid Go duration in probe_interval
        for bad_iv in ["0s", "0ms", "30", "30d", "-5s", "abc", "1.5s"] {
            let mut bad_obs = base_cfg.clone();
            bad_obs.xray = Some(XrayRuntimeConfig {
                observatory: Some(XrayObservatoryConfig {
                    probe_interval: Some(bad_iv.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(
                ValidatedConfig::try_new(bad_obs, secrets.clone()).is_err(),
                "probe_interval `{bad_iv}` must be rejected"
            );
        }
        for good_iv in ["500ms", "30s", "5m", "1h"] {
            let mut good_obs = base_cfg.clone();
            good_obs.xray = Some(XrayRuntimeConfig {
                observatory: Some(XrayObservatoryConfig {
                    probe_interval: Some(good_iv.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(
                ValidatedConfig::try_new(good_obs, secrets.clone()).is_ok(),
                "probe_interval `{good_iv}` must be accepted"
            );
        }
    }
}
