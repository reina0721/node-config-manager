use nodectl_contracts::{
    Config, Secrets,
    catalogue::{
        HysteriaCongestion, HysteriaMasqueradeKind, Inbound, InboundFallback, Listener, MixedAuth,
        MkcpHeaderType, Protocol, RealityLimitFallback, Security, SockoptSettings, Transport, Tun,
        TunnelNetwork, VlessFlow, XhttpMode, XmuxSettings, adapt_legacy_v1_to_catalogue,
        resolve_inbound_client_uuid, resolve_inbound_ech_server_keys, resolve_inbound_mldsa65_seed,
        resolve_inbound_password, resolve_inbound_reality_keys, resolve_inbound_ss_method,
        resolve_inbound_ss2022_key, resolve_inbound_vless_pair, resolve_inbound_wg_private_key,
    },
};
use nodectl_kernel::DomainError;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fallback_uds_socket(id_simple: &str) -> String {
    format!("/tmp/nodectl-fb-{id_simple}.sock")
}

pub(crate) fn mkcp_finalmask_udp_entries(
    header_type: Option<MkcpHeaderType>,
    seed: Option<&str>,
) -> Vec<Value> {
    let mut entries = Vec::new();
    let header = header_type.filter(|h| *h != MkcpHeaderType::None);
    let seed_clean = seed.filter(|s| !s.is_empty());
    if let Some(password) = seed_clean {
        entries.push(json!({
            "type": "mkcp-aes128gcm",
            "settings": { "password": password }
        }));
    } else if header.is_some() {
        entries.push(json!({ "type": "mkcp-original" }));
    }
    if let Some(h) = header {
        let header_mask = match h {
            MkcpHeaderType::Srtp => "header-srtp",
            MkcpHeaderType::Utp => "header-utp",
            MkcpHeaderType::WechatVideo => "header-wechat",
            MkcpHeaderType::Dtls => "header-dtls",
            MkcpHeaderType::Wireguard => "header-wireguard",
            MkcpHeaderType::Dns => "header-dns",
            MkcpHeaderType::None => unreachable!(),
        };
        entries.push(json!({ "type": header_mask }));
    }
    entries
}

fn compile_explicit_fallback(fb: &InboundFallback) -> Value {
    let mut obj = Map::new();
    if let Some(name) = fb.name.as_deref().filter(|v| !v.is_empty()) {
        obj.insert("name".into(), json!(name));
    }
    if let Some(alpn) = fb.alpn.as_deref().filter(|v| !v.is_empty()) {
        obj.insert("alpn".into(), json!(alpn));
    }
    if let Some(path) = fb.path.as_deref().filter(|v| !v.is_empty()) {
        obj.insert("path".into(), json!(path));
    }
    if let Ok(port) = fb.dest.trim().parse::<u16>() {
        obj.insert("dest".into(), json!(port));
    } else {
        obj.insert("dest".into(), json!(fb.dest));
    }
    if let Some(xver) = fb.xver {
        obj.insert("xver".into(), json!(xver));
    }
    Value::Object(obj)
}

fn compile_xmux(xmux: &XmuxSettings) -> Option<Value> {
    let mut obj = Map::new();
    if let Some(v) = xmux.max_concurrency.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("maxConcurrency".into(), json!(v));
    }
    if let Some(v) = xmux.max_connections.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("maxConnections".into(), json!(v));
    }
    if let Some(v) = xmux.c_max_reuse_times.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("cMaxReuseTimes".into(), json!(v));
    }
    if let Some(v) = xmux
        .h_max_request_times
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        obj.insert("hMaxRequestTimes".into(), json!(v));
    }
    if let Some(v) = xmux
        .h_max_reusable_secs
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        obj.insert("hMaxReusableSecs".into(), json!(v));
    }
    if let Some(v) = xmux.h_keep_alive_period {
        obj.insert("hKeepAlivePeriod".into(), json!(v));
    }
    (!obj.is_empty()).then_some(Value::Object(obj))
}

fn compile_sockopt(so: &SockoptSettings) -> Option<Value> {
    let mut obj = Map::new();
    if let Some(v) = so.mark {
        obj.insert("mark".into(), json!(v));
    }
    if let Some(v) = so.tcp_fast_open {
        obj.insert("tcpFastOpen".into(), json!(v));
    }
    if let Some(v) = so.tproxy.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("tproxy".into(), json!(v));
    }
    if let Some(v) = so.accept_proxy_protocol {
        obj.insert("acceptProxyProtocol".into(), json!(v));
    }
    if let Some(v) = so.domain_strategy.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("domainStrategy".into(), json!(v));
    }
    if let Some(v) = so.dialer_proxy.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("dialerProxy".into(), json!(v));
    }
    if let Some(v) = so.tcp_keep_alive_interval {
        obj.insert("tcpKeepAliveInterval".into(), json!(v));
    }
    if let Some(v) = so.tcp_keep_alive_idle {
        obj.insert("tcpKeepAliveIdle".into(), json!(v));
    }
    if let Some(v) = so.tcp_congestion.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("tcpcongestion".into(), json!(v));
    }
    if let Some(v) = so.tcp_window_clamp {
        obj.insert("tcpWindowClamp".into(), json!(v));
    }
    if let Some(v) = so.tcp_max_seg {
        obj.insert("tcpMaxSeg".into(), json!(v));
    }
    if let Some(v) = so.tcp_user_timeout {
        obj.insert("tcpUserTimeout".into(), json!(v));
    }
    if let Some(v) = so.tcp_mptcp {
        obj.insert("tcpMptcp".into(), json!(v));
    }
    if let Some(v) = so.v6only {
        obj.insert("v6only".into(), json!(v));
    }
    if let Some(v) = so.penetrate {
        obj.insert("penetrate".into(), json!(v));
    }
    if let Some(v) = so.interface.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("interface".into(), json!(v));
    }
    if !so.trusted_x_forwarded_for.is_empty() {
        obj.insert(
            "trustedXForwardedFor".into(),
            json!(so.trusted_x_forwarded_for),
        );
    }
    (!obj.is_empty()).then_some(Value::Object(obj))
}

fn compile_reality_limit_fallback(lim: &RealityLimitFallback) -> Option<Value> {
    let mut obj = Map::new();
    if let Some(v) = lim.after_bytes {
        obj.insert("afterBytes".into(), json!(v));
    }
    if let Some(v) = lim.bytes_per_sec {
        obj.insert("bytesPerSec".into(), json!(v));
    }
    if let Some(v) = lim.burst_bytes_per_sec {
        obj.insert("burstBytesPerSec".into(), json!(v));
    }
    (!obj.is_empty()).then_some(Value::Object(obj))
}

fn push_finalmask_udp(stream: &mut Value, entry: Value) {
    if !stream["finalmask"].is_object() {
        stream["finalmask"] = json!({});
    }
    if !stream["finalmask"]["udp"].is_array() {
        stream["finalmask"]["udp"] = json!([]);
    }
    if let Some(arr) = stream["finalmask"]["udp"].as_array_mut() {
        arr.push(entry);
    }
}

/// Resolve the Unix domain socket path for a `Listener::SharedHttps` inbound.
pub fn effective_uds_socket(id_simple: &str, ib: &Inbound) -> String {
    ib.uds_socket
        .clone()
        .unwrap_or_else(|| format!("/tmp/nodectl-ib-{id_simple}.sock"))
}

fn is_external_runtime_protocol(protocol: Protocol) -> bool {
    matches!(
        protocol,
        Protocol::Tuic | Protocol::Mtproto | Protocol::Masque | Protocol::Amneziawg
    )
}

fn xray_protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality => "vless",
        Protocol::Vmess => "vmess",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks | Protocol::Shadowsocks2022 => "shadowsocks",
        Protocol::Http => "http",
        Protocol::Mixed => "mixed",
        Protocol::Hysteria2 => "hysteria",
        Protocol::Wireguard => "wireguard",
        Protocol::Tunnel => "dokodemo-door",
        Protocol::Tun => "tun",
        _ => "vless",
    }
}

fn xray_network_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Raw => "raw",
        Transport::Xhttp => "xhttp",
        Transport::Ws => "ws",
        Transport::Grpc => "grpc",
        Transport::Httpupgrade => "httpupgrade",
        Transport::Mkcp => "kcp",
        Transport::Hysteria => "hysteria",
        Transport::Wireguard => "wireguard",
        Transport::Tunnel => "tunnel",
        Transport::Tun => "tun",
        _ => "raw",
    }
}

/// Compile every enabled Xray-managed inbound from the effective unified catalogue (`v7+`)
/// evaluated at the current system timestamp.
pub fn compile_xray_inbounds(
    c: &Config,
    s: &Secrets,
    stats_enabled: bool,
) -> Result<Vec<Value>, DomainError> {
    compile_xray_inbounds_at(c, s, stats_enabled, now_unix_secs())
}

/// Compile every enabled Xray-managed inbound from the effective unified catalogue (`v7+`)
/// evaluated at an explicit Unix timestamp `now_unix` for deterministic expiration handling.
pub fn compile_xray_inbounds_at(
    c: &Config,
    s: &Secrets,
    stats_enabled: bool,
    now_unix: u64,
) -> Result<Vec<Value>, DomainError> {
    let effective = adapt_legacy_v1_to_catalogue(c);
    let mut out = Vec::new();

    // Pre-collect enabled `Listener::Fallback` child inbounds grouped by their `fallback_parent`.
    let mut child_fallbacks_by_parent: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (child_id, child_ib) in &effective.inbounds {
        if !child_ib.is_effective_enabled(now_unix)
            || is_external_runtime_protocol(child_ib.protocol)
        {
            continue;
        }
        let Some(stack) = child_ib.checked_stack() else {
            continue;
        };
        if stack.listener == Listener::Fallback
            && let Some(parent_id) = child_ib.fallback_parent
        {
            let child_simple = child_id.simple().to_string();
            let mut fb = json!({
                "dest": fallback_uds_socket(&child_simple),
                "xver": child_ib.xver.unwrap_or(1)
            });
            if !child_ib.path.is_empty() {
                fb["path"] = json!(child_ib.path);
            }
            child_fallbacks_by_parent
                .entry(parent_id.to_string())
                .or_default()
                .push(fb);
        }
    }

    for (id, ib) in &effective.inbounds {
        if !ib.is_effective_enabled(now_unix) || is_external_runtime_protocol(ib.protocol) {
            continue;
        }
        let Some(stack) = ib.checked_stack() else {
            continue;
        };

        let id_simple = id.simple().to_string();
        let tag = ib
            .tag
            .clone()
            .unwrap_or_else(|| format!("managed-{id_simple}"));
        let ps = ib.protocol_settings.as_ref();
        let ts = ib.transport_settings.as_ref();
        let ss = ib.security_settings.as_ref();

        let settings = match ib.protocol {
            Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality => {
                let uuid = resolve_inbound_client_uuid(s, *id);
                let mut client = json!({ "id": uuid });
                if stats_enabled {
                    client["email"] = json!(format!("node-default:{tag}"));
                    client["level"] = json!(0);
                }
                let vless_pair = if ib.vless_encryption.unwrap_or(false) {
                    resolve_inbound_vless_pair(s, *id)
                } else {
                    None
                };
                let decryption = vless_pair
                    .as_ref()
                    .map(|p| p.decryption.as_str())
                    .unwrap_or("none");
                let supports_vision = stack.transport == Transport::Raw
                    && matches!(stack.security, Security::Tls | Security::Reality);
                if supports_vision && (vless_pair.is_some() || ib.flow == Some(VlessFlow::Vision)) {
                    client["flow"] = json!("xtls-rprx-vision");
                }
                let mut st = json!({
                    "clients": [client],
                    "decryption": decryption
                });
                if let Some(seed) = ps.and_then(|p| p.testseed) {
                    st["testseed"] = json!(seed);
                }
                if !ib.vless_encryption.unwrap_or(false) {
                    let mut fbs: Vec<Value> = ps
                        .map(|p| p.fallbacks.iter().map(compile_explicit_fallback).collect())
                        .unwrap_or_default();
                    if let Some(children) = child_fallbacks_by_parent.get(&id.to_string()) {
                        fbs.extend(children.iter().cloned());
                    }
                    if !fbs.is_empty() {
                        st["fallbacks"] = Value::Array(fbs);
                    }
                }
                st
            }
            Protocol::Vmess => {
                let mut client = json!({ "id": resolve_inbound_client_uuid(s, *id) });
                if stats_enabled {
                    client["email"] = json!(format!("node-default:{tag}"));
                    client["level"] = json!(0);
                }
                let mut st = json!({ "clients": [client] });
                if let Some(level) = ps.and_then(|p| p.default_level) {
                    st["default"] = json!({ "level": level });
                }
                st
            }
            Protocol::Trojan => {
                let mut client = json!({ "password": resolve_inbound_password(s, *id) });
                if stats_enabled {
                    client["email"] = json!(format!("node-default:{tag}"));
                    client["level"] = json!(0);
                }
                let mut st = json!({ "clients": [client] });
                let mut fbs: Vec<Value> = ps
                    .map(|p| p.fallbacks.iter().map(compile_explicit_fallback).collect())
                    .unwrap_or_default();
                if let Some(children) = child_fallbacks_by_parent.get(&id.to_string()) {
                    fbs.extend(children.iter().cloned());
                }
                if !fbs.is_empty() {
                    st["fallbacks"] = Value::Array(fbs);
                }
                st
            }
            Protocol::Shadowsocks => {
                let method = ps
                    .and_then(|p| p.ss_method.as_deref())
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| resolve_inbound_ss_method(s, *id, ib.protocol));
                let network = match ps.and_then(|p| p.ss_network) {
                    Some(TunnelNetwork::Tcp) => "tcp",
                    Some(TunnelNetwork::Udp) => "udp",
                    Some(TunnelNetwork::Both) | None => "tcp,udp",
                };
                json!({
                    "method": method,
                    "password": resolve_inbound_password(s, *id),
                    "network": network
                })
            }
            Protocol::Shadowsocks2022 => {
                let method = ps
                    .and_then(|p| p.ss_method.as_deref())
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| resolve_inbound_ss_method(s, *id, ib.protocol));
                let network = match ps.and_then(|p| p.ss_network) {
                    Some(TunnelNetwork::Tcp) => "tcp",
                    Some(TunnelNetwork::Udp) => "udp",
                    Some(TunnelNetwork::Both) | None => "tcp,udp",
                };
                json!({
                    "method": method,
                    "password": resolve_inbound_ss2022_key(s, *id),
                    "network": network
                })
            }
            Protocol::Hysteria2 => json!({ "version": 2 }),
            Protocol::Http => {
                let accounts: Vec<Value> =
                    if let Some(accts) = ps.filter(|p| !p.accounts.is_empty()) {
                        accts
                            .accounts
                            .iter()
                            .map(|a| json!({ "user": a.user, "pass": a.pass }))
                            .collect()
                    } else {
                        vec![json!({
                            "user": "nodectl",
                            "pass": resolve_inbound_password(s, *id)
                        })]
                    };
                let mut st = json!({ "accounts": accounts });
                if let Some(transparent) = ps.and_then(|p| p.http_allow_transparent) {
                    st["allowTransparent"] = json!(transparent);
                }
                if let Some(level) = ps.and_then(|p| p.user_level) {
                    st["userLevel"] = json!(level);
                }
                st
            }
            Protocol::Mixed => {
                let mut st = Map::new();
                match ps.and_then(|p| p.mixed_auth) {
                    Some(MixedAuth::Noauth) => {
                        st.insert("auth".into(), json!("noauth"));
                    }
                    Some(MixedAuth::Password) => {
                        st.insert("auth".into(), json!("password"));
                        let accounts: Vec<Value> =
                            if let Some(accts) = ps.filter(|p| !p.accounts.is_empty()) {
                                accts
                                    .accounts
                                    .iter()
                                    .map(|a| json!({ "user": a.user, "pass": a.pass }))
                                    .collect()
                            } else {
                                vec![json!({
                                    "user": "nodectl",
                                    "pass": resolve_inbound_password(s, *id)
                                })]
                            };
                        st.insert("accounts".into(), Value::Array(accounts));
                    }
                    None => {
                        let accounts: Vec<Value> =
                            if let Some(accts) = ps.filter(|p| !p.accounts.is_empty()) {
                                accts
                                    .accounts
                                    .iter()
                                    .map(|a| json!({ "user": a.user, "pass": a.pass }))
                                    .collect()
                            } else {
                                vec![json!({
                                    "user": "nodectl",
                                    "pass": resolve_inbound_password(s, *id)
                                })]
                            };
                        st.insert("accounts".into(), Value::Array(accounts));
                    }
                }
                if let Some(udp) = ps.and_then(|p| p.mixed_udp) {
                    st.insert("udp".into(), json!(udp));
                }
                if let Some(ip) = ps
                    .and_then(|p| p.mixed_ip.as_deref())
                    .filter(|v| !v.is_empty())
                {
                    st.insert("ip".into(), json!(ip));
                }
                if let Some(level) = ps.and_then(|p| p.user_level) {
                    st.insert("userLevel".into(), json!(level));
                }
                Value::Object(st)
            }
            Protocol::Wireguard => {
                let mut peers: Vec<Value> = ps
                    .map(|p| {
                        p.wg_peers
                            .iter()
                            .map(|peer| {
                                let mut obj = json!({ "publicKey": peer.public_key });
                                if let Some(psk) =
                                    peer.pre_shared_key.as_deref().filter(|v| !v.is_empty())
                                {
                                    obj["preSharedKey"] = json!(psk);
                                }
                                if let Some(ep) = peer.endpoint.as_deref().filter(|v| !v.is_empty())
                                {
                                    obj["endpoint"] = json!(ep);
                                }
                                if let Some(ka) = peer.keep_alive {
                                    obj["keepAlive"] = json!(ka);
                                }
                                if !peer.allowed_ips.is_empty() {
                                    obj["allowedIPs"] = json!(peer.allowed_ips);
                                }
                                if let Some(email) = peer.email.as_deref().filter(|v| !v.is_empty())
                                {
                                    obj["email"] = json!(email);
                                }
                                obj
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if peers.is_empty() {
                    let (_, client_pub) =
                        crate::engine::derive_wg_client_keypair(s, &id.to_string())?;
                    let client_addrs = crate::engine::derive_wg_client_addresses(
                        ps.map(|p| p.wg_addresses.as_slice()).unwrap_or(&[]),
                    );
                    peers.push(json!({
                        "publicKey": client_pub,
                        "allowedIPs": client_addrs
                    }));
                }
                let mut st = json!({
                    "secretKey": resolve_inbound_wg_private_key(s, *id),
                    "peers": peers
                });
                if let Some(p) = ps {
                    if let Some(mtu) = p.wg_mtu {
                        st["mtu"] = json!(mtu);
                    }
                    if !p.wg_addresses.is_empty() {
                        st["address"] = json!(p.wg_addresses);
                    }
                    if let Some(reserved) = p.wg_reserved {
                        st["reserved"] = json!(reserved);
                    }
                    if let Some(no_ktun) = p.wg_no_kernel_tun {
                        st["noKernelTun"] = json!(no_ktun);
                    }
                }
                st
            }
            Protocol::Tunnel => {
                let mut st = if let Some(t) = &ib.tunnel {
                    let net = match t.network {
                        TunnelNetwork::Tcp => "tcp",
                        TunnelNetwork::Udp => "udp",
                        TunnelNetwork::Both => "tcp,udp",
                    };
                    json!({
                        "address": t.target.to_string(),
                        "port": t.target_port,
                        "network": net
                    })
                } else {
                    json!({})
                };
                if let Some(p) = ps {
                    if let Some(fr) = p.tunnel_follow_redirect {
                        st["followRedirect"] = json!(fr);
                    }
                    if !p.tunnel_port_map.is_empty() {
                        st["portMap"] = json!(p.tunnel_port_map);
                    }
                    if let Some(level) = p.user_level {
                        st["userLevel"] = json!(level);
                    }
                }
                st
            }
            Protocol::Tun => {
                let mtu = ps.and_then(|p| p.tun_mtu).unwrap_or(1500);
                let mut st = json!({
                    "name": Tun::device(*id),
                    "MTU": mtu
                });
                if let Some(p) = ps {
                    if !p.tun_dns.is_empty() {
                        st["dns"] = json!(p.tun_dns);
                    }
                    if let Some(level) = p.user_level {
                        st["userLevel"] = json!(level);
                    }
                    if !p.tun_auto_system_routing.is_empty() {
                        st["autoSystemRouting"] = json!(p.tun_auto_system_routing);
                    }
                    if let Some(iface) = p
                        .tun_auto_outbounds_interface
                        .as_deref()
                        .filter(|v| !v.is_empty())
                    {
                        st["autoOutboundsInterface"] = json!(iface);
                    }
                }
                st
            }
            _ => json!({}),
        };

        let mut stream = json!({ "network": xray_network_name(stack.transport) });
        match stack.transport {
            Transport::Raw => {
                if let Some(ts) = ts {
                    let mut raw_obj = Map::new();
                    if let Some(app) = ts.accept_proxy_protocol {
                        raw_obj.insert("acceptProxyProtocol".into(), json!(app));
                    }
                    if let Some(hdr) = ts.raw_http_header.as_ref().filter(|h| h.enabled) {
                        let mut hdr_obj = Map::new();
                        hdr_obj.insert("type".into(), json!("http"));
                        let mut req_obj = Map::new();
                        if let Some(v) = hdr.version.as_deref().filter(|s| !s.is_empty()) {
                            req_obj.insert("version".into(), json!(v));
                        }
                        if let Some(m) = hdr.method.as_deref().filter(|s| !s.is_empty()) {
                            req_obj.insert("method".into(), json!(m));
                        }
                        if !hdr.paths.is_empty() {
                            req_obj.insert("path".into(), json!(hdr.paths));
                        }
                        if !hdr.headers.is_empty() {
                            req_obj.insert("headers".into(), json!(hdr.headers));
                        }
                        if !req_obj.is_empty() {
                            hdr_obj.insert("request".into(), Value::Object(req_obj));
                        }
                        let mut resp_obj = Map::new();
                        if let Some(v) = hdr.response_version.as_deref().filter(|s| !s.is_empty()) {
                            resp_obj.insert("version".into(), json!(v));
                        }
                        if let Some(s) = hdr.response_status.as_deref().filter(|s| !s.is_empty()) {
                            resp_obj.insert("status".into(), json!(s));
                        }
                        if let Some(r) = hdr.response_reason.as_deref().filter(|s| !s.is_empty()) {
                            resp_obj.insert("reason".into(), json!(r));
                        }
                        if !hdr.response_headers.is_empty() {
                            resp_obj.insert("headers".into(), json!(hdr.response_headers));
                        }
                        if !resp_obj.is_empty() {
                            hdr_obj.insert("response".into(), Value::Object(resp_obj));
                        }
                        raw_obj.insert("header".into(), Value::Object(hdr_obj));
                    }
                    if !raw_obj.is_empty() {
                        stream["rawSettings"] = Value::Object(raw_obj);
                    }
                }
            }
            Transport::Xhttp => {
                let mode = ib.xhttp_mode.unwrap_or(XhttpMode::StreamOne).as_str();
                let mut xhttp_obj = json!({
                    "path": ib.path,
                    "mode": mode
                });
                if let Some(ts) = ts {
                    if let Some(h) = ts.host.as_deref().filter(|s| !s.is_empty()) {
                        xhttp_obj["host"] = json!(h);
                    }
                    if !ts.headers.is_empty() {
                        xhttp_obj["headers"] = json!(ts.headers);
                    }
                    if let Some(v) = ts.x_padding_bytes.as_deref().filter(|s| !s.is_empty()) {
                        xhttp_obj["xPaddingBytes"] = json!(v);
                    }
                    if let Some(v) = ts.no_grpc_header {
                        xhttp_obj["noGRPCHeader"] = json!(v);
                    }
                    if let Some(v) = ts.no_sse_header {
                        xhttp_obj["noSSEHeader"] = json!(v);
                    }
                    if let Some(v) = ts
                        .sc_max_each_post_bytes
                        .as_deref()
                        .filter(|s| !s.is_empty())
                    {
                        xhttp_obj["scMaxEachPostBytes"] = json!(v);
                    }
                    if let Some(v) = ts
                        .sc_min_posts_interval_ms
                        .as_deref()
                        .filter(|s| !s.is_empty())
                    {
                        xhttp_obj["scMinPostsIntervalMs"] = json!(v);
                    }
                    if let Some(v) = ts.sc_max_buffered_posts {
                        xhttp_obj["scMaxBufferedPosts"] = json!(v);
                    }
                    if let Some(v) = ts
                        .sc_stream_up_server_secs
                        .as_deref()
                        .filter(|s| !s.is_empty())
                    {
                        xhttp_obj["scStreamUpServerSecs"] = json!(v);
                    }
                    if let Some(v) = ts.server_max_header_bytes {
                        xhttp_obj["serverMaxHeaderBytes"] = json!(v);
                    }
                    if let Some(xmux) = ts.xmux.as_ref().and_then(compile_xmux) {
                        xhttp_obj["xmux"] = xmux;
                    }
                }
                stream["xhttpSettings"] = xhttp_obj;
            }
            Transport::Ws => {
                let mut ws_obj = json!({ "path": ib.path });
                if let Some(ts) = ts {
                    if let Some(h) = ts.host.as_deref().filter(|s| !s.is_empty()) {
                        ws_obj["host"] = json!(h);
                    }
                    if !ts.headers.is_empty() {
                        ws_obj["headers"] = json!(ts.headers);
                    }
                    if let Some(hb) = ts.ws_heartbeat_period {
                        ws_obj["heartbeatPeriod"] = json!(hb);
                    }
                    if let Some(app) = ts.accept_proxy_protocol {
                        ws_obj["acceptProxyProtocol"] = json!(app);
                    }
                }
                stream["wsSettings"] = ws_obj;
            }
            Transport::Grpc => {
                let svc_name = ts
                    .and_then(|t| t.grpc_service_name.as_deref())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| ib.path.trim_matches('/'));
                let mut grpc_obj = json!({
                    "serviceName": svc_name
                });
                if let Some(ts) = ts {
                    if let Some(a) = ts.grpc_authority.as_deref().filter(|s| !s.is_empty()) {
                        grpc_obj["authority"] = json!(a);
                    }
                    if let Some(mm) = ts.grpc_multi_mode {
                        grpc_obj["multiMode"] = json!(mm);
                    }
                    if let Some(idle) = ts.grpc_idle_timeout {
                        grpc_obj["idle_timeout"] = json!(idle);
                    }
                    if let Some(hc) = ts.grpc_health_check_timeout {
                        grpc_obj["health_check_timeout"] = json!(hc);
                    }
                    if let Some(pws) = ts.grpc_permit_without_stream {
                        grpc_obj["permit_without_stream"] = json!(pws);
                    }
                    if let Some(iws) = ts.grpc_initial_windows_size {
                        grpc_obj["initial_windows_size"] = json!(iws);
                    }
                }
                stream["grpcSettings"] = grpc_obj;
            }
            Transport::Httpupgrade => {
                let mut hu_obj = json!({ "path": ib.path });
                if let Some(ts) = ts {
                    if let Some(h) = ts.host.as_deref().filter(|s| !s.is_empty()) {
                        hu_obj["host"] = json!(h);
                    }
                    if !ts.headers.is_empty() {
                        hu_obj["headers"] = json!(ts.headers);
                    }
                    if let Some(app) = ts.accept_proxy_protocol {
                        hu_obj["acceptProxyProtocol"] = json!(app);
                    }
                }
                stream["httpupgradeSettings"] = hu_obj;
            }
            Transport::Mkcp => {
                let mut kcp_obj = Map::new();
                if let Some(ts) = ts {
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
                    for entry in
                        mkcp_finalmask_udp_entries(ts.kcp_header_type, ts.kcp_seed.as_deref())
                    {
                        push_finalmask_udp(&mut stream, entry);
                    }
                }
                stream["kcpSettings"] = Value::Object(kcp_obj);
            }
            Transport::Hysteria => {
                let mut hy_obj = json!({
                    "version": 2,
                    "auth": resolve_inbound_password(s, *id)
                });
                if let Some(p) = ps {
                    if let Some(idle) = p.hy2_udp_idle_timeout_secs {
                        hy_obj["udpIdleTimeout"] = json!(idle);
                    }
                    if let Some(masq) = p
                        .hy2_masquerade
                        .as_ref()
                        .filter(|m| m.kind != HysteriaMasqueradeKind::None)
                    {
                        let kind_str = match masq.kind {
                            HysteriaMasqueradeKind::None => "none",
                            HysteriaMasqueradeKind::File => "file",
                            HysteriaMasqueradeKind::Proxy => "proxy",
                            HysteriaMasqueradeKind::String => "string",
                        };
                        let mut m_obj = json!({ "type": kind_str });
                        if let Some(dir) = masq.dir.as_deref().filter(|v| !v.is_empty()) {
                            m_obj["dir"] = json!(dir);
                        }
                        if let Some(url) = masq.url.as_deref().filter(|v| !v.is_empty()) {
                            m_obj["url"] = json!(url);
                        }
                        if let Some(rw) = masq.rewrite_host {
                            m_obj["rewriteHost"] = json!(rw);
                        }
                        if let Some(sc) = masq.status_code {
                            m_obj["statusCode"] = json!(sc);
                        }
                        if !masq.headers.is_empty() {
                            m_obj["headers"] = json!(masq.headers);
                        }
                        if let Some(content) = masq.content.as_deref().filter(|v| !v.is_empty()) {
                            m_obj["content"] = json!(content);
                        }
                        hy_obj["masquerade"] = m_obj;
                    }
                    if p.hy2_congestion.is_some()
                        || p.hy2_brutal_up_mbps.is_some()
                        || p.hy2_brutal_down_mbps.is_some()
                    {
                        let mut qp = Map::new();
                        if let Some(cc) = p.hy2_congestion {
                            let cc_str = match cc {
                                HysteriaCongestion::Bbr => "bbr",
                                HysteriaCongestion::Brutal => "brutal",
                                HysteriaCongestion::ForceBrutal => "force-brutal",
                                HysteriaCongestion::Reno => "reno",
                            };
                            qp.insert("congestion".into(), json!(cc_str));
                        }
                        if let Some(up) = p.hy2_brutal_up_mbps {
                            qp.insert("brutalUp".into(), json!(format!("{up} mbps")));
                        }
                        if let Some(down) = p.hy2_brutal_down_mbps {
                            qp.insert("brutalDown".into(), json!(format!("{down} mbps")));
                        }
                        if !stream["finalmask"].is_object() {
                            stream["finalmask"] = json!({});
                        }
                        stream["finalmask"]["quicParams"] = Value::Object(qp);
                    }
                    if let Some(pw) = p
                        .hy2_salamander_password
                        .as_deref()
                        .filter(|v| !v.is_empty())
                    {
                        push_finalmask_udp(
                            &mut stream,
                            json!({
                                "type": "salamander",
                                "settings": { "password": pw }
                            }),
                        );
                    }
                }
                stream["hysteriaSettings"] = hy_obj;
            }
            _ => {}
        }

        if stack.owns_tls() {
            let cert_file = ss
                .and_then(|sec| sec.tls_cert_file.as_deref())
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}/fullchain.pem", c.tls.domain_cert_dir));
            let key_file = ss
                .and_then(|sec| sec.tls_key_file.as_deref())
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}/privkey.pem", c.tls.domain_cert_dir));
            let mut cert_obj = json!({
                "certificateFile": cert_file,
                "keyFile": key_file
            });
            if let Some(ocsp) = ss.and_then(|sec| sec.tls_ocsp_stapling) {
                cert_obj["ocspStapling"] = json!(ocsp);
            }
            let min_version = ss
                .and_then(|sec| sec.tls_min_version.as_deref())
                .filter(|v| !v.is_empty())
                .unwrap_or("1.3");
            let mut tls_obj = json!({
                "minVersion": min_version,
                "certificates": [cert_obj]
            });
            if let Some(sec) = ss {
                if let Some(v) = sec.tls_max_version.as_deref().filter(|s| !s.is_empty()) {
                    tls_obj["maxVersion"] = json!(v);
                }
                if let Some(v) = sec.tls_server_name.as_deref().filter(|s| !s.is_empty()) {
                    tls_obj["serverName"] = json!(v);
                }
                if !sec.tls_alpn.is_empty() {
                    tls_obj["alpn"] = json!(sec.tls_alpn);
                }
                if let Some(v) = sec.tls_cipher_suites.as_deref().filter(|s| !s.is_empty()) {
                    tls_obj["cipherSuites"] = json!(v);
                }
                if !sec.tls_curve_preferences.is_empty() {
                    tls_obj["curvePreferences"] = json!(sec.tls_curve_preferences);
                }
                if let Some(v) = sec.tls_reject_unknown_sni {
                    tls_obj["rejectUnknownSni"] = json!(v);
                }
                if let Some(v) = sec.tls_enable_session_resumption {
                    tls_obj["enableSessionResumption"] = json!(v);
                }
            }
            if let Some(v) = resolve_inbound_ech_server_keys(s, *id) {
                tls_obj["echServerKeys"] = json!(v);
            }
            stream["security"] = json!("tls");
            stream["tlsSettings"] = tls_obj;
        } else if stack.security == Security::Reality {
            let (priv_key, short_id) = resolve_inbound_reality_keys(s, *id);
            let target = ib
                .reality_target
                .clone()
                .unwrap_or_else(|| format!("127.0.0.1:{}", c.ports.https));
            let xver = ib.xver.unwrap_or(0);
            let server_names = ib.reality_server_names.clone().unwrap_or_else(|| c.sans());
            let show = ss.and_then(|sec| sec.reality_show).unwrap_or(false);
            let min_client_ver = ss
                .and_then(|sec| sec.reality_min_client_ver.as_deref())
                .unwrap_or("");
            let mut real_obj = json!({
                "show": show,
                "target": target,
                "xver": xver,
                "serverNames": server_names,
                "privateKey": priv_key,
                "shortIds": [short_id],
                "minClientVer": min_client_ver
            });
            if let Some(sec) = ss {
                if let Some(v) = sec
                    .reality_max_client_ver
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    real_obj["maxClientVer"] = json!(v);
                }
                if let Some(v) = sec.reality_max_time_diff {
                    real_obj["maxTimeDiff"] = json!(v);
                }
                if let Some(v) = sec.reality_spider_x.as_deref().filter(|s| !s.is_empty()) {
                    real_obj["spiderX"] = json!(v);
                }
                if let Some(up) = sec
                    .reality_limit_fallback_upload
                    .as_ref()
                    .and_then(compile_reality_limit_fallback)
                {
                    real_obj["limitFallbackUpload"] = up;
                }
                if let Some(down) = sec
                    .reality_limit_fallback_download
                    .as_ref()
                    .and_then(compile_reality_limit_fallback)
                {
                    real_obj["limitFallbackDownload"] = down;
                }
            }
            if let Some(seed) = resolve_inbound_mldsa65_seed(s, *id) {
                real_obj["mldsa65Seed"] = json!(seed);
            }
            stream["security"] = json!("reality");
            stream["realitySettings"] = real_obj;
        } else {
            stream["security"] = json!("none");
        }

        let compiled_sockopt = ts
            .and_then(|t| t.sockopt.as_ref())
            .and_then(compile_sockopt);
        let is_non_stream = matches!(
            ib.protocol,
            Protocol::Wireguard | Protocol::Tunnel | Protocol::Tun
        );

        let mut node = json!({
            "tag": tag,
            "protocol": xray_protocol_name(ib.protocol),
            "settings": settings
        });

        if is_non_stream {
            if let Some(so_val) = compiled_sockopt {
                node["streamSettings"] = json!({
                    "network": "raw",
                    "security": "none",
                    "sockopt": so_val
                });
            }
        } else {
            if let Some(so_val) = compiled_sockopt {
                stream["sockopt"] = so_val;
            }
            if let Some(extra_raw) = &ib.stream_extra
                && let Ok(Value::Object(extra_map)) = serde_json::from_str::<Value>(extra_raw)
                && let Some(stream_obj) = stream.as_object_mut()
            {
                for (k, v) in extra_map {
                    if k != "network" && k != "security" {
                        stream_obj.insert(k, v);
                    }
                }
            }
            node["streamSettings"] = stream;
        }

        let dedicated_uds = stack.listener == Listener::Dedicated
            && ib.port == 0
            && ib.uds_socket.as_deref().is_some_and(|s| !s.is_empty());

        match stack.listener {
            Listener::SharedHttps => {
                let sock = effective_uds_socket(&id_simple, ib);
                node["listen"] = json!(format!("{sock},0660"));
            }
            Listener::Dedicated => {
                if dedicated_uds {
                    let sock = ib.uds_socket.as_deref().unwrap_or_default();
                    node["listen"] = json!(format!("{sock},0660"));
                } else {
                    let listen_addr = if let Some(explicit) = ib.listen.as_deref() {
                        explicit.to_owned()
                    } else if ib.protocol == Protocol::Tunnel
                        && let Some(t) = &ib.tunnel
                    {
                        t.listen.to_string()
                    } else {
                        "0.0.0.0".to_owned()
                    };
                    node["listen"] = json!(listen_addr);
                    node["port"] = json!(ib.port);
                }
            }
            Listener::Fallback => {
                let sock = fallback_uds_socket(&id_simple);
                node["listen"] = json!(format!("{sock},0660"));
            }
            Listener::Namespace => {}
        }

        if stats_enabled && ib.sniffing != Some(false) {
            let dest_override = ib
                .sniffing_override
                .clone()
                .unwrap_or_else(|| vec!["http".to_owned(), "tls".to_owned(), "quic".to_owned()]);
            let mut sniff = json!({
                "enabled": true,
                "destOverride": dest_override
            });
            if let Some(route_only) = ib.route_only {
                sniff["routeOnly"] = json!(route_only);
            }
            if let Some(meta_only) = ib.sniffing_metadata_only {
                sniff["metadataOnly"] = json!(meta_only);
            }
            if !ib.sniffing_domains_excluded.is_empty() {
                sniff["domainsExcluded"] = json!(ib.sniffing_domains_excluded);
            }
            if !ib.sniffing_ips_excluded.is_empty() {
                sniff["ipsExcluded"] = json!(ib.sniffing_ips_excluded);
            }
            node["sniffing"] = sniff;
        }

        let explicit_listen =
            ib.listen.is_some() || (ib.protocol == Protocol::Tunnel && ib.tunnel.is_some());
        let needs_v6_clone = stack.listener == Listener::Dedicated
            && !dedicated_uds
            && !explicit_listen
            && !c.node.ipv6.is_empty();

        if needs_v6_clone {
            let mut v6_node = node.clone();
            let v6_tag = format!("{tag}-ipv6");
            v6_node["tag"] = json!(v6_tag);
            v6_node["listen"] = json!("::");
            if let Some(stream_obj) = v6_node
                .get_mut("streamSettings")
                .and_then(Value::as_object_mut)
            {
                if let Some(sockopt) = stream_obj.get_mut("sockopt").and_then(Value::as_object_mut)
                {
                    sockopt.insert("v6only".to_owned(), json!(true));
                } else {
                    stream_obj.insert("sockopt".to_owned(), json!({ "v6only": true }));
                }
            } else {
                v6_node["streamSettings"] = json!({
                    "network": "raw",
                    "security": "none",
                    "sockopt": { "v6only": true }
                });
            }
            if stats_enabled
                && let Some(clients) = v6_node["settings"]["clients"].as_array_mut()
                && let Some(first) = clients.first_mut()
                && first.get("email").is_some()
            {
                first["email"] = json!(format!("node-default:{v6_tag}"));
            }
            out.push(node);
            out.push(v6_node);
        } else {
            out.push(node);
        }
    }

    Ok(out)
}

/// Compile hardened Nginx UDS `location` directives for every enabled `Listener::SharedHttps`
/// inbound in the effective unified catalogue (`v7+`).
pub fn compile_nginx_transports(c: &Config) -> Vec<String> {
    compile_nginx_transports_at(c, now_unix_secs())
}

/// Compile hardened Nginx UDS `location` directives at an explicit Unix timestamp `now_unix`.
pub fn compile_nginx_transports_at(c: &Config, now_unix: u64) -> Vec<String> {
    let effective = adapt_legacy_v1_to_catalogue(c);
    let mut blocks = Vec::new();

    for (id, ib) in &effective.inbounds {
        if !ib.is_effective_enabled(now_unix) || !ib.uses_nginx() {
            continue;
        }
        let Some(stack) = ib.checked_stack() else {
            continue;
        };
        let id_simple = id.simple().to_string();
        let sock = effective_uds_socket(&id_simple, ib);
        let block = match stack.transport {
            Transport::Xhttp => format!(
                "        location ^~ {} {{\n            client_max_body_size 0;\n            client_body_timeout 1h;\n            grpc_read_timeout 1h;\n            grpc_send_timeout 1h;\n            grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n            grpc_set_header X-Real-IP $remote_addr;\n            grpc_pass unix:{};\n        }}",
                ib.path, sock
            ),
            Transport::Ws | Transport::Httpupgrade => format!(
                "        location = {} {{\n            proxy_http_version 1.1;\n            proxy_set_header Upgrade $http_upgrade;\n            proxy_set_header Connection \"upgrade\";\n            proxy_set_header Host $host;\n            proxy_set_header X-Real-IP $remote_addr;\n            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n            proxy_set_header X-Forwarded-Proto $scheme;\n            proxy_read_timeout 1h;\n            proxy_send_timeout 1h;\n            proxy_buffering off;\n            proxy_request_buffering off;\n            proxy_pass http://unix:{}:;\n        }}",
                ib.path, sock
            ),
            Transport::Grpc => format!(
                "        location ^~ {} {{\n            client_max_body_size 0;\n            client_body_timeout 1h;\n            grpc_read_timeout 1h;\n            grpc_send_timeout 1h;\n            grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n            grpc_set_header X-Real-IP $remote_addr;\n            grpc_pass grpc://unix:{};\n        }}",
                ib.path, sock
            ),
            _ => continue,
        };
        blocks.push(block);
    }

    blocks
}

/// Compute effective `(tcp_ports, udp_ports, uds_sockets)` from the unified catalogue (`v7+`).
pub fn compile_effective_listeners_and_uds(c: &Config) -> (Vec<u16>, Vec<u16>, Vec<String>) {
    compile_effective_listeners_and_uds_at(c, now_unix_secs())
}

/// Compute effective `(tcp_ports, udp_ports, uds_sockets)` at an explicit Unix timestamp `now_unix`.
pub fn compile_effective_listeners_and_uds_at(
    c: &Config,
    now_unix: u64,
) -> (Vec<u16>, Vec<u16>, Vec<String>) {
    let effective = adapt_legacy_v1_to_catalogue(c);
    let mut tcp = BTreeSet::from([c.ports.http, c.ports.https]);
    let mut udp = BTreeSet::new();
    if c.tls.http3 {
        udp.insert(c.ports.https);
    }
    let mut uds = Vec::new();

    for (id, ib) in &effective.inbounds {
        if !ib.is_effective_enabled(now_unix) {
            continue;
        }
        let Some(stack) = ib.checked_stack() else {
            continue;
        };
        match stack.listener {
            Listener::SharedHttps => {
                let id_simple = id.simple().to_string();
                uds.push(effective_uds_socket(&id_simple, ib));
            }
            Listener::Dedicated => {
                if ib.port == 0
                    && let Some(sock) = ib.uds_socket.as_deref().filter(|s| !s.is_empty())
                {
                    uds.push(sock.to_owned());
                } else {
                    let (uses_tcp, uses_udp) = ib.uses_tcp_udp(stack);
                    if uses_tcp {
                        tcp.insert(ib.port);
                    }
                    if uses_udp {
                        udp.insert(ib.port);
                    }
                }
            }
            Listener::Fallback | Listener::Namespace => {}
        }
    }

    (tcp.into_iter().collect(), udp.into_iter().collect(), uds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        catalogue::{materialize_legacy_v1_into_catalogue, seed_inbound_uuid},
        config::{
            Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp, Website,
            Ws, Xhttp,
        },
    };
    use std::collections::BTreeMap;

    #[test]
    fn ipv6_dual_stack_clone_preserves_stream_extra_sockopt() {
        let mut cfg = Config {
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

        materialize_legacy_v1_into_catalogue(&mut cfg);
        let re_id = seed_inbound_uuid("reality");
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&re_id)
            .unwrap()
            .stream_extra =
            Some(r#"{"sockopt":{"tcpFastOpen":true,"tcpCongestion":"bbr"}}"#.into());

        let compiled = compile_xray_inbounds(&cfg, &secrets, true).unwrap();
        let v6 = compiled
            .iter()
            .find(|ib| ib["tag"] == "vless-reality-ipv6")
            .expect("v6 clone must be emitted");
        let sockopt = &v6["streamSettings"]["sockopt"];
        assert_eq!(sockopt["v6only"], true);
        assert_eq!(sockopt["tcpFastOpen"], true);
        assert_eq!(sockopt["tcpCongestion"], "bbr");
    }

    #[test]
    fn ss2022_inbound_and_host_outbound_use_configured_cipher_method() {
        use nodectl_contracts::{
            catalogue::{Host, HostSecurity, IpVersion},
            config::InboundSecret,
        };
        let mut cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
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
        materialize_legacy_v1_into_catalogue(&mut cfg);
        let ss_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd".parse().unwrap();
        cfg.management.as_mut().unwrap().inbounds.insert(
            ss_id,
            Inbound {
                remark: "ss2022-256".into(),
                protocol: Protocol::Shadowsocks2022,
                path: String::new(),
                port: 18388,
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
                tag: Some("ss2022-256".into()),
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
        let mut inbounds_sec = BTreeMap::new();
        inbounds_sec.insert(
            ss_id,
            InboundSecret {
                password: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                ss_method: Some("2022-blake3-aes-256-gcm".into()),
                ..Default::default()
            },
        );
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: inbounds_sec,
        };

        let compiled = compile_xray_inbounds(&cfg, &secrets, true).unwrap();
        let ss_ib = compiled
            .iter()
            .find(|ib| ib["tag"] == "ss2022-256")
            .expect("ss2022 inbound compiled");
        assert_eq!(ss_ib["settings"]["method"], "2022-blake3-aes-256-gcm");
        assert_eq!(
            ss_ib["settings"]["password"],
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );

        let host = Host {
            remark: "ss2022-edge".into(),
            description: String::new(),
            node: "local".into(),
            inbound: ss_id.to_string(),
            addresses: vec!["node.example.com".into()],
            port: 18388,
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
            formats: Default::default(),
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
        let outbound = crate::engine::render_host_outbound(
            &cfg,
            &secrets,
            &host,
            "node.example.com",
            "ss-out",
        )
        .unwrap();
        assert_eq!(outbound["settings"]["method"], "2022-blake3-aes-256-gcm");
    }

    fn base_test_cfg_and_secrets() -> (Config, Secrets) {
        let mut cfg = Config {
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
                    path: "/xhttp/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/ws".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/re/".into(),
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
        materialize_legacy_v1_into_catalogue(&mut cfg);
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

    fn blank_inbound(
        tag: &str,
        protocol: Protocol,
        transport: Transport,
        security: Security,
        listener: Listener,
        port: u16,
    ) -> Inbound {
        Inbound {
            remark: tag.into(),
            protocol,
            path: String::new(),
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
            tag: Some(tag.into()),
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
    fn expires_filtering_applies_to_xray_nginx_and_listeners() {
        let (mut cfg, secrets) = base_test_cfg_and_secrets();
        let ws_id = seed_inbound_uuid("ws");
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&ws_id)
            .unwrap()
            .expires = Some(1000);

        let before = compile_xray_inbounds_at(&cfg, &secrets, true, 999).unwrap();
        assert!(before.iter().any(|ib| ib["tag"] == "vless-ws"));
        let nginx_before = compile_nginx_transports_at(&cfg, 999);
        assert!(nginx_before.iter().any(|b| b.contains("/ws")));
        let (_, _, uds_before) = compile_effective_listeners_and_uds_at(&cfg, 999);
        assert!(uds_before.iter().any(|s| s.contains("vless-ws")));

        let at_exp = compile_xray_inbounds_at(&cfg, &secrets, true, 1000).unwrap();
        assert!(at_exp.iter().all(|ib| ib["tag"] != "vless-ws"));
        let nginx_after = compile_nginx_transports_at(&cfg, 1000);
        assert!(nginx_after.iter().all(|b| !b.contains("/ws")));
        let (_, _, uds_after) = compile_effective_listeners_and_uds_at(&cfg, 1000);
        assert!(uds_after.iter().all(|s| !s.contains("vless-ws")));
    }

    #[test]
    fn compiles_fallbacks_protocols_transports_security_sockopt_and_sniffing() {
        use nodectl_contracts::{
            catalogue::{
                HysteriaMasquerade, HysteriaUdphop, InboundProtocolSettings,
                InboundSecuritySettings, InboundTransportSettings, ProxyAccountCred,
                RawHttpHeaderObfs, Tunnel, WireguardPeer,
            },
            config::InboundSecret,
        };
        use std::net::IpAddr;

        let (mut cfg, mut secrets) = base_test_cfg_and_secrets();
        let m = cfg.management.as_mut().unwrap();

        // 1. VLESS parent with testseed, explicit fallback, TLS overrides, Raw HTTP header, sockopt, sniffing
        let vless_id = "11111111-1111-4111-8111-111111111111".parse().unwrap();
        let fb_child_id = "11111111-1111-4111-8111-111111111112".parse().unwrap();
        let mut vless_ib = blank_inbound(
            "vless-adv",
            Protocol::Vless,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10443,
        );
        vless_ib.sniffing_metadata_only = Some(true);
        vless_ib.sniffing_domains_excluded = vec!["internal.local".into()];
        vless_ib.sniffing_ips_excluded = vec!["10.0.0.0/8".into()];
        vless_ib.protocol_settings = Some(InboundProtocolSettings {
            testseed: Some([900, 500, 900, 256]),
            fallbacks: vec![InboundFallback {
                name: Some("web".into()),
                alpn: Some("http/1.1".into()),
                path: Some("/app".into()),
                dest: "8080".into(),
                xver: Some(2),
            }],
            ..Default::default()
        });
        vless_ib.transport_settings = Some(InboundTransportSettings {
            accept_proxy_protocol: Some(true),
            sockopt: Some(SockoptSettings {
                tcp_fast_open: Some(true),
                tcp_congestion: Some("bbr".into()),
                trusted_x_forwarded_for: vec!["127.0.0.1".into()],
                ..Default::default()
            }),
            raw_http_header: Some(RawHttpHeaderObfs {
                enabled: true,
                version: Some("1.1".into()),
                method: Some("GET".into()),
                paths: vec!["/".into()],
                headers: BTreeMap::from([("Host".into(), vec!["cdn.example.com".into()])]),
                response_version: Some("1.1".into()),
                response_status: Some("200".into()),
                response_reason: Some("OK".into()),
                response_headers: BTreeMap::new(),
            }),
            ..Default::default()
        });
        vless_ib.security_settings = Some(InboundSecuritySettings {
            tls_server_name: Some("custom.example.com".into()),
            tls_alpn: vec!["h2".into(), "http/1.1".into()],
            tls_min_version: Some("1.2".into()),
            tls_max_version: Some("1.3".into()),
            tls_reject_unknown_sni: Some(true),
            tls_enable_session_resumption: Some(true),
            tls_cert_file: Some("/etc/custom/cert.pem".into()),
            tls_key_file: Some("/etc/custom/key.pem".into()),
            tls_ocsp_stapling: Some(3600),
            ..Default::default()
        });
        m.inbounds.insert(vless_id, vless_ib);
        secrets.inbounds.insert(
            vless_id,
            InboundSecret {
                ech_server_keys: Some("ech-key-material".into()),
                ..Default::default()
            },
        );

        // Fallback child Trojan
        let mut fb_child = blank_inbound(
            "trojan-fb",
            Protocol::Trojan,
            Transport::Raw,
            Security::Tls,
            Listener::Fallback,
            0,
        );
        fb_child.fallback_parent = Some(vless_id);
        fb_child.path = "/tr".into();
        fb_child.xver = Some(1);
        m.inbounds.insert(fb_child_id, fb_child);

        // 2. WireGuard with explicit wg_private_key, mtu, addresses, reserved, noKernelTun, peers
        let wg_id = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let mut wg_ib = blank_inbound(
            "wg-adv",
            Protocol::Wireguard,
            Transport::Wireguard,
            Security::None,
            Listener::Dedicated,
            51820,
        );
        wg_ib.protocol_settings = Some(InboundProtocolSettings {
            wg_mtu: Some(1380),
            wg_addresses: vec!["10.66.0.1/24".into()],
            wg_reserved: Some([1, 2, 3]),
            wg_no_kernel_tun: Some(true),
            wg_peers: vec![WireguardPeer {
                public_key: "peerPubKey==".into(),
                pre_shared_key: Some("peerPsk==".into()),
                endpoint: Some("198.51.100.2:51820".into()),
                keep_alive: Some(25),
                allowed_ips: vec!["10.66.0.2/32".into()],
                email: Some("wg@example.com".into()),
            }],
            ..Default::default()
        });
        m.inbounds.insert(wg_id, wg_ib);
        secrets.inbounds.insert(
            wg_id,
            InboundSecret {
                wg_private_key: Some("c3VwZXJzZWNyZXR3Z3ByaXZhdGVrZXkzMmJ5dGVzISE=".into()),
                ..Default::default()
            },
        );

        // 3. Hysteria2 with masquerade, udphop, congestion, brutal, salamander
        let hy2_id = "33333333-3333-4333-8333-333333333333".parse().unwrap();
        let mut hy2_ib = blank_inbound(
            "hy2-adv",
            Protocol::Hysteria2,
            Transport::Hysteria,
            Security::Tls,
            Listener::Dedicated,
            10444,
        );
        hy2_ib.protocol_settings = Some(InboundProtocolSettings {
            hy2_udp_idle_timeout_secs: Some(60),
            hy2_masquerade: Some(HysteriaMasquerade {
                kind: HysteriaMasqueradeKind::Proxy,
                url: Some("https://example.org".into()),
                rewrite_host: Some(true),
                ..Default::default()
            }),
            hy2_udphop: Some(HysteriaUdphop {
                ports: "20000-25000".into(),
                interval: Some("30".into()),
            }),
            hy2_congestion: Some(HysteriaCongestion::Brutal),
            hy2_brutal_up_mbps: Some(100),
            hy2_brutal_down_mbps: Some(200),
            hy2_salamander_password: Some("salamander-pw".into()),
            ..Default::default()
        });
        m.inbounds.insert(hy2_id, hy2_ib);

        // 4. mKCP + VMess default_level + finalmask mkcp-legacy
        let kcp_id = "44444444-4444-4444-8444-444444444444".parse().unwrap();
        let mut kcp_ib = blank_inbound(
            "vmess-kcp",
            Protocol::Vmess,
            Transport::Mkcp,
            Security::None,
            Listener::Dedicated,
            10445,
        );
        kcp_ib.protocol_settings = Some(InboundProtocolSettings {
            default_level: Some(2),
            ..Default::default()
        });
        kcp_ib.transport_settings = Some(InboundTransportSettings {
            kcp_mtu: Some(1350),
            kcp_tti: Some(20),
            kcp_uplink_capacity: Some(12),
            kcp_downlink_capacity: Some(100),
            kcp_cwnd_multiplier: Some(4),
            kcp_max_sending_window: Some(2048),
            kcp_header_type: Some(MkcpHeaderType::WechatVideo),
            kcp_seed: Some("my-kcp-seed".into()),
            ..Default::default()
        });
        m.inbounds.insert(kcp_id, kcp_ib);

        // 5. HTTP, Mixed (noauth), Tunnel (explicit tunnel.listen), TUN, gRPC + REALITY + mldsa65Seed
        let http_id = "55555555-5555-4555-8555-555555555555".parse().unwrap();
        let mut http_ib = blank_inbound(
            "http-adv",
            Protocol::Http,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            18080,
        );
        http_ib.protocol_settings = Some(InboundProtocolSettings {
            accounts: vec![ProxyAccountCred {
                user: "alice".into(),
                pass: "secret".into(),
            }],
            http_allow_transparent: Some(true),
            user_level: Some(3),
            ..Default::default()
        });
        m.inbounds.insert(http_id, http_ib);

        let mixed_id = "66666666-6666-4666-8666-666666666666".parse().unwrap();
        let mut mixed_ib = blank_inbound(
            "mixed-noauth",
            Protocol::Mixed,
            Transport::Raw,
            Security::Tls,
            Listener::Dedicated,
            10808,
        );
        mixed_ib.protocol_settings = Some(InboundProtocolSettings {
            mixed_auth: Some(MixedAuth::Noauth),
            mixed_udp: Some(true),
            mixed_ip: Some("127.0.0.1".into()),
            user_level: Some(1),
            ..Default::default()
        });
        m.inbounds.insert(mixed_id, mixed_ib);

        let tunnel_id = "77777777-7777-4777-8777-777777777777".parse().unwrap();
        let mut tunnel_ib = blank_inbound(
            "tunnel-adv",
            Protocol::Tunnel,
            Transport::Tunnel,
            Security::None,
            Listener::Dedicated,
            19000,
        );
        tunnel_ib.tunnel = Some(Tunnel {
            listen: "127.0.0.2".parse::<IpAddr>().unwrap(),
            sources: BTreeSet::from(["10.0.0.0/8".into()]),
            target: "198.51.100.5".parse::<IpAddr>().unwrap(),
            target_port: 443,
            network: TunnelNetwork::Tcp,
        });
        tunnel_ib.protocol_settings = Some(InboundProtocolSettings {
            tunnel_follow_redirect: Some(true),
            tunnel_port_map: BTreeMap::from([("80".into(), "127.0.0.1:8080".into())]),
            user_level: Some(0),
            ..Default::default()
        });
        m.inbounds.insert(tunnel_id, tunnel_ib);

        let tun_id = "88888888-8888-4888-8888-888888888888".parse().unwrap();
        let mut tun_ib = blank_inbound(
            "tun-adv",
            Protocol::Tun,
            Transport::Tun,
            Security::None,
            Listener::Namespace,
            0,
        );
        tun_ib.protocol_settings = Some(InboundProtocolSettings {
            tun_mtu: Some(1400),
            tun_dns: vec!["1.1.1.1".into()],
            tun_auto_system_routing: vec!["0.0.0.0/0".into()],
            tun_auto_outbounds_interface: Some("eth0".into()),
            user_level: Some(0),
            ..Default::default()
        });
        m.inbounds.insert(tun_id, tun_ib);

        let grpc_re_id = "99999999-9999-4999-8999-999999999999".parse().unwrap();
        let mut grpc_re_ib = blank_inbound(
            "grpc-reality",
            Protocol::Vless,
            Transport::Grpc,
            Security::Reality,
            Listener::Dedicated,
            10446,
        );
        grpc_re_ib.transport_settings = Some(InboundTransportSettings {
            grpc_service_name: Some("custom.svc".into()),
            grpc_authority: Some("grpc.example.com".into()),
            grpc_multi_mode: Some(true),
            grpc_idle_timeout: Some(60),
            grpc_health_check_timeout: Some(20),
            grpc_permit_without_stream: Some(true),
            grpc_initial_windows_size: Some(65536),
            ..Default::default()
        });
        grpc_re_ib.security_settings = Some(InboundSecuritySettings {
            reality_show: Some(true),
            reality_min_client_ver: Some("26.1.0".into()),
            reality_max_client_ver: Some("27.0.0".into()),
            reality_max_time_diff: Some(60000),
            reality_spider_x: Some("/crawl".into()),
            reality_limit_fallback_upload: Some(RealityLimitFallback {
                after_bytes: Some(1024),
                bytes_per_sec: Some(2048),
                burst_bytes_per_sec: Some(4096),
            }),
            ..Default::default()
        });
        m.inbounds.insert(grpc_re_id, grpc_re_ib);
        secrets.inbounds.insert(
            grpc_re_id,
            InboundSecret {
                mldsa65_seed: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
                ..Default::default()
            },
        );

        let compiled = compile_xray_inbounds_at(&cfg, &secrets, true, 1_700_000_000).unwrap();

        // Check VLESS parent + fallback child + TLS + Raw HTTP + sockopt + sniffing + v6 clone
        let vless = compiled.iter().find(|i| i["tag"] == "vless-adv").unwrap();
        assert_eq!(vless["settings"]["testseed"], json!([900, 500, 900, 256]));
        let fbs = vless["settings"]["fallbacks"].as_array().unwrap();
        assert_eq!(fbs.len(), 2);
        assert_eq!(fbs[0]["dest"], json!(8080));
        assert_eq!(fbs[0]["xver"], json!(2));
        assert_eq!(
            fbs[1]["dest"],
            json!("/tmp/nodectl-fb-11111111111141118111111111111112.sock")
        );
        assert_eq!(fbs[1]["path"], json!("/tr"));
        assert_eq!(
            vless["streamSettings"]["rawSettings"]["acceptProxyProtocol"],
            true
        );
        assert_eq!(
            vless["streamSettings"]["rawSettings"]["header"]["type"],
            "http"
        );
        assert_eq!(vless["streamSettings"]["tlsSettings"]["minVersion"], "1.2");
        assert_eq!(vless["streamSettings"]["tlsSettings"]["maxVersion"], "1.3");
        assert_eq!(
            vless["streamSettings"]["tlsSettings"]["echServerKeys"],
            "ech-key-material"
        );
        assert_eq!(
            vless["streamSettings"]["tlsSettings"]["certificates"][0]["ocspStapling"],
            3600
        );
        assert_eq!(vless["sniffing"]["metadataOnly"], true);
        assert_eq!(
            vless["sniffing"]["domainsExcluded"],
            json!(["internal.local"])
        );
        assert_eq!(vless["sniffing"]["ipsExcluded"], json!(["10.0.0.0/8"]));

        let vless_v6 = compiled
            .iter()
            .find(|i| i["tag"] == "vless-adv-ipv6")
            .unwrap();
        assert_eq!(vless_v6["streamSettings"]["sockopt"]["v6only"], true);
        assert_eq!(vless_v6["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        assert_eq!(vless["streamSettings"]["sockopt"]["tcpcongestion"], "bbr");

        let fb_node = compiled.iter().find(|i| i["tag"] == "trojan-fb").unwrap();
        assert_eq!(
            fb_node["listen"],
            "/tmp/nodectl-fb-11111111111141118111111111111112.sock,0660"
        );
        assert!(fb_node.get("port").is_none());

        // Check WireGuard
        let wg = compiled.iter().find(|i| i["tag"] == "wg-adv").unwrap();
        assert_eq!(
            wg["settings"]["secretKey"],
            "c3VwZXJzZWNyZXR3Z3ByaXZhdGVrZXkzMmJ5dGVzISE="
        );
        assert_eq!(wg["settings"]["mtu"], 1380);
        assert_eq!(wg["settings"]["address"], json!(["10.66.0.1/24"]));
        assert_eq!(wg["settings"]["reserved"], json!([1, 2, 3]));
        assert_eq!(wg["settings"]["noKernelTun"], true);
        assert_eq!(wg["settings"]["peers"][0]["publicKey"], "peerPubKey==");
        assert_eq!(wg["settings"]["peers"][0]["keepAlive"], 25);

        // Check Hysteria2
        let hy2 = compiled.iter().find(|i| i["tag"] == "hy2-adv").unwrap();
        assert_eq!(hy2["settings"]["version"], 2);
        assert_eq!(
            hy2["streamSettings"]["hysteriaSettings"]["udpIdleTimeout"],
            60
        );
        assert_eq!(
            hy2["streamSettings"]["hysteriaSettings"]["masquerade"]["type"],
            "proxy"
        );
        assert!(
            hy2["streamSettings"]["hysteriaSettings"]
                .get("udphop")
                .is_none(),
            "hy2_udphop must NOT be emitted on server inbound"
        );
        assert_eq!(
            hy2["streamSettings"]["finalmask"]["quicParams"]["congestion"],
            "brutal"
        );
        assert_eq!(
            hy2["streamSettings"]["finalmask"]["quicParams"]["brutalUp"],
            "100 mbps"
        );
        assert_eq!(
            hy2["streamSettings"]["finalmask"]["quicParams"]["brutalDown"],
            "200 mbps"
        );
        assert_eq!(
            hy2["streamSettings"]["finalmask"]["udp"][0]["type"],
            "salamander"
        );
        assert_eq!(
            hy2["streamSettings"]["finalmask"]["udp"][0]["settings"]["password"],
            "salamander-pw"
        );

        // Check mKCP + VMess
        let kcp = compiled.iter().find(|i| i["tag"] == "vmess-kcp").unwrap();
        assert_eq!(kcp["settings"]["default"]["level"], 2);
        assert_eq!(kcp["streamSettings"]["kcpSettings"]["mtu"], 1350);
        assert_eq!(
            kcp["streamSettings"]["kcpSettings"]["maxSendingWindow"],
            2048
        );
        assert_eq!(
            kcp["streamSettings"]["finalmask"]["udp"][0]["type"],
            "mkcp-aes128gcm"
        );
        assert_eq!(
            kcp["streamSettings"]["finalmask"]["udp"][0]["settings"]["password"],
            "my-kcp-seed"
        );
        assert_eq!(
            kcp["streamSettings"]["finalmask"]["udp"][1]["type"],
            "header-wechat"
        );

        // Check HTTP, Mixed noauth, Tunnel, TUN, gRPC REALITY
        let http = compiled.iter().find(|i| i["tag"] == "http-adv").unwrap();
        assert_eq!(http["settings"]["accounts"][0]["user"], "alice");
        assert_eq!(http["settings"]["allowTransparent"], true);
        assert_eq!(http["settings"]["userLevel"], 3);

        let mixed = compiled
            .iter()
            .find(|i| i["tag"] == "mixed-noauth")
            .unwrap();
        assert_eq!(mixed["settings"]["auth"], "noauth");
        assert!(mixed["settings"].get("accounts").is_none());
        assert_eq!(mixed["settings"]["udp"], true);

        let tunnel = compiled.iter().find(|i| i["tag"] == "tunnel-adv").unwrap();
        assert_eq!(tunnel["listen"], "127.0.0.2");
        assert_eq!(tunnel["settings"]["followRedirect"], true);
        assert_eq!(tunnel["settings"]["portMap"]["80"], "127.0.0.1:8080");
        assert!(compiled.iter().all(|i| i["tag"] != "tunnel-adv-ipv6"));

        let tun = compiled.iter().find(|i| i["tag"] == "tun-adv").unwrap();
        assert_eq!(tun["settings"]["MTU"], 1400);
        assert_eq!(tun["settings"]["dns"], json!(["1.1.1.1"]));
        assert_eq!(tun["settings"]["autoOutboundsInterface"], "eth0");

        let grpc = compiled
            .iter()
            .find(|i| i["tag"] == "grpc-reality")
            .unwrap();
        assert_eq!(
            grpc["streamSettings"]["grpcSettings"]["serviceName"],
            "custom.svc"
        );
        assert_eq!(grpc["streamSettings"]["grpcSettings"]["multiMode"], true);
        assert_eq!(grpc["streamSettings"]["realitySettings"]["show"], true);
        assert_eq!(
            grpc["streamSettings"]["realitySettings"]["maxClientVer"],
            "27.0.0"
        );
        assert_eq!(
            grpc["streamSettings"]["realitySettings"]["mldsa65Seed"],
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        assert_eq!(
            grpc["streamSettings"]["realitySettings"]["limitFallbackUpload"]["afterBytes"],
            1024
        );
    }

    #[test]
    fn non_stream_inbounds_omit_invalid_stream_settings_and_wg_auto_registers_client_peer() {
        use nodectl_contracts::catalogue::{
            InboundProtocolSettings, InboundTransportSettings, Tunnel,
        };
        use std::net::IpAddr;

        let (mut cfg, secrets) = base_test_cfg_and_secrets();
        cfg.node.ipv6.clear();
        let m = cfg.management.as_mut().unwrap();

        let wg_id = "aaaaaaaa-1111-4111-8111-111111111111".parse().unwrap();
        let mut wg_ib = blank_inbound(
            "wg-auto",
            Protocol::Wireguard,
            Transport::Wireguard,
            Security::None,
            Listener::Dedicated,
            51821,
        );
        wg_ib.protocol_settings = Some(InboundProtocolSettings {
            wg_addresses: vec!["10.66.0.1/24".into()],
            ..Default::default()
        });
        m.inbounds.insert(wg_id, wg_ib);

        let tunnel_id = "aaaaaaaa-2222-4222-8222-222222222222".parse().unwrap();
        let mut tunnel_ib = blank_inbound(
            "tunnel-sockopt",
            Protocol::Tunnel,
            Transport::Tunnel,
            Security::None,
            Listener::Dedicated,
            19001,
        );
        tunnel_ib.tunnel = Some(Tunnel {
            listen: "127.0.0.1".parse::<IpAddr>().unwrap(),
            sources: BTreeSet::from(["10.0.0.0/8".into()]),
            target: "198.51.100.5".parse::<IpAddr>().unwrap(),
            target_port: 443,
            network: TunnelNetwork::Tcp,
        });
        tunnel_ib.transport_settings = Some(InboundTransportSettings {
            sockopt: Some(SockoptSettings {
                tproxy: Some("tproxy".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        m.inbounds.insert(tunnel_id, tunnel_ib);

        let tun_id = "aaaaaaaa-3333-4333-8333-333333333333".parse().unwrap();
        let tun_ib = blank_inbound(
            "tun-plain",
            Protocol::Tun,
            Transport::Tun,
            Security::None,
            Listener::Namespace,
            0,
        );
        m.inbounds.insert(tun_id, tun_ib);

        let compiled = compile_xray_inbounds_at(&cfg, &secrets, false, 1_700_000_000).unwrap();

        let wg = compiled.iter().find(|i| i["tag"] == "wg-auto").unwrap();
        assert!(wg.get("streamSettings").is_none());
        let (_, expected_client_pub) =
            crate::engine::derive_wg_client_keypair(&secrets, &wg_id.to_string()).unwrap();
        assert_eq!(wg["settings"]["peers"][0]["publicKey"], expected_client_pub);
        assert_eq!(
            wg["settings"]["peers"][0]["allowedIPs"],
            json!(["10.66.0.2/32"])
        );

        let tunnel = compiled
            .iter()
            .find(|i| i["tag"] == "tunnel-sockopt")
            .unwrap();
        assert_eq!(tunnel["streamSettings"]["network"], "raw");
        assert_eq!(tunnel["streamSettings"]["security"], "none");
        assert_eq!(tunnel["streamSettings"]["sockopt"]["tproxy"], "tproxy");

        let tun = compiled.iter().find(|i| i["tag"] == "tun-plain").unwrap();
        assert!(tun.get("streamSettings").is_none());

        // Ensure no compiled inbound has invalid non-stream network values
        for node in &compiled {
            if let Some(net) = node
                .get("streamSettings")
                .and_then(|s| s.get("network"))
                .and_then(Value::as_str)
            {
                assert!(
                    !matches!(net, "wireguard" | "tunnel" | "tun"),
                    "unexpected non-stream network `{net}` on inbound {}",
                    node["tag"]
                );
            }
        }
    }
}
