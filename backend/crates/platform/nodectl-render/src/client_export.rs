use crate::{
    engine::{
        derive_wg_client_addresses, derive_wg_client_keypair, format_host_remark,
        protocol_supports_xray_host_export, render_host_outbound, render_profiles,
        wg_public_key_from_private,
    },
    share_uri::{collect_client_hosts, format_uri_authority, synthesize_direct_host},
};
use nodectl_contracts::{
    Config, Secrets,
    catalogue::{
        Catalogue, Format, Host, Protocol, Security, SubSortMode, Transport,
        adapt_legacy_v1_to_catalogue, derive_ss2022_user_key, parse_host_address_entry,
        resolve_inbound_ss_method, resolve_inbound_ss2022_key, resolve_inbound_wg_private_key,
    },
    ports::SubscriptionClientView,
};
use nodectl_kernel::{DomainError, ErrorCode};
use qrcode::{QrCode, render::svg};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn extract_salamander_password(stream: &Value) -> Option<&str> {
    stream["finalmask"]["udp"]
        .as_array()?
        .iter()
        .find_map(|entry| {
            (entry["type"] == "salamander")
                .then(|| entry["settings"]["password"].as_str())
                .flatten()
                .filter(|pw| !pw.is_empty())
        })
}

fn parse_mbps_u32(raw: &str) -> Option<u32> {
    raw.split_whitespace().next()?.parse::<u32>().ok()
}

/// Extract VLESS outbound endpoint & user fields supporting both Xray v26.12+ flat `settings`
/// and legacy nested `settings.vnext[0].users[0]` snapshots.
fn vless_endpoint(o: &Value) -> (&Value, &Value, &Value, &Value, &Value) {
    let settings = &o["settings"];
    if settings["address"].is_string() {
        (
            &settings["address"],
            &settings["port"],
            &settings["id"],
            &settings["encryption"],
            &settings["flow"],
        )
    } else {
        let vnext = &settings["vnext"][0];
        let user = &vnext["users"][0];
        (
            &vnext["address"],
            &vnext["port"],
            &user["id"],
            &user["encryption"],
            &user["flow"],
        )
    }
}

fn mihomo_transport(node: &mut Value, stream: &Value, security: &str) {
    let is_tls = security == "tls";
    match stream["network"].as_str() {
        Some("ws") => {
            if is_tls {
                node["alpn"] = json!(["http/1.1"]);
            }
            node["ws-opts"] = stream["wsSettings"].clone();
        }
        Some("xhttp") => {
            // REALITY handshakes and plaintext transports must not declare explicit ALPN on Mihomo.
            if is_tls {
                node["alpn"] = json!(["h2", "http/1.1"]);
            }
            node["xhttp-opts"] = stream["xhttpSettings"].clone();
        }
        Some("raw") if node["network"].is_string() => {
            node["network"] = json!("tcp");
        }
        Some("grpc") => {
            node["network"] = json!("grpc");
            if is_tls {
                node["alpn"] = json!(["h2"]);
            }
            node["grpc-opts"] = json!({
                "grpc-service-name": stream["grpcSettings"]["serviceName"]
            });
        }
        Some("httpupgrade") => {
            node["network"] = json!("ws");
            if is_tls {
                node["alpn"] = json!(["http/1.1"]);
            }
            node["ws-opts"] = json!({
                "path": stream["httpupgradeSettings"]["path"],
                "v2ray-http-upgrade": true
            });
            if let Some(host) = stream["httpupgradeSettings"]["host"]
                .as_str()
                .filter(|h| !h.is_empty())
            {
                node["ws-opts"]["headers"]["Host"] = json!(host);
            }
        }
        _ => {}
    }
}

pub fn mihomo_node(name: &str, o: &Value, host: Option<&Host>) -> Value {
    let stream = &o["streamSettings"];
    if o["protocol"] != "vless" {
        return mihomo_managed_node(name, o, host);
    }
    let (address, port, uuid, encryption, flow) = vless_endpoint(o);
    let sec = stream["security"].as_str().unwrap_or("none");
    let is_reality = sec == "reality";
    let is_tls = sec == "tls";
    let mut node = json!({
        "name": name,
        "type": "vless",
        "server": address,
        "port": port,
        "uuid": uuid,
        "udp": true,
        "packet-encoding": "xudp",
        "tls": is_tls || is_reality,
        "network": stream["network"]
    });
    if is_tls || is_reality {
        let tls = if is_reality {
            &stream["realitySettings"]
        } else {
            &stream["tlsSettings"]
        };
        node["servername"] = tls["serverName"].clone();
        node["client-fingerprint"] = tls["fingerprint"].clone();
        node["skip-cert-verify"] = json!(false);
        if is_reality {
            // Modern Xray-core REALITY requires X25519MLKEM768 key shares; Mihomo strips
            // the hybrid share unless `support-x25519mlkem768: true` is explicitly set.
            node["reality-opts"] = json!({
                "public-key": tls["password"],
                "short-id": tls["shortId"],
                "support-x25519mlkem768": true
            });
        }
    }
    mihomo_transport(&mut node, stream, sec);
    if encryption
        .as_str()
        .is_some_and(|v| !v.is_empty() && v != "none")
    {
        node["encryption"] = encryption.clone();
    }
    if flow.as_str().is_some_and(|v| !v.is_empty()) {
        // Mihomo expects `xtls-rprx-vision` (not Xray's `-udp443` suffix).
        node["flow"] = json!("xtls-rprx-vision");
    }
    if let Some(host) = host {
        node["udp"] = json!(host.mihomo_udp);
        node["ip-version"] = json!(host.mihomo_ip_version);
        if is_tls && !host.alpn.is_empty() {
            node["alpn"] = json!(host.alpn);
        }
        if is_tls && let Some(pcs) = &host.pinned_peer_cert_sha256 {
            node["fingerprint"] = json!(pcs.to_ascii_lowercase());
        }
    }
    node
}

fn mihomo_managed_node(name: &str, o: &Value, host: Option<&Host>) -> Value {
    let protocol = o["protocol"].as_str().unwrap_or("vless");
    let settings = &o["settings"];
    let stream = &o["streamSettings"];
    let sec = stream["security"].as_str().unwrap_or("none");
    let is_tls = sec == "tls";
    let is_reality = sec == "reality";
    let mut node = match protocol {
        "vmess" => {
            let mut n = json!({
                "type": "vmess",
                "uuid": settings["id"],
                "alterId": 0,
                "cipher": "auto",
                "tls": is_tls,
                "network": if stream["network"] == "raw" { "tcp" } else { stream["network"].as_str().unwrap_or("tcp") }
            });
            if is_tls {
                n["servername"] = stream["tlsSettings"]["serverName"].clone();
                n["client-fingerprint"] = stream["tlsSettings"]["fingerprint"].clone();
            }
            n
        }
        "trojan" => {
            let mut n = json!({
                "type": "trojan",
                "password": settings["password"],
                "network": if stream["network"] == "raw" { "tcp" } else { stream["network"].as_str().unwrap_or("tcp") }
            });
            if is_tls {
                n["sni"] = stream["tlsSettings"]["serverName"].clone();
                n["client-fingerprint"] = stream["tlsSettings"]["fingerprint"].clone();
            } else if is_reality {
                let real = &stream["realitySettings"];
                n["sni"] = real["serverName"].clone();
                n["client-fingerprint"] = real["fingerprint"].clone();
                n["reality-opts"] = json!({
                    "public-key": real["password"],
                    "short-id": real["shortId"],
                    "support-x25519mlkem768": true
                });
            } else {
                n["tls"] = json!(false);
            }
            n
        }
        "shadowsocks" => json!({
            "type": "ss",
            "cipher": settings["method"],
            "password": settings["password"]
        }),
        "socks" | "http" => {
            let mut n = json!({
                "type": if protocol == "socks" { "socks5" } else { "http" },
                "tls": is_tls,
                "username": settings["user"],
                "password": settings["pass"]
            });
            if is_tls {
                n["sni"] = stream["tlsSettings"]["serverName"].clone();
            }
            n
        }
        "tuic" => json!({
            "type": "tuic",
            "uuid": settings["uuid"],
            "password": settings["password"],
            "sni": stream["tlsSettings"]["serverName"],
            "alpn": ["h3"],
            "udp-relay-mode": "native"
        }),
        "hysteria" | "hysteria2" => {
            let mut hy = json!({
                "type": "hysteria2",
                "password": stream["hysteriaSettings"]["auth"],
                "sni": stream["tlsSettings"]["serverName"]
            });
            if let Some(pw) = extract_salamander_password(stream) {
                hy["obfs"] = json!("salamander");
                hy["obfs-password"] = json!(pw);
            }
            if let Some(up) = stream["finalmask"]["quicParams"]["brutalUp"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                hy["up"] = json!(up);
            }
            if let Some(down) = stream["finalmask"]["quicParams"]["brutalDown"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                hy["down"] = json!(down);
            }
            if let Some(ports) = stream["hysteriaSettings"]["udphop"]["port"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                hy["ports"] = json!(ports);
            }
            if let Some(iv) = stream["hysteriaSettings"]["udphop"]["interval"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                let trimmed = iv.trim().trim_end_matches('s');
                if let Ok(secs) = trimmed.parse::<u64>() {
                    hy["hop-interval"] = json!(secs);
                } else {
                    hy["hop-interval"] = json!(iv);
                }
            }
            hy
        }
        _ => json!({ "type": protocol }),
    };
    node["name"] = json!(name);
    node["server"] = settings["address"].clone();
    node["port"] = settings["port"].clone();
    node["udp"] = json!(protocol != "http" && host.is_none_or(|h| h.mihomo_udp));
    mihomo_transport(&mut node, stream, sec);
    if let Some(host) = host {
        node["ip-version"] = json!(host.mihomo_ip_version);
        if is_tls && !host.alpn.is_empty() {
            node["alpn"] = json!(host.alpn);
        }
        if is_tls && let Some(pcs) = &host.pinned_peer_cert_sha256 {
            node["fingerprint"] = json!(pcs.to_ascii_lowercase());
        }
    }
    node
}

fn expand_explicit_mihomo_hosts(
    c: &Config,
    s: &Secrets,
) -> Result<Vec<(String, Value, u32)>, DomainError> {
    let Some(m) = c
        .management
        .as_ref()
        .filter(|m| m.materialized_builtins || !m.hosts.is_empty())
    else {
        return Ok(Vec::new());
    };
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
    let mut attached_inbounds = BTreeSet::new();
    for h in m.hosts.values() {
        if let Some(target) = Catalogue::resolve_inbound_target(c, &h.inbound) {
            attached_inbounds.insert(target.id);
        } else {
            attached_inbounds.insert(h.inbound.clone());
        }
    }

    let now_unix = now_unix_secs();
    let mut out = Vec::new();
    for (host_id, host) in enabled {
        if !host.formats.contains(&Format::Mihomo) {
            continue;
        }
        let Some(target) = Catalogue::resolve_inbound_target(c, &host.inbound) else {
            continue;
        };
        if !target.is_effective_enabled(now_unix)
            || !protocol_supports_xray_host_export(target.protocol)
            || target.stack.transport == Transport::Mkcp
            || target.protocol == Protocol::Wireguard
        {
            continue;
        }
        let multi = host.addresses.len() > 1;
        let addr_count = host.addresses.len().max(1) as u32;
        let per_addr_weight = if host.weight == 0 {
            0
        } else {
            (host.weight / addr_count).max(1)
        };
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
            let mut outbound = render_host_outbound(c, s, host, addr, &display_name)?;
            if matches!(
                target.protocol,
                Protocol::Shadowsocks | Protocol::Shadowsocks2022
            ) && let Ok(uid) = target.id.parse()
            {
                outbound["settings"]["method"] =
                    json!(resolve_inbound_ss_method(s, uid, target.protocol));
            }
            let mut proxy = mihomo_node(&display_name, &outbound, Some(host));
            if let Some(mux) = host.mux_enabled {
                proxy["smux"] = json!({ "enabled": mux });
            }
            out.push((display_name, proxy, per_addr_weight));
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
            || target.stack.transport == Transport::Mkcp
            || target.protocol == Protocol::Wireguard
        {
            continue;
        }
        let Some(direct_host) = synthesize_direct_host(c, &target) else {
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
            let mut outbound = render_host_outbound(c, s, &direct_host, addr, &display_name)?;
            if matches!(
                target.protocol,
                Protocol::Shadowsocks | Protocol::Shadowsocks2022
            ) {
                outbound["settings"]["method"] =
                    json!(resolve_inbound_ss_method(s, *ib_id, target.protocol));
            }
            let proxy = mihomo_node(&display_name, &outbound, Some(&direct_host));
            out.push((display_name, proxy, direct_host.weight));
        }
    }
    Ok(out)
}

pub fn mihomo_nodes(c: &Config, s: &Secrets) -> Result<Vec<Value>, DomainError> {
    if c.management
        .as_ref()
        .is_some_and(|m| m.materialized_builtins || !m.hosts.is_empty())
    {
        return Ok(expand_explicit_mihomo_hosts(c, s)?
            .into_iter()
            .map(|(_, proxy, _)| proxy)
            .collect());
    }
    let profiles = render_profiles(c, s)?;
    let proxies = profiles["profiles"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|p| mihomo_node(p["name"].as_str().unwrap_or("node"), &p["outbound"], None))
                .collect()
        })
        .unwrap_or_default();
    Ok(proxies)
}

fn yaml_quote(s: &str) -> String {
    let needs_quotes = s.is_empty()
        || s.starts_with([
            ' ', '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"',
            '%', '@', '`',
        ])
        || s.ends_with(' ')
        || s.contains(": ")
        || s.contains(" #")
        || s.contains('\n')
        || matches!(
            s,
            "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
        )
        || s.parse::<f64>().is_ok();
    if needs_quotes {
        serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
    } else {
        s.to_owned()
    }
}

fn write_yaml_value(val: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&yaml_quote(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        let mut iter = map.iter();
                        if let Some((k, v)) = iter.next() {
                            out.push_str(&pad);
                            out.push_str("- ");
                            out.push_str(&yaml_quote(k));
                            out.push(':');
                            if matches!(v, Value::Object(m) if !m.is_empty())
                                || matches!(v, Value::Array(a) if !a.is_empty())
                            {
                                out.push('\n');
                                write_yaml_value(v, indent + 4, out);
                            } else {
                                out.push(' ');
                                write_yaml_value(v, indent + 4, out);
                            }
                        }
                        for (k, v) in iter {
                            out.push('\n');
                            out.push_str(&pad);
                            out.push_str("  ");
                            out.push_str(&yaml_quote(k));
                            out.push(':');
                            if matches!(v, Value::Object(m) if !m.is_empty())
                                || matches!(v, Value::Array(a) if !a.is_empty())
                            {
                                out.push('\n');
                                write_yaml_value(v, indent + 4, out);
                            } else {
                                out.push(' ');
                                write_yaml_value(v, indent + 4, out);
                            }
                        }
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push_str(&pad);
                        out.push_str("-\n");
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str(&pad);
                        out.push_str("- ");
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str(&yaml_quote(k));
                out.push(':');
                if matches!(v, Value::Object(m) if !m.is_empty())
                    || matches!(v, Value::Array(a) if !a.is_empty())
                {
                    out.push('\n');
                    write_yaml_value(v, indent + 2, out);
                } else {
                    out.push(' ');
                    write_yaml_value(v, indent + 2, out);
                }
            }
        }
    }
}

/// Deterministic idiomatic YAML 1.2 block formatter for Clash / Mihomo profiles.
pub fn json_to_yaml(val: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(val, 0, &mut out);
    out.push('\n');
    out
}

/// Maximum schedule period cap before Hamilton Largest-Remainder apportionment.
pub const SWRR_MAX_PERIOD: u64 = 256;

/// One protocol bucket in 2D weighted scheduling (`protocol_weight` 鑴?per-entry `(canonical_id, fp_weight)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwrrBucket {
    pub protocol_weight: u32,
    pub entries: Vec<(String, u32)>,
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn lcm_u128(a: u128, b: u128) -> u128 {
    if a == 0 || b == 0 {
        return 0;
    }
    (a / gcd_u128(a, b)).saturating_mul(b)
}

/// Hamilton Largest-Remainder apportionment capped at `cap` while guaranteeing `>= 1` slot
/// for every active positive-weight entry. Ties on equal fractional remainders break
/// deterministically in favor of the lexicographically smallest canonical ID.
pub fn hamilton_apportion_min_one(entries: &[(String, u128)], cap: u64) -> Vec<(String, u64)> {
    let n = entries.len();
    if n == 0 {
        return Vec::new();
    }
    let effective_cap = (cap as usize).max(n) as u128;
    if effective_cap == n as u128 {
        return entries.iter().map(|(id, _)| (id.clone(), 1u64)).collect();
    }

    let mut locked = vec![false; n];
    let mut assigned = vec![0u128; n];
    let mut remaining_slots = effective_cap;

    // Iteratively clamp entries whose exact quota `(w_i * remaining_slots) / total_w <= 1`
    // to their minimum floor of 1 slot so no positive-weight entry is ever starved to 0.
    loop {
        let unlocked_weight: u128 = entries
            .iter()
            .enumerate()
            .filter(|&(i, _)| !locked[i])
            .map(|(_, (_, w))| *w)
            .sum();
        if unlocked_weight == 0 || remaining_slots == 0 {
            break;
        }
        let mut newly_locked = 0usize;
        for (i, (_, w)) in entries.iter().enumerate() {
            if !locked[i] && w.saturating_mul(remaining_slots) <= unlocked_weight {
                locked[i] = true;
                assigned[i] = 1;
                newly_locked += 1;
            }
        }
        if newly_locked == 0 {
            break;
        }
        remaining_slots = remaining_slots.saturating_sub(newly_locked as u128);
    }

    let unlocked_indices: Vec<usize> = (0..n).filter(|&i| !locked[i]).collect();
    if !unlocked_indices.is_empty() && remaining_slots > 0 {
        let unlocked_weight: u128 = unlocked_indices.iter().map(|&i| entries[i].1).sum();
        let mut floor_sum = 0u128;
        let mut remainders: Vec<(u128, usize)> = Vec::with_capacity(unlocked_indices.len());
        for &i in &unlocked_indices {
            let numer = entries[i].1.saturating_mul(remaining_slots);
            let fl = (numer / unlocked_weight).max(1);
            let rem = numer % unlocked_weight;
            assigned[i] = fl;
            floor_sum = floor_sum.saturating_add(fl);
            remainders.push((rem, i));
        }
        if remaining_slots > floor_sum {
            let extra = (remaining_slots - floor_sum) as usize;
            remainders.sort_by(|&(rem_a, idx_a), &(rem_b, idx_b)| {
                rem_b
                    .cmp(&rem_a)
                    .then_with(|| entries[idx_a].0.cmp(&entries[idx_b].0))
            });
            for &(_, idx) in remainders.iter().take(extra) {
                assigned[idx] += 1;
            }
        }
    }

    let g = assigned.iter().copied().fold(0u128, gcd_u128).max(1);
    entries
        .iter()
        .zip(assigned)
        .map(|((id, _), slots)| (id.clone(), (slots / g) as u64))
        .collect()
}

struct NormalizedBucket {
    proto_weight: u128,
    entries: Vec<(String, u128)>,
    fp_sum: u128,
}

/// Exact 2D-GCD Smooth Weighted Round-Robin scheduler:
/// 1. Filters out empty buckets and zero-weight entries (zero empty-bucket credit leak).
/// 2. Computes exact rational 2D joint weights (`protocol_weight * fp_weight / bucket_fp_sum`)
///    in integer arithmetic via bucket-sum LCM, then divides by global GCD.
/// 3. If total reduced period `P > max_period`, applies `hamilton_apportion_min_one` at `max_period`.
/// 4. Runs Nginx Smooth Weighted Round-Robin over one exact period `P` with deterministic
///    lexicographically smallest canonical ID tie-breaking.
pub fn schedule_2d_gcd_swrr(buckets: &[SwrrBucket], max_period: u64) -> Vec<String> {
    let active_buckets: Vec<NormalizedBucket> = buckets
        .iter()
        .filter(|b| b.protocol_weight > 0)
        .filter_map(|b| {
            let entries: Vec<(String, u128)> = b
                .entries
                .iter()
                .filter(|(id, w)| !id.is_empty() && *w > 0)
                .map(|(id, w)| (id.clone(), u128::from(*w)))
                .collect();
            if entries.is_empty() {
                return None;
            }
            let fp_sum: u128 = entries.iter().map(|(_, w)| *w).sum();
            Some(NormalizedBucket {
                proto_weight: u128::from(b.protocol_weight),
                entries,
                fp_sum,
            })
        })
        .collect();

    if active_buckets.is_empty() {
        return Vec::new();
    }

    let common_lcm = active_buckets
        .iter()
        .map(|b| b.fp_sum)
        .fold(1u128, lcm_u128)
        .max(1);

    let mut merged: std::collections::BTreeMap<String, u128> = std::collections::BTreeMap::new();
    for bucket in active_buckets {
        let scale = common_lcm / bucket.fp_sum;
        for (id, fp_w) in bucket.entries {
            let joint = bucket
                .proto_weight
                .saturating_mul(fp_w)
                .saturating_mul(scale);
            if joint > 0 {
                *merged.entry(id).or_insert(0) += joint;
            }
        }
    }

    if merged.is_empty() {
        return Vec::new();
    }

    let global_gcd = merged.values().copied().fold(0u128, gcd_u128).max(1);
    // `BTreeMap` iteration guarantees entries are sorted ascending by canonical `id`.
    let reduced: Vec<(String, u128)> = merged
        .into_iter()
        .map(|(id, w)| (id, w / global_gcd))
        .collect();

    let total_reduced: u128 = reduced.iter().map(|(_, w)| *w).sum();
    let cap = max_period.max(1);
    let effective: Vec<(String, u64)> = if total_reduced > u128::from(cap) {
        hamilton_apportion_min_one(&reduced, cap)
    } else {
        reduced.into_iter().map(|(id, w)| (id, w as u64)).collect()
    };

    let period: i64 = effective.iter().map(|(_, w)| *w as i64).sum();
    if period <= 0 {
        return Vec::new();
    }

    let mut current_weights = vec![0i64; effective.len()];
    let mut slots = Vec::with_capacity(period as usize);

    for _ in 0..period {
        for (cw, (_, w)) in current_weights.iter_mut().zip(&effective) {
            *cw += *w as i64;
        }
        // Highest `current_weight` wins; ties break to lexicographically smallest canonical `id`
        // (since `effective` is sorted ascending by `id`, smaller index has smaller `id`).
        let best_idx = (0..effective.len())
            .min_by(|&i, &j| {
                current_weights[j]
                    .cmp(&current_weights[i])
                    .then_with(|| effective[i].0.cmp(&effective[j].0))
            })
            .unwrap_or(0);
        current_weights[best_idx] -= period;
        slots.push(effective[best_idx].0.clone());
    }

    debug_assert!(
        current_weights.iter().all(|&cw| cw == 0),
        "SWRR credits must return to exact zero after one full period"
    );
    slots
}

pub fn mihomo_proxies_doc(c: &Config, s: &Secrets) -> Result<Value, DomainError> {
    let proxies = mihomo_nodes(c, s)?;
    Ok(json!({ "proxies": proxies }))
}

pub fn mihomo_proxies_yaml(c: &Config, s: &Secrets) -> Result<Vec<u8>, DomainError> {
    let doc = mihomo_proxies_doc(c, s)?;
    Ok(json_to_yaml(&doc).into_bytes())
}

/// Structured Clash/Mihomo profile document with exact 2D-GCD Smooth Weighted Round-Robin load-balancing.
pub fn mihomo_weighted_doc(
    c: &Config,
    s: &Secrets,
    browser_login: Option<&str>,
) -> Result<Value, DomainError> {
    let (proxies, manual, slots) = if c
        .management
        .as_ref()
        .is_some_and(|m| m.materialized_builtins || !m.hosts.is_empty())
    {
        let expanded = expand_explicit_mihomo_hosts(c, s)?;
        let mut proxies = Vec::with_capacity(expanded.len());
        let mut manual = Vec::with_capacity(expanded.len());
        let mut entries = Vec::new();
        for (name, proxy, weight) in expanded {
            manual.push(name.clone());
            if weight > 0 && !matches!(proxy["type"].as_str(), Some("http" | "socks5")) {
                entries.push((name, weight));
            }
            proxies.push(proxy);
        }
        let slots = schedule_2d_gcd_swrr(
            &[SwrrBucket {
                protocol_weight: 1,
                entries,
            }],
            SWRR_MAX_PERIOD,
        );
        (proxies, manual, slots)
    } else {
        let weights = [
            c.clients.xhttp_weight,
            c.clients.ws_weight,
            c.clients.reality_weight,
        ];
        let total: u64 = weights.iter().map(|&w| u64::from(w)).sum();
        if total != 100 {
            return Err(DomainError::validation("client weights must sum to 100"));
        }

        let profiles_val = render_profiles(c, s)?;
        let mut proxies = Vec::new();
        let mut protocol_entries: [Vec<(String, u32)>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut manual = Vec::new();

        if let Some(arr) = profiles_val["profiles"].as_array() {
            for item in arr {
                let name = item["name"].as_str().unwrap_or("node");
                let proxy = mihomo_node(name, &item["outbound"], None);
                manual.push(name.to_owned());

                let eligible = proxy["type"] == "vless"
                    && matches!(proxy["network"].as_str(), Some("xhttp" | "ws"))
                    && proxy["ws-opts"]["v2ray-http-upgrade"] != true;

                if eligible {
                    let idx = if proxy["reality-opts"].is_object() {
                        2
                    } else if proxy["network"] == "ws" {
                        1
                    } else {
                        0
                    };
                    let fp_weight = if idx == 0 {
                        item["fingerprint"]
                            .as_str()
                            .and_then(|fp| c.clients.fingerprint_weights.get(fp).copied())
                            .unwrap_or(1)
                    } else {
                        1
                    };
                    protocol_entries[idx].push((name.to_owned(), fp_weight));
                }
                proxies.push(proxy);
            }
        }

        let buckets = [
            SwrrBucket {
                protocol_weight: weights[0],
                entries: std::mem::take(&mut protocol_entries[0]),
            },
            SwrrBucket {
                protocol_weight: weights[1],
                entries: std::mem::take(&mut protocol_entries[1]),
            },
            SwrrBucket {
                protocol_weight: weights[2],
                entries: std::mem::take(&mut protocol_entries[2]),
            },
        ];
        let slots = schedule_2d_gcd_swrr(&buckets, SWRR_MAX_PERIOD);
        (proxies, manual, slots)
    };

    let health_url = if let Some(portal) = browser_login {
        format!("{}/", portal.trim_end_matches('/'))
    } else if c.ports.https == 443 {
        format!("https://{}/", c.node.domain)
    } else {
        format!("https://{}:{}/", c.node.domain, c.ports.https)
    };

    const AUTO: &str = "nodectl Auto";
    const GROUP: &str = "nodectl";
    let mut choices = vec![AUTO.to_owned()];
    choices.extend(manual.iter().cloned());

    let mut groups = vec![
        json!({ "name": GROUP, "type": "select", "proxies": choices }),
        json!({
            "name": AUTO,
            "type": "load-balance",
            "strategy": "round-robin",
            "proxies": slots,
            "url": health_url,
            "expected-status": "200",
            "interval": 300,
            "hidden": true
        }),
    ];

    let mut rules = vec![format!("MATCH,{GROUP}")];
    let portal_host = browser_login
        .and_then(|o| o.strip_prefix("https://"))
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| nodectl_contracts::config::domain(h));

    if let Some(host) = portal_host {
        const AUTH_GROUP: &str = "nodectl-auth";
        groups.push(json!({
            "name": AUTH_GROUP,
            "type": "select",
            "hidden": true,
            "proxies": manual
        }));
        rules.insert(0, format!("DOMAIN,{host},{AUTH_GROUP}"));
    }

    let mut profile = json!({
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": "rule",
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules
    });

    if let Some(host) = portal_host {
        profile["dns"] = json!({
            "enable": true,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter-mode": "whitelist",
            "fake-ip-filter": [host],
            "nameserver": [
                "https://cloudflare-dns.com/dns-query",
                "https://dns.google/dns-query"
            ]
        });
    }

    Ok(profile)
}

/// Complete Clash/Mihomo YAML 1.2 subscription profile with exact 2D-GCD-SWRR load-balancing.
pub fn mihomo_weighted_yaml(
    c: &Config,
    s: &Secrets,
    browser_login: Option<&str>,
) -> Result<Vec<u8>, DomainError> {
    let profile = mihomo_weighted_doc(c, s, browser_login)?;
    Ok(json_to_yaml(&profile).into_bytes())
}

pub fn render_qr_svg(payload: &str) -> Result<String, DomainError> {
    let code = QrCode::new(payload.as_bytes())
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode QR code").with_source(e))?;
    Ok(code.render::<svg::Color>().min_dimensions(180, 180).build())
}

/// Compute per-node SWRR slot shares `(name, slots, period, share_bps)` matching `nodectl Auto`.
pub fn compute_swrr_shares(
    c: &Config,
    s: &Secrets,
) -> Result<Vec<(String, usize, usize, u32)>, DomainError> {
    let doc = mihomo_weighted_doc(c, s, None)?;
    let slots = doc["proxy-groups"]
        .as_array()
        .and_then(|groups| {
            groups
                .iter()
                .find(|g| g["name"] == "nodectl Auto")
                .and_then(|g| g["proxies"].as_array())
        })
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let period = slots.len();
    if period == 0 {
        return Ok(Vec::new());
    }
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for name in slots {
        *counts.entry(name).or_insert(0) += 1;
    }
    let mut shares: Vec<(String, usize, usize, u32)> = counts
        .into_iter()
        .map(|(name, count)| {
            let bps = ((count as u64 * 10_000) / period as u64) as u32;
            (name, count, period, bps)
        })
        .collect();
    shares.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(shares)
}

/// Build an ephemeral `Secrets` overlay substituting a `SubscriptionClientView`'s credentials
/// across all protocols (VLESS/VMess UUID, Trojan/SS/Hysteria2 password, and SIP022 SS-2022
/// `server_psk:user_psk` derived via `derive_ss2022_user_key`).
pub fn secrets_for_subscription_client(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
) -> Secrets {
    let mut out = s.clone();
    let uuid_str = client.uuid.to_string();
    out.xhttp_uuid = uuid_str.clone();
    out.ws_uuid = uuid_str.clone();
    out.reality_uuid = uuid_str.clone();

    let cat = adapt_legacy_v1_to_catalogue(c);
    for (ib_id, ib) in &cat.inbounds {
        let entry = out.inbounds.entry(*ib_id).or_default();
        entry.client_uuid = Some(uuid_str.clone());
        if !client.password.is_empty() {
            match ib.protocol {
                Protocol::Shadowsocks | Protocol::Shadowsocks2022 => {
                    let method = resolve_inbound_ss_method(s, *ib_id, ib.protocol);
                    if method.starts_with("2022-blake3-") {
                        let server_key = resolve_inbound_ss2022_key(s, *ib_id);
                        let user_key = derive_ss2022_user_key(&client.password, &method);
                        entry.password = Some(format!("{server_key}:{user_key}"));
                    } else {
                        entry.password = Some(client.password.clone());
                    }
                }
                Protocol::Trojan | Protocol::Hysteria2 => {
                    entry.password = Some(client.password.clone());
                }
                _ => {}
            }
        }
    }
    out
}

fn expand_client_outbounds(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
    require_mihomo_format: bool,
) -> Result<Vec<(String, Value, Host, u32)>, DomainError> {
    let client_secrets = secrets_for_subscription_client(c, s, client);
    let hosts = collect_client_hosts(c, client);
    let mut seen_names = BTreeSet::new();
    let mut out = Vec::new();

    let now_unix = now_unix_secs();
    for (host_id, host) in hosts {
        if require_mihomo_format && !host.formats.contains(&Format::Mihomo) {
            continue;
        }
        let Some(target) = Catalogue::resolve_inbound_target(c, &host.inbound) else {
            continue;
        };
        if !target.is_effective_enabled(now_unix)
            || !protocol_supports_xray_host_export(target.protocol)
            || (require_mihomo_format
                && (target.stack.transport == Transport::Mkcp
                    || target.protocol == Protocol::Wireguard))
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
            let base = format_host_remark(
                c,
                &host,
                &target,
                addr,
                &raw_base,
                Some(client.name.as_str()),
            );
            let display_name = if seen_names.insert(base.clone()) {
                base
            } else {
                let suffix = host_id
                    .as_deref()
                    .map(|id| id.replace('-', "").chars().take(6).collect::<String>())
                    .unwrap_or_else(|| format!("d{}", out.len() + 1));
                let disambig = format!("{base}-{suffix}");
                seen_names.insert(disambig.clone());
                disambig
            };
            let eff_sec = host.resolve_security(&target)?;
            let supports_vision = target.stack.transport == Transport::Raw
                && matches!(eff_sec, Security::Tls | Security::Reality);
            let mut outbound =
                render_host_outbound(c, &client_secrets, &host, addr, &display_name)?;
            if matches!(
                target.protocol,
                Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality
            ) {
                if supports_vision {
                    if let Some(flow) = client
                        .flow
                        .as_deref()
                        .map(str::trim)
                        .filter(|f| !f.is_empty())
                    {
                        outbound["settings"]["flow"] = json!(flow);
                    }
                } else if let Some(settings) = outbound["settings"].as_object_mut() {
                    settings.remove("flow");
                }
            }
            if matches!(
                target.protocol,
                Protocol::Shadowsocks | Protocol::Shadowsocks2022
            ) && let Ok(uid) = target.id.parse()
            {
                outbound["settings"]["method"] =
                    json!(resolve_inbound_ss_method(s, uid, target.protocol));
            }
            let addr_count = host.addresses.len().max(1) as u32;
            let weight = if host.weight == 0 {
                0
            } else {
                (host.weight / addr_count).max(1)
            };
            out.push((display_name, outbound, host.clone(), weight));
        }
    }
    Ok(out)
}

/// Render per-client Xray profiles JSON document (with Direct Host fallback & client scoping).
pub fn xray_profiles_for_client(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
) -> Result<Value, DomainError> {
    let expanded = expand_client_outbounds(c, s, client, false)?;
    let profiles: Vec<Value> = expanded
        .into_iter()
        .map(|(name, outbound, host, _)| {
            json!({
                "name": name,
                "inbound": host.inbound,
                "outbound": outbound
            })
        })
        .collect();
    Ok(json!({
        "client": client.name,
        "profiles": profiles
    }))
}

/// Render per-client Mihomo proxies-only YAML document (with Direct Host fallback & client scoping).
pub fn mihomo_proxies_yaml_for_client(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
) -> Result<Vec<u8>, DomainError> {
    let expanded = expand_client_outbounds(c, s, client, true)?;
    let proxies: Vec<Value> = expanded
        .into_iter()
        .map(|(name, outbound, host, _)| {
            let mut proxy = mihomo_node(&name, &outbound, Some(&host));
            if let Some(mux) = host.mux_enabled {
                proxy["smux"] = json!({ "enabled": mux });
            }
            proxy
        })
        .collect();
    let doc = json!({ "proxies": proxies });
    Ok(json_to_yaml(&doc).into_bytes())
}

/// Render per-client Mihomo weighted profile JSON document (with Direct Host fallback & client scoping).
pub fn mihomo_weighted_doc_for_client(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
    browser_login: Option<&str>,
) -> Result<Value, DomainError> {
    let expanded = expand_client_outbounds(c, s, client, true)?;
    let mut proxies = Vec::with_capacity(expanded.len());
    let mut manual = Vec::with_capacity(expanded.len());
    let mut entries = Vec::new();
    for (name, outbound, host, weight) in expanded {
        let mut proxy = mihomo_node(&name, &outbound, Some(&host));
        if let Some(mux) = host.mux_enabled {
            proxy["smux"] = json!({ "enabled": mux });
        }
        manual.push(name.clone());
        if weight > 0 && !matches!(proxy["type"].as_str(), Some("http" | "socks5")) {
            entries.push((name, weight));
        }
        proxies.push(proxy);
    }
    let slots = schedule_2d_gcd_swrr(
        &[SwrrBucket {
            protocol_weight: 1,
            entries,
        }],
        SWRR_MAX_PERIOD,
    );

    let health_url = if let Some(portal) = browser_login {
        format!("{}/", portal.trim_end_matches('/'))
    } else if c.ports.https == 443 {
        format!("https://{}/", c.node.domain)
    } else {
        format!("https://{}:{}/", c.node.domain, c.ports.https)
    };

    const AUTO: &str = "nodectl Auto";
    const GROUP: &str = "nodectl";
    let mut choices = vec![AUTO.to_owned()];
    choices.extend(manual.iter().cloned());

    let groups = vec![
        json!({ "name": GROUP, "type": "select", "proxies": choices }),
        json!({
            "name": AUTO,
            "type": "load-balance",
            "strategy": "round-robin",
            "proxies": slots,
            "url": health_url,
            "expected-status": "200",
            "interval": 300,
            "hidden": true
        }),
    ];

    Ok(json!({
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": "rule",
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": [format!("MATCH,{GROUP}")]
    }))
}

/// Render per-client Mihomo weighted YAML 1.2 subscription profile.
pub fn mihomo_weighted_yaml_for_client(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
    browser_login: Option<&str>,
) -> Result<Vec<u8>, DomainError> {
    let profile = mihomo_weighted_doc_for_client(c, s, client, browser_login)?;
    Ok(json_to_yaml(&profile).into_bytes())
}

fn singbox_tls(stream: &Value, host: Option<&Host>) -> Option<Value> {
    let sec = stream["security"].as_str()?;
    if sec != "tls" && sec != "reality" {
        return None;
    }
    let is_reality = sec == "reality";
    let cfg = if is_reality {
        &stream["realitySettings"]
    } else {
        &stream["tlsSettings"]
    };
    let sni = cfg["serverName"].as_str().unwrap_or_default();
    let fp = cfg["fingerprint"].as_str().unwrap_or("chrome");
    let mut tls = json!({
        "enabled": true,
        "server_name": sni,
        "utls": {
            "enabled": true,
            "fingerprint": fp
        }
    });
    if is_reality {
        tls["reality"] = json!({
            "enabled": true,
            "public_key": cfg["password"],
            "short_id": cfg["shortId"]
        });
    } else if let Some(h) = host
        && !h.alpn.is_empty()
    {
        tls["alpn"] = json!(h.alpn);
    } else if let Some(alpn) = cfg["alpn"].as_array()
        && !alpn.is_empty()
    {
        tls["alpn"] = json!(alpn);
    }
    Some(tls)
}

fn singbox_transport(stream: &Value) -> Option<Value> {
    match stream["network"].as_str() {
        Some("ws") => {
            let mut tr = json!({
                "type": "ws",
                "path": stream["wsSettings"]["path"]
            });
            if let Some(h) = stream["wsSettings"]["headers"]["Host"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                tr["headers"] = json!({ "Host": h });
            }
            Some(tr)
        }
        Some("grpc") => Some(json!({
            "type": "grpc",
            "service_name": stream["grpcSettings"]["serviceName"]
        })),
        Some("httpupgrade") => {
            let mut tr = json!({
                "type": "httpupgrade",
                "path": stream["httpupgradeSettings"]["path"]
            });
            if let Some(h) = stream["httpupgradeSettings"]["host"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                tr["host"] = json!(h);
            }
            Some(tr)
        }
        Some("xhttp") => {
            let mut tr = json!({
                "type": "http",
                "path": stream["xhttpSettings"]["path"]
            });
            if let Some(h) = stream["xhttpSettings"]["host"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                tr["host"] = json!([h]);
            }
            Some(tr)
        }
        _ => None,
    }
}

/// Convert a rendered Xray outbound JSON object into a sing-box outbound object.
pub fn singbox_node(name: &str, o: &Value, host: Option<&Host>) -> Value {
    let protocol = o["protocol"].as_str().unwrap_or("vless");
    let settings = &o["settings"];
    let stream = &o["streamSettings"];

    let mut node = match protocol {
        "vless" => {
            let (address, port, uuid, _, flow) = vless_endpoint(o);
            let mut n = json!({
                "type": "vless",
                "tag": name,
                "server": address,
                "server_port": port,
                "uuid": uuid
            });
            if let Some(f) = flow.as_str().filter(|v| !v.is_empty()) {
                let normalized = f.strip_suffix("-udp443").unwrap_or(f);
                n["flow"] = json!(normalized);
            }
            n
        }
        "vmess" => json!({
            "type": "vmess",
            "tag": name,
            "server": settings["address"],
            "server_port": settings["port"],
            "uuid": settings["id"],
            "security": "auto",
            "alter_id": 0
        }),
        "trojan" => json!({
            "type": "trojan",
            "tag": name,
            "server": settings["address"],
            "server_port": settings["port"],
            "password": settings["password"]
        }),
        "shadowsocks" => json!({
            "type": "shadowsocks",
            "tag": name,
            "server": settings["address"],
            "server_port": settings["port"],
            "method": settings["method"],
            "password": settings["password"]
        }),
        "hysteria" | "hysteria2" => {
            let mut hy = json!({
                "type": "hysteria2",
                "tag": name,
                "server": settings["address"],
                "server_port": settings["port"],
                "password": stream["hysteriaSettings"]["auth"]
            });
            if let Some(pw) = extract_salamander_password(stream) {
                hy["obfs"] = json!({
                    "type": "salamander",
                    "password": pw
                });
            }
            if let Some(up) = stream["finalmask"]["quicParams"]["brutalUp"]
                .as_str()
                .and_then(parse_mbps_u32)
            {
                hy["up_mbps"] = json!(up);
            }
            if let Some(down) = stream["finalmask"]["quicParams"]["brutalDown"]
                .as_str()
                .and_then(parse_mbps_u32)
            {
                hy["down_mbps"] = json!(down);
            }
            if let Some(ports) = stream["hysteriaSettings"]["udphop"]["port"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                let server_ports: Vec<String> = ports
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|seg| {
                        if seg.contains('-') {
                            seg.replace('-', ":")
                        } else {
                            format!("{seg}:{seg}")
                        }
                    })
                    .collect();
                if !server_ports.is_empty() {
                    hy["server_ports"] = json!(server_ports);
                }
            }
            if let Some(iv) = stream["hysteriaSettings"]["udphop"]["interval"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                let trimmed = iv.trim();
                let formatted = if trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    format!("{trimmed}s")
                } else {
                    trimmed.to_owned()
                };
                hy["hop_interval"] = json!(formatted);
            }
            hy
        }
        other => json!({
            "type": other,
            "tag": name,
            "server": settings["address"],
            "server_port": settings["port"]
        }),
    };

    if protocol != "shadowsocks"
        && let Some(tls) = singbox_tls(stream, host)
    {
        node["tls"] = tls;
    }
    if !matches!(protocol, "shadowsocks" | "hysteria" | "hysteria2")
        && let Some(tr) = singbox_transport(stream)
    {
        node["transport"] = tr;
    }
    node
}

/// Render a complete sing-box JSON subscription configuration for node-default clients.
pub fn singbox_config_doc(c: &Config, s: &Secrets) -> Result<Value, DomainError> {
    let profiles = render_profiles(c, s)?;
    let mut tags = Vec::new();
    let mut proxy_outbounds = Vec::new();
    if let Some(arr) = profiles["profiles"].as_array() {
        for item in arr {
            let outbound = &item["outbound"];
            if outbound["protocol"] == "wireguard" || outbound["streamSettings"]["network"] == "kcp"
            {
                continue;
            }
            let name = item["name"].as_str().unwrap_or("node").to_owned();
            tags.push(name.clone());
            proxy_outbounds.push(singbox_node(&name, outbound, None));
        }
    }

    let mut selector_choices = Vec::with_capacity(tags.len() + 1);
    if !tags.is_empty() {
        selector_choices.push("auto".to_owned());
    }
    selector_choices.extend(tags.iter().cloned());

    let mut outbounds = vec![json!({
        "type": "selector",
        "tag": "proxy",
        "outbounds": selector_choices
    })];
    if !tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto",
            "outbounds": tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m"
        }));
    }
    outbounds.extend(proxy_outbounds);
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    Ok(json!({
        "log": { "level": "warn" },
        "outbounds": outbounds,
        "route": { "final": "proxy" }
    }))
}

/// Render a standard WireGuard `.conf` client profile for a WireGuard `(host, address)` target.
pub fn render_wireguard_client_conf(
    c: &Config,
    s: &Secrets,
    host: &Host,
    address: &str,
) -> Result<String, DomainError> {
    let target = Catalogue::resolve_inbound_target(c, &host.inbound)
        .ok_or_else(|| DomainError::validation("host references an unknown inbound"))?;
    if target.protocol != Protocol::Wireguard {
        return Err(DomainError::validation(
            "wireguard client config export requires a wireguard inbound",
        ));
    }
    let target_uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    let server_priv = resolve_inbound_wg_private_key(s, target_uid);
    let server_pub = wg_public_key_from_private(&server_priv)?;
    let (client_priv, _) = derive_wg_client_keypair(s, &target.id)?;
    let ps = target.protocol_settings.as_ref();
    let addr_line =
        derive_wg_client_addresses(ps.map(|p| p.wg_addresses.as_slice()).unwrap_or(&[])).join(", ");
    let dns = ps
        .and_then(|p| p.wg_remote_dns.as_deref())
        .filter(|v| !v.is_empty())
        .unwrap_or("1.1.1.1");
    let mtu = ps.and_then(|p| p.wg_mtu).unwrap_or(1420);
    let fallback_port = host.fallback_port(c, &target, Security::None);
    let (addr_host, addr_port) = parse_host_address_entry(address, fallback_port)?;
    let endpoint = format_uri_authority(&addr_host, addr_port);

    let mut conf = format!(
        "[Interface]\nPrivateKey = {client_priv}\nAddress = {addr_line}\nDNS = {dns}\nMTU = {mtu}\n\n[Peer]\nPublicKey = {server_pub}\n"
    );
    if let Some(psk) = ps
        .and_then(|p| p.wg_peers.first())
        .and_then(|peer| peer.pre_shared_key.as_deref())
        .filter(|v| !v.is_empty())
    {
        conf.push_str(&format!("PresharedKey = {psk}\n"));
    }
    conf.push_str(&format!(
        "Endpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
    ));
    Ok(conf)
}

/// Render a complete sing-box JSON subscription configuration for a `SubscriptionClientView`.
pub fn singbox_config_doc_for_client(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
) -> Result<Value, DomainError> {
    let expanded = expand_client_outbounds(c, s, client, false)?;
    let mut tags = Vec::with_capacity(expanded.len());
    let mut proxy_outbounds = Vec::with_capacity(expanded.len());
    for (name, outbound, host, _) in expanded {
        if outbound["protocol"] == "wireguard" || outbound["streamSettings"]["network"] == "kcp" {
            continue;
        }
        tags.push(name.clone());
        proxy_outbounds.push(singbox_node(&name, &outbound, Some(&host)));
    }

    let mut selector_choices = Vec::with_capacity(tags.len() + 1);
    if !tags.is_empty() {
        selector_choices.push("auto".to_owned());
    }
    selector_choices.extend(tags.iter().cloned());

    let mut outbounds = vec![json!({
        "type": "selector",
        "tag": "proxy",
        "outbounds": selector_choices
    })];
    if !tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto",
            "outbounds": tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m"
        }));
    }
    outbounds.extend(proxy_outbounds);
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    Ok(json!({
        "log": { "level": "warn" },
        "outbounds": outbounds,
        "route": { "final": "proxy" }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use nodectl_contracts::config::{
        Clients, Config, EncryptionPair, EncryptionSecrets, Node, Ports, Reality, Runtime, Tls,
        Transport, Vless, Warp, Website, Ws, Xhttp,
    };
    use std::collections::BTreeMap;

    fn sample_config(encrypted: bool) -> (Config, Secrets) {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        fp.insert("firefox".into(), 3);
        let cfg = Config {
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
            vless: encrypted.then_some(Vless { encryption: true }),
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: true,
            preset: Some("dmit".into()),
            policy: None,
            edge: None,
            xray: None,
        };
        let pair = |seed: u8| EncryptionPair {
            decryption: format!(
                "mlkem768x25519plus.native.600s.{}",
                URL_SAFE_NO_PAD.encode([seed; 64])
            ),
            encryption: format!(
                "mlkem768x25519plus.native.0rtt.{}",
                URL_SAFE_NO_PAD.encode([seed; 1184])
            ),
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: encrypted.then(|| EncryptionSecrets {
                xhttp: pair(1),
                ws: pair(2),
                reality: pair(3),
            }),
            upstreams: Default::default(),
            inbounds: Default::default(),
        };
        (cfg, secrets)
    }

    #[test]
    fn exports_complete_mihomo_v1_19_options_and_flat_xray_v26_12_outbounds() {
        let (cfg, secrets) = sample_config(false);
        let profiles = render_profiles(&cfg, &secrets).unwrap();
        let arr = profiles["profiles"].as_array().unwrap();
        // Flat Xray v26.12.22+ settings (no legacy `vnext`).
        for item in arr {
            let settings = &item["outbound"]["settings"];
            assert!(settings.get("vnext").is_none());
            assert_eq!(settings["address"], "speedtest.example.com");
            assert!(settings["id"].is_string());
        }

        let yaml_bytes = mihomo_proxies_yaml(&cfg, &secrets).unwrap();
        let yaml_str = std::str::from_utf8(&yaml_bytes).unwrap();
        assert!(
            yaml_str.starts_with("proxies:\n"),
            "mihomo_proxies_yaml must emit structured YAML (not JSON), got: {yaml_str}"
        );
        assert!(!yaml_str.trim_start().starts_with('{'));

        let doc = mihomo_proxies_doc(&cfg, &secrets).unwrap();
        let proxies = doc["proxies"].as_array().unwrap();

        let xhttp = proxies
            .iter()
            .find(|p| p["name"] == "xhttp-chrome")
            .unwrap();
        assert_eq!(xhttp["xhttp-opts"]["path"], cfg.transport.xhttp.path);
        assert_eq!(xhttp["xhttp-opts"]["mode"], "stream-one");
        assert_eq!(xhttp["xhttp-opts"]["host"], "speedtest.example.com");
        assert_eq!(xhttp["alpn"], json!(["h2", "http/1.1"]));
        assert!(xhttp.get("encryption").is_none());
        assert!(xhttp.get("flow").is_none());

        let ws = proxies.iter().find(|p| p["name"] == "ws").unwrap();
        assert_eq!(ws["ws-opts"]["path"], cfg.transport.ws.path);
        assert_eq!(ws["ws-opts"]["headers"]["Host"], "speedtest.example.com");
        assert_eq!(ws["alpn"], json!(["http/1.1"]));

        let reality = proxies.iter().find(|p| p["name"] == "reality").unwrap();
        assert_eq!(reality["client-fingerprint"], "chrome");
        assert_eq!(reality["reality-opts"]["support-x25519mlkem768"], true);
        assert_eq!(reality["xhttp-opts"]["path"], cfg.transport.reality.path);
        assert!(reality.get("alpn").is_none());
        // No non-chrome REALITY variants that lack PQ key share in Mihomo uTLS.
        assert!(!proxies.iter().any(|p| p["name"] == "reality-firefox"));

        let weighted_bytes = mihomo_weighted_yaml(&cfg, &secrets, None).unwrap();
        let weighted_yaml = std::str::from_utf8(&weighted_bytes).unwrap();
        assert!(
            !weighted_yaml.trim_start().starts_with('{'),
            "mihomo_weighted_yaml must emit pure block YAML, not pretty-printed JSON"
        );
        assert!(weighted_yaml.contains("proxy-groups:\n"));
        assert!(weighted_yaml.contains("strategy: round-robin"));

        let weighted = mihomo_weighted_doc(&cfg, &secrets, None).unwrap();
        assert_eq!(weighted["mode"], "rule");
        assert_eq!(weighted["proxy-groups"][0]["name"], "nodectl");
        assert_eq!(weighted["proxy-groups"][1]["type"], "load-balance");
    }

    #[test]
    fn emits_vless_encryption_and_vision_flow_when_enabled() {
        let (cfg, secrets) = sample_config(true);
        let yaml_bytes = mihomo_proxies_yaml(&cfg, &secrets).unwrap();
        assert!(
            std::str::from_utf8(&yaml_bytes)
                .unwrap()
                .starts_with("proxies:\n")
        );
        let doc = mihomo_proxies_doc(&cfg, &secrets).unwrap();
        let xhttp = doc["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "xhttp-chrome")
            .unwrap();
        assert!(
            xhttp["encryption"]
                .as_str()
                .unwrap()
                .starts_with("mlkem768x25519plus.native.0rtt.")
        );
        assert_eq!(xhttp["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn swrr_2d_gcd_dmit_80_15_5_x_5_3_2_1_yields_exact_period_220_and_sub_one_discrepancy() {
        let (mut cfg, secrets) = sample_config(false);
        cfg.clients.fingerprint_weights = BTreeMap::from([
            ("chrome".into(), 5),
            ("firefox".into(), 3),
            ("ios".into(), 2),
            ("qq".into(), 1),
        ]);
        let doc = mihomo_weighted_doc(&cfg, &secrets, None).unwrap();
        let slots: Vec<String> = doc["proxy-groups"][1]["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();

        // Raw weights: 400, 240, 160, 80, 165, 55 -> GCD = 5 -> 80 + 48 + 32 + 16 + 33 + 11 = 220.
        assert_eq!(slots.len(), 220);

        let expected = BTreeMap::from([
            ("xhttp-chrome", 80usize),
            ("xhttp-firefox", 48),
            ("xhttp-ios", 32),
            ("xhttp-qq", 16),
            ("ws", 33),
            ("reality", 11),
        ]);
        for (&id, &exp_count) in &expected {
            let actual = slots.iter().filter(|s| s.as_str() == id).count();
            assert_eq!(actual, exp_count, "exact slot count mismatch for {id}");
        }

        // Verify prefix discrepancy `|count_k(t) - t * w_k / P| < 1.0` across all prefixes 1..=220.
        let p = slots.len() as f64;
        let mut counts: BTreeMap<&str, usize> = expected.keys().map(|&k| (k, 0usize)).collect();
        for (step_idx, chosen) in slots.iter().enumerate() {
            let t = (step_idx + 1) as f64;
            *counts.get_mut(chosen.as_str()).unwrap() += 1;
            for (&id, &w) in &expected {
                let ideal = t * (w as f64) / p;
                let diff = (counts[id] as f64 - ideal).abs();
                assert!(
                    diff < 1.0,
                    "prefix discrepancy >= 1.0 at step {}: id={id}, actual={}, ideal={ideal:.4}, diff={diff:.4}",
                    step_idx + 1,
                    counts[id]
                );
            }
        }
    }

    #[test]
    fn swrr_2d_gcd_filters_empty_buckets_with_zero_credit_leak() {
        let buckets = [
            SwrrBucket {
                protocol_weight: 80,
                entries: Vec::new(), // Empty bucket must NOT leak 80 credits per tick!
            },
            SwrrBucket {
                protocol_weight: 15,
                entries: vec![("ws".into(), 1), ("dead-zero".into(), 0)],
            },
            SwrrBucket {
                protocol_weight: 5,
                entries: vec![("reality".into(), 1)],
            },
        ];
        let slots = schedule_2d_gcd_swrr(&buckets, SWRR_MAX_PERIOD);
        // 15 : 5 reduced by GCD 5 -> exact period 4 (3 ws, 1 reality).
        assert_eq!(slots.len(), 4);
        assert_eq!(slots.iter().filter(|s| s.as_str() == "ws").count(), 3);
        assert_eq!(slots.iter().filter(|s| s.as_str() == "reality").count(), 1);
    }

    #[test]
    fn swrr_2d_gcd_apportions_prime_weights_exceeding_256_with_min_one_floor() {
        let buckets = [
            SwrrBucket {
                protocol_weight: 997,
                entries: vec![("alpha".into(), 1)],
            },
            SwrrBucket {
                protocol_weight: 101,
                entries: vec![("beta".into(), 1)],
            },
            SwrrBucket {
                protocol_weight: 1,
                entries: vec![("tiny".into(), 1)],
            },
        ];
        // Raw total = 1099 (coprime, > 256). Must cap at <= 256 while guaranteeing `tiny >= 1`.
        let slots = schedule_2d_gcd_swrr(&buckets, SWRR_MAX_PERIOD);
        assert!(slots.len() <= 256 && !slots.is_empty());
        let alpha = slots.iter().filter(|s| s.as_str() == "alpha").count();
        let beta = slots.iter().filter(|s| s.as_str() == "beta").count();
        let tiny = slots.iter().filter(|s| s.as_str() == "tiny").count();
        assert!(tiny >= 1, "active positive-weight entry must get >= 1 slot");
        assert!(alpha > beta && beta > tiny);

        // Balanced prime weights [101, 103, 107] (sum 311 > 256) -> exact Hamilton [83, 85, 88], sum 256.
        let prime_buckets = [
            SwrrBucket {
                protocol_weight: 101,
                entries: vec![("p1".into(), 1)],
            },
            SwrrBucket {
                protocol_weight: 103,
                entries: vec![("p2".into(), 1)],
            },
            SwrrBucket {
                protocol_weight: 107,
                entries: vec![("p3".into(), 1)],
            },
        ];
        let prime_slots = schedule_2d_gcd_swrr(&prime_buckets, SWRR_MAX_PERIOD);
        assert_eq!(prime_slots.len(), 256);
        assert_eq!(
            prime_slots.iter().filter(|s| s.as_str() == "p1").count(),
            83
        );
        assert_eq!(
            prime_slots.iter().filter(|s| s.as_str() == "p2").count(),
            85
        );
        assert_eq!(
            prime_slots.iter().filter(|s| s.as_str() == "p3").count(),
            88
        );
    }

    #[test]
    fn swrr_2d_gcd_breaks_ties_by_lexicographically_smallest_canonical_id() {
        let forward = [SwrrBucket {
            protocol_weight: 10,
            entries: vec![("zeta".into(), 1), ("alpha".into(), 1), ("mu".into(), 1)],
        }];
        let reversed = [SwrrBucket {
            protocol_weight: 10,
            entries: vec![("alpha".into(), 1), ("mu".into(), 1), ("zeta".into(), 1)],
        }];
        let slots_a = schedule_2d_gcd_swrr(&forward, SWRR_MAX_PERIOD);
        let slots_b = schedule_2d_gcd_swrr(&reversed, SWRR_MAX_PERIOD);
        // Equal weights [1, 1, 1] must pick "alpha", then "mu", then "zeta" (never reverse max_by_key "zeta"!).
        assert_eq!(slots_a, vec!["alpha", "mu", "zeta"]);
        assert_eq!(slots_a, slots_b);
    }

    #[test]
    fn p1_5_and_p1_6_non_xray_host_skipped_and_mihomo_cert_pinning_emitted() {
        use nodectl_contracts::catalogue::{
            Catalogue, HostSecurity, Inbound, IpVersion, Listener, Protocol, Security,
            Transport as CatTransport,
        };
        use std::collections::BTreeSet;

        let (mut cfg, secrets) = sample_config(false);
        let wg_ib_id = "11111111-1111-4111-8111-111111111111".parse().unwrap();
        let tr_ib_id = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let wg_host_id = "33333333-3333-4333-8333-333333333333".parse().unwrap();
        let vless_host_id = "44444444-4444-4444-8444-444444444444".parse().unwrap();
        let tr_host_id = "55555555-5555-4555-8555-555555555555".parse().unwrap();

        let pcs_upper = "AABBCCDD".repeat(8);
        let pcs_lower = pcs_upper.to_ascii_lowercase();

        let mut cat = Catalogue::default();
        cat.inbounds.insert(
            wg_ib_id,
            Inbound {
                remark: "tuic".into(),
                protocol: Protocol::Tuic,
                path: String::new(),
                port: 51820,
                enabled: true,
                transport: Some(CatTransport::Tuic),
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
            },
        );
        cat.inbounds.insert(
            tr_ib_id,
            Inbound {
                remark: "trojan-tls".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 10445,
                enabled: true,
                transport: Some(CatTransport::Raw),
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
            },
        );

        let wg_host = Host {
            remark: "wg-edge".into(),
            description: String::new(),
            node: "local".into(),
            inbound: wg_ib_id.to_string(),
            addresses: vec!["203.0.113.10".into()],
            port: 51820,
            tags: vec![],
            enabled: true,
            sni: String::new(),
            alpn: vec![],
            host_header: String::new(),
            path: String::new(),
            fingerprint: String::new(),
            order: 5,
            mihomo_ip_version: IpVersion::Dual,
            mihomo_udp: true,
            formats: BTreeSet::from([Format::Xray, Format::Mihomo]),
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
        let vless_host = Host {
            remark: "vless-pinned".into(),
            inbound: "xhttp".into(),
            addresses: vec!["speedtest.example.com".into()],
            port: 443,
            order: 10,
            pinned_peer_cert_sha256: Some(pcs_upper.clone()),
            ..wg_host.clone()
        };
        let tr_host = Host {
            remark: "trojan-pinned".into(),
            inbound: tr_ib_id.to_string(),
            addresses: vec!["speedtest.example.com".into()],
            port: 10445,
            order: 20,
            pinned_peer_cert_sha256: Some(pcs_upper),
            ..wg_host.clone()
        };

        cat.hosts.insert(wg_host_id, wg_host.clone());
        cat.hosts.insert(vless_host_id, vless_host);
        cat.hosts.insert(tr_host_id, tr_host);
        cfg.management = Some(cat);

        // P1-5: Direct render_host_outbound on WireGuard must fail instead of emitting broken VLESS
        let err =
            render_host_outbound(&cfg, &secrets, &wg_host, "203.0.113.10", "wg-edge").unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        // P1-5: render_profiles & mihomo_proxies_doc skip WireGuard cleanly without aborting valid hosts
        let profiles = render_profiles(&cfg, &secrets).unwrap();
        let prof_arr = profiles["profiles"].as_array().unwrap();
        assert_eq!(prof_arr.len(), 2);
        assert!(prof_arr.iter().all(|p| p["name"] != "wg-edge"));

        let mihomo = mihomo_proxies_doc(&cfg, &secrets).unwrap();
        let proxies = mihomo["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 2);
        assert!(proxies.iter().all(|p| p["name"] != "wg-edge"));

        // P1-6: Both mihomo_node (VLESS TLS) and mihomo_managed_node (Trojan TLS) set lowercase fingerprint
        let vless_proxy = proxies
            .iter()
            .find(|p| p["name"] == "vless-pinned")
            .unwrap();
        assert_eq!(vless_proxy["fingerprint"], pcs_lower);

        let trojan_proxy = proxies
            .iter()
            .find(|p| p["name"] == "trojan-pinned")
            .unwrap();
        assert_eq!(trojan_proxy["fingerprint"], pcs_lower);
    }

    #[test]
    fn mihomo_export_respects_hidden_remark_template_and_sub_sort_mode() {
        use nodectl_contracts::catalogue::{
            SubSortMode, seed_default_hosts, seed_host_uuid, seed_inbound_uuid,
        };

        let (mut cfg, secrets) = sample_config(false);
        seed_default_hosts(&mut cfg, false);
        let xhttp_id = seed_host_uuid("xhttp:chrome");
        let ws_id = seed_host_uuid("ws:default");
        let reality_id = seed_host_uuid("reality:default");
        assert!(seed_inbound_uuid("xhttp").to_string() < seed_inbound_uuid("reality").to_string());

        {
            let m = cfg.management.as_mut().unwrap();
            m.sub_sort_mode = SubSortMode::InboundGrouped;
            // Hide ws and non-chrome xhttp hosts so only reality and xhttp:chrome remain
            for (id, h) in m.hosts.iter_mut() {
                if *id != xhttp_id && *id != reality_id {
                    h.hidden = true;
                }
            }
            assert!(m.hosts[&ws_id].hidden);
            let xh = m.hosts.get_mut(&xhttp_id).unwrap();
            xh.order = 90;
            xh.remark_template = Some("[{PROTOCOL}] {REMARK}".into());
            m.hosts.get_mut(&reality_id).unwrap().order = 10;
        }

        let nodes = mihomo_nodes(&cfg, &secrets).unwrap();
        assert_eq!(
            nodes.len(),
            2,
            "hidden hosts must be excluded from mihomo_nodes"
        );
        assert_eq!(nodes[0]["name"], "[vless] xhttp-chrome");
        assert_eq!(nodes[1]["name"], "reality");

        let weighted = mihomo_weighted_doc(&cfg, &secrets, None).unwrap();
        let proxies = weighted["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["name"], "[vless] xhttp-chrome");
    }

    #[test]
    fn disabled_inbound_is_omitted_and_empty_materialized_hosts_do_not_resurrect() {
        use nodectl_contracts::catalogue::{
            materialize_legacy_v1_into_catalogue, seed_inbound_uuid,
        };

        let (mut cfg, secrets) = sample_config(false);
        materialize_legacy_v1_into_catalogue(&mut cfg);
        let ws_id = seed_inbound_uuid("ws");
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&ws_id)
            .unwrap()
            .enabled = false;

        let profiles = render_profiles(&cfg, &secrets).unwrap();
        let prof_arr = profiles["profiles"].as_array().unwrap();
        assert!(
            prof_arr.iter().all(|p| p["name"] != "ws"),
            "disabled ws inbound must be omitted from render_profiles"
        );
        assert!(!prof_arr.is_empty());

        let nodes = mihomo_nodes(&cfg, &secrets).unwrap();
        assert!(
            nodes.iter().all(|p| p["name"] != "ws"),
            "disabled ws inbound must be omitted from mihomo_nodes"
        );
        let weighted = mihomo_weighted_doc(&cfg, &secrets, None).unwrap();
        assert!(
            weighted["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p["name"] != "ws")
        );

        // Clearing all hosts on a materialized catalogue synthesizes Direct Host fallbacks for
        // surviving enabled inbounds (omitting disabled `ws` and never resurrecting v1 defaults).
        cfg.management.as_mut().unwrap().hosts.clear();
        let fallback_profiles = render_profiles(&cfg, &secrets).unwrap();
        let fb_arr = fallback_profiles["profiles"].as_array().unwrap();
        assert_eq!(fb_arr.len(), 2, "only enabled xhttp + reality direct hosts");
        assert!(fb_arr.iter().all(|p| p["name"] != "ws"));
        assert_eq!(mihomo_nodes(&cfg, &secrets).unwrap().len(), 2);

        // Clearing all inbounds too emits completely empty lists (no v1 resurrection).
        cfg.management.as_mut().unwrap().inbounds.clear();
        let empty_profiles = render_profiles(&cfg, &secrets).unwrap();
        assert!(empty_profiles["profiles"].as_array().unwrap().is_empty());
        assert!(mihomo_nodes(&cfg, &secrets).unwrap().is_empty());
        let empty_weighted = mihomo_weighted_doc(&cfg, &secrets, None).unwrap();
        assert!(empty_weighted["proxies"].as_array().unwrap().is_empty());
        assert!(compute_swrr_shares(&cfg, &secrets).unwrap().is_empty());
    }

    #[test]
    fn client_export_supports_direct_host_fallback_and_singbox_mihomo_xray() {
        use nodectl_contracts::{
            catalogue::{
                Catalogue, Inbound, Listener, Protocol, Security, Transport as CatTransport,
            },
            ports::{ProxyAuthMode, SubscriptionClientView},
        };

        let (mut cfg, secrets) = sample_config(false);
        let ib_ss22_id = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let mut cat = Catalogue {
            materialized_builtins: true,
            ..Default::default()
        };
        cat.inbounds.insert(
            ib_ss22_id,
            Inbound {
                remark: "ss22-standalone".into(),
                protocol: Protocol::Shadowsocks2022,
                path: String::new(),
                port: 10446,
                enabled: true,
                transport: Some(CatTransport::Raw),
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
        );
        cfg.management = Some(cat);

        let client = SubscriptionClientView {
            account_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".parse().unwrap(),
            name: "Bob".into(),
            auth_mode: ProxyAuthMode::Direct,
            uuid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".parse().unwrap(),
            password: "bob-pass".into(),
            flow: None,
            sub_id: "sub_bob".into(),
            enabled: true,
            active: true,
            groups: Vec::new(),
            inbounds: Vec::new(),
            used_up_bytes: 0,
            used_down_bytes: 0,
            quota_bytes: None,
            expires_at: None,
            external_links: Vec::new(),
        };

        let expected_user_key = derive_ss2022_user_key("bob-pass", "2022-blake3-aes-128-gcm");

        let sb = singbox_config_doc_for_client(&cfg, &secrets, &client).unwrap();
        let outbounds = sb["outbounds"].as_array().unwrap();
        let ss_ob = outbounds
            .iter()
            .find(|o| o["type"] == "shadowsocks")
            .expect("sing-box must include synthesized Direct Host for standalone SS-2022");
        assert_eq!(ss_ob["tag"], "ss22-standalone");
        assert_eq!(ss_ob["server_port"], 10446);
        assert!(
            ss_ob["password"]
                .as_str()
                .unwrap()
                .ends_with(&format!(":{expected_user_key}"))
        );

        let mihomo_yaml = String::from_utf8(
            mihomo_weighted_yaml_for_client(&cfg, &secrets, &client, None).unwrap(),
        )
        .unwrap();
        assert!(mihomo_yaml.contains("ss22-standalone"));
        assert!(mihomo_yaml.contains(&expected_user_key));

        let xray = xray_profiles_for_client(&cfg, &secrets, &client).unwrap();
        assert_eq!(xray["profiles"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn client_export_gates_vless_flow_to_raw_tls_or_reality_and_supports_ss_2022_method_parity() {
        use nodectl_contracts::{
            catalogue::{
                Catalogue, Inbound, Listener, Protocol, Security, Transport as CatTransport,
            },
            ports::{ProxyAuthMode, SubscriptionClientView},
        };

        let (mut cfg, mut secrets) = sample_config(false);
        let ib_ws_id = "11111111-1111-4111-8111-111111111111".parse().unwrap();
        let ib_raw_tls_id = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let ib_ss_2022_id = "33333333-3333-4333-8333-333333333333".parse().unwrap();

        let make_ib =
            |remark: &str, protocol, transport, security, listener, port, path: &str| Inbound {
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
            };

        let mut cat = Catalogue {
            materialized_builtins: true,
            ..Default::default()
        };
        cat.inbounds.insert(
            ib_ws_id,
            make_ib(
                "vless-ws",
                Protocol::Vless,
                CatTransport::Ws,
                Security::Tls,
                Listener::SharedHttps,
                0,
                "/ws",
            ),
        );
        cat.inbounds.insert(
            ib_raw_tls_id,
            make_ib(
                "vless-raw-tls",
                Protocol::Vless,
                CatTransport::Raw,
                Security::Tls,
                Listener::Dedicated,
                10443,
                "",
            ),
        );
        cat.inbounds.insert(
            ib_ss_2022_id,
            make_ib(
                "ss-with-2022-method",
                Protocol::Shadowsocks,
                CatTransport::Raw,
                Security::None,
                Listener::Dedicated,
                10444,
                "",
            ),
        );
        secrets.inbounds.entry(ib_ss_2022_id).or_default().ss_method =
            Some("2022-blake3-aes-256-gcm".into());
        cfg.management = Some(cat);

        let client = SubscriptionClientView {
            account_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".parse().unwrap(),
            name: "Carol".into(),
            auth_mode: ProxyAuthMode::Direct,
            uuid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".parse().unwrap(),
            password: "carol-pass".into(),
            flow: Some("xtls-rprx-vision".into()),
            sub_id: "sub_carol".into(),
            enabled: true,
            active: true,
            groups: Vec::new(),
            inbounds: Vec::new(),
            used_up_bytes: 0,
            used_down_bytes: 0,
            quota_bytes: None,
            expires_at: None,
            external_links: Vec::new(),
        };

        let xray = xray_profiles_for_client(&cfg, &secrets, &client).unwrap();
        let profiles = xray["profiles"].as_array().unwrap();
        let ws_prof = profiles.iter().find(|p| p["name"] == "vless-ws").unwrap();
        assert!(
            ws_prof["outbound"]["settings"].get("flow").is_none(),
            "VLESS WS outbound must NOT emit flow"
        );
        let raw_prof = profiles
            .iter()
            .find(|p| p["name"] == "vless-raw-tls")
            .unwrap();
        assert_eq!(raw_prof["outbound"]["settings"]["flow"], "xtls-rprx-vision");

        let expected_user_key = derive_ss2022_user_key("carol-pass", "2022-blake3-aes-256-gcm");
        let ss_prof = profiles
            .iter()
            .find(|p| p["name"] == "ss-with-2022-method")
            .unwrap();
        assert_eq!(
            ss_prof["outbound"]["settings"]["method"],
            "2022-blake3-aes-256-gcm"
        );
        assert!(
            ss_prof["outbound"]["settings"]["password"]
                .as_str()
                .unwrap()
                .ends_with(&format!(":{expected_user_key}")),
            "Protocol::Shadowsocks with 2022-blake3-* must derive SIP022 server_psk:user_psk"
        );
    }

    #[test]
    fn wave_f_exporters_wireguard_mkcp_hy2_salamander_singbox_and_no_allow_insecure() {
        use nodectl_contracts::{
            catalogue::{
                Catalogue, HostSecurity, HysteriaCongestion, Inbound, InboundProtocolSettings,
                InboundTransportSettings, IpVersion, Listener, MkcpHeaderType, Protocol, Security,
                Transport as CatTransport, materialize_legacy_v1_into_catalogue,
            },
            config::InboundSecret,
        };

        let (mut cfg, mut secrets) = sample_config(false);
        materialize_legacy_v1_into_catalogue(&mut cfg);

        // No deprecated allowInsecure in legacy or host outbounds
        let xhttp_out = crate::engine::render_outbound(&cfg, &secrets, "xhttp", "chrome").unwrap();
        assert!(
            xhttp_out["streamSettings"]["tlsSettings"]
                .get("allowInsecure")
                .is_none()
        );

        let wg_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1".parse().unwrap();
        let hy2_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2".parse().unwrap();
        let kcp_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3".parse().unwrap();
        let exp_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4".parse().unwrap();

        let mk_ib = |remark: &str, protocol, transport, security, port| Inbound {
            remark: remark.into(),
            protocol,
            path: String::new(),
            port,
            enabled: true,
            transport: Some(transport),
            security: Some(security),
            listener: Some(Listener::Dedicated),
            xhttp_mode: None,
            flow: None,
            vless_encryption: None,
            fallback_parent: None,
            expires: None,
            tunnel: None,
            tun: None,
            sniffing: None,
            tag: Some(remark.into()),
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

        let mut wg_ib = mk_ib(
            "wg-standalone",
            Protocol::Wireguard,
            CatTransport::Wireguard,
            Security::None,
            51820,
        );
        wg_ib.protocol_settings = Some(InboundProtocolSettings {
            wg_mtu: Some(1380),
            wg_addresses: vec!["10.77.0.2/32".into()],
            wg_reserved: Some([9, 8, 7]),
            wg_remote_dns: Some("9.9.9.9".into()),
            ..Default::default()
        });
        secrets.inbounds.insert(
            wg_id,
            InboundSecret {
                wg_private_key: Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into()),
                ..Default::default()
            },
        );

        let mut hy2_ib = mk_ib(
            "hy2-obfs",
            Protocol::Hysteria2,
            CatTransport::Hysteria,
            Security::Tls,
            10444,
        );
        hy2_ib.protocol_settings = Some(InboundProtocolSettings {
            hy2_salamander_password: Some("sal-secret".into()),
            hy2_udphop: Some(nodectl_contracts::catalogue::HysteriaUdphop {
                ports: "20000-25000".into(),
                interval: Some("30".into()),
            }),
            hy2_congestion: Some(HysteriaCongestion::Brutal),
            hy2_brutal_up_mbps: Some(50),
            hy2_brutal_down_mbps: Some(150),
            ..Default::default()
        });

        let mut kcp_ib = mk_ib(
            "kcp-vless",
            Protocol::Vless,
            CatTransport::Mkcp,
            Security::None,
            10445,
        );
        kcp_ib.transport_settings = Some(InboundTransportSettings {
            kcp_mtu: Some(1350),
            kcp_header_type: Some(MkcpHeaderType::Srtp),
            kcp_seed: Some("seed-123".into()),
            ..Default::default()
        });

        let mut exp_ib = mk_ib(
            "expired-trojan",
            Protocol::Trojan,
            CatTransport::Raw,
            Security::Tls,
            10446,
        );
        exp_ib.expires = Some(1);

        let m = cfg.management.as_mut().unwrap();
        m.inbounds.insert(wg_id, wg_ib);
        m.inbounds.insert(hy2_id, hy2_ib);
        m.inbounds.insert(kcp_id, kcp_ib);
        m.inbounds.insert(exp_id, exp_ib);

        // render_profiles includes Direct Host fallback for standalone wg/hy2/kcp and omits expired
        let profiles = render_profiles(&cfg, &secrets).unwrap();
        let arr = profiles["profiles"].as_array().unwrap();
        assert!(arr.iter().all(|p| p["name"] != "expired-trojan"));

        let wg_prof = arr.iter().find(|p| p["name"] == "wg-standalone").unwrap();
        assert_eq!(wg_prof["outbound"]["protocol"], "wireguard");
        assert_eq!(wg_prof["outbound"]["settings"]["mtu"], 1380);
        assert_eq!(
            wg_prof["outbound"]["settings"]["reserved"],
            json!([9, 8, 7])
        );

        let hy2_prof = arr.iter().find(|p| p["name"] == "hy2-obfs").unwrap();
        assert_eq!(
            hy2_prof["outbound"]["streamSettings"]["hysteriaSettings"]["udphop"]["port"],
            "20000-25000"
        );
        assert_eq!(
            hy2_prof["outbound"]["streamSettings"]["hysteriaSettings"]["udphop"]["interval"],
            "30"
        );
        assert_eq!(
            hy2_prof["outbound"]["streamSettings"]["finalmask"]["udp"][0]["type"],
            "salamander"
        );
        assert!(
            hy2_prof["outbound"]["streamSettings"]["tlsSettings"]
                .get("allowInsecure")
                .is_none()
        );

        let kcp_prof = arr.iter().find(|p| p["name"] == "kcp-vless").unwrap();
        assert_eq!(
            kcp_prof["outbound"]["streamSettings"]["kcpSettings"]["mtu"],
            1350
        );
        assert_eq!(
            kcp_prof["outbound"]["streamSettings"]["finalmask"]["udp"][0]["type"],
            "mkcp-aes128gcm"
        );
        assert_eq!(
            kcp_prof["outbound"]["streamSettings"]["finalmask"]["udp"][0]["settings"]["password"],
            "seed-123"
        );
        assert_eq!(
            kcp_prof["outbound"]["streamSettings"]["finalmask"]["udp"][1]["type"],
            "header-srtp"
        );

        // Mihomo & sing-box emit Hysteria2 obfs + up/down + udphop
        let mihomo = mihomo_nodes(&cfg, &secrets).unwrap();
        let mh_hy2 = mihomo.iter().find(|n| n["name"] == "hy2-obfs").unwrap();
        assert_eq!(mh_hy2["obfs"], "salamander");
        assert_eq!(mh_hy2["obfs-password"], "sal-secret");
        assert_eq!(mh_hy2["up"], "50 mbps");
        assert_eq!(mh_hy2["down"], "150 mbps");
        assert_eq!(mh_hy2["ports"], "20000-25000");
        assert_eq!(mh_hy2["hop-interval"], 30);

        let sb = singbox_config_doc(&cfg, &secrets).unwrap();
        let sb_hy2 = sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["tag"] == "hy2-obfs")
            .unwrap();
        assert_eq!(sb_hy2["obfs"]["type"], "salamander");
        assert_eq!(sb_hy2["obfs"]["password"], "sal-secret");
        assert_eq!(sb_hy2["up_mbps"], 50);
        assert_eq!(sb_hy2["down_mbps"], 150);
        assert_eq!(sb_hy2["server_ports"], json!(["20000:25000"]));
        assert_eq!(sb_hy2["hop_interval"], "30s");

        // singbox_config_doc_for_client also filters wireguard and kcp
        let sub_client = SubscriptionClientView {
            account_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".parse().unwrap(),
            name: "alice".into(),
            auth_mode: nodectl_contracts::ports::ProxyAuthMode::Direct,
            uuid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".parse().unwrap(),
            password: "alice-password".into(),
            flow: None,
            sub_id: "sub_alice".into(),
            enabled: true,
            active: true,
            groups: Vec::new(),
            inbounds: Vec::new(),
            used_up_bytes: 0,
            used_down_bytes: 0,
            quota_bytes: None,
            expires_at: None,
            external_links: Vec::new(),
        };
        let sb_client = singbox_config_doc_for_client(&cfg, &secrets, &sub_client).unwrap();
        let sb_client_outbounds = sb_client["outbounds"].as_array().unwrap();
        assert!(
            sb_client_outbounds
                .iter()
                .all(|o| o["tag"] != "wg-standalone" && o["tag"] != "kcp-vless"),
            "singbox_config_doc_for_client must filter wireguard and kcp"
        );
        assert!(
            sb_client_outbounds.iter().any(|o| o["tag"] == "hy2-obfs"),
            "singbox_config_doc_for_client must include hy2-obfs"
        );

        // WireGuard .conf helper
        let wg_host = Host {
            remark: "wg".into(),
            description: String::new(),
            node: "local".into(),
            inbound: wg_id.to_string(),
            addresses: vec!["203.0.113.10".into()],
            port: 51820,
            tags: vec![],
            enabled: true,
            sni: String::new(),
            alpn: vec![],
            host_header: String::new(),
            path: String::new(),
            fingerprint: String::new(),
            order: 1,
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
        let conf = render_wireguard_client_conf(&cfg, &secrets, &wg_host, "203.0.113.10").unwrap();
        assert!(conf.contains("[Interface]"));
        assert!(conf.contains("Address = 10.77.0.3/32"));
        assert!(!conf.contains("Address = 10.77.0.2/32"));
        assert!(conf.contains("DNS = 9.9.9.9"));
        assert!(conf.contains("MTU = 1380"));
        assert!(conf.contains("Endpoint = 203.0.113.10:51820"));
        let _ = Catalogue::default();
    }

    #[test]
    fn wave1_orthogonal_vless_ws_cdn_multiport_plaintext_trojan_uds_and_grpc_exporters() {
        use crate::{
            inbound_compile::{
                compile_effective_listeners_and_uds, compile_nginx_transports,
                compile_xray_inbounds,
            },
            share_uri::{ShareClientIdentity, compile_host_share_links},
        };
        use nodectl_contracts::catalogue::{
            Catalogue, Format, Host, HostSecurity, Inbound, InboundProtocolSettings,
            InboundTransportSettings, IpVersion, Listener, Protocol, Security,
            Transport as CatTransport, VlessFlow, seed_host_uuid, seed_inbound_uuid,
        };
        use std::collections::BTreeSet;

        let (mut cfg, secrets) = sample_config(false);
        cfg.node.ipv6 = "2001:db8::10".into();

        let vless_ws_id = seed_inbound_uuid("wave1-vless-ws");
        let trojan_ws_id = seed_inbound_uuid("wave1-trojan-ws");
        let trojan_grpc_id = seed_inbound_uuid("wave1-trojan-grpc");
        let uds_id = seed_inbound_uuid("wave1-uds");
        let shared_grpc_id = seed_inbound_uuid("wave1-shared-grpc");
        let mixed_udp_id = seed_inbound_uuid("wave1-mixed-udp");

        let base_ib = |remark: &str,
                       protocol: Protocol,
                       transport: CatTransport,
                       security: Security,
                       listener: Listener,
                       port: u16,
                       path: &str| Inbound {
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
            tag: Some(remark.into()),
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

        let mut cat = Catalogue {
            materialized_builtins: true,
            ..Default::default()
        };

        // 1. vless + ws + none + dedicated (port 2082), even if flow=Vision is set it must be gated out
        let mut vless_ws_ib = base_ib(
            "vless-ws-plain",
            Protocol::Vless,
            CatTransport::Ws,
            Security::None,
            Listener::Dedicated,
            2082,
            "/ws",
        );
        vless_ws_ib.flow = Some(VlessFlow::Vision);
        cat.inbounds.insert(vless_ws_id, vless_ws_ib);

        // 2. trojan + ws + none + dedicated (port 2083)
        cat.inbounds.insert(
            trojan_ws_id,
            base_ib(
                "trojan-ws-plain",
                Protocol::Trojan,
                CatTransport::Ws,
                Security::None,
                Listener::Dedicated,
                2083,
                "/trws",
            ),
        );

        // 3. trojan + grpc + tls + dedicated (port 2084) with grpc_service_name + authority
        let mut trojan_grpc_ib = base_ib(
            "trojan-grpc-tls",
            Protocol::Trojan,
            CatTransport::Grpc,
            Security::Tls,
            Listener::Dedicated,
            2084,
            "",
        );
        trojan_grpc_ib.transport_settings = Some(InboundTransportSettings {
            grpc_service_name: Some("custom.GrpcSvc".into()),
            grpc_authority: Some("grpc.example.com".into()),
            grpc_multi_mode: Some(true),
            ..Default::default()
        });
        cat.inbounds.insert(trojan_grpc_id, trojan_grpc_ib);

        // 4. Dedicated UDS (port = 0)
        let mut uds_ib = base_ib(
            "vless-ws-uds",
            Protocol::Vless,
            CatTransport::Ws,
            Security::None,
            Listener::Dedicated,
            0,
            "/uds",
        );
        uds_ib.uds_socket = Some("/run/xray/in.sock".into());
        cat.inbounds.insert(uds_id, uds_ib);

        // 5. SharedHttps gRPC
        cat.inbounds.insert(
            shared_grpc_id,
            base_ib(
                "vless-shared-grpc",
                Protocol::Vless,
                CatTransport::Grpc,
                Security::None,
                Listener::SharedHttps,
                0,
                "/mygrpc",
            ),
        );

        // 6. Mixed with mixed_udp = true
        let mut mixed_ib = base_ib(
            "mixed-udp",
            Protocol::Mixed,
            CatTransport::Raw,
            Security::None,
            Listener::Dedicated,
            10808,
            "",
        );
        mixed_ib.protocol_settings = Some(InboundProtocolSettings {
            mixed_udp: Some(true),
            ..Default::default()
        });
        cat.inbounds.insert(mixed_udp_id, mixed_ib);

        let all_formats = BTreeSet::from([Format::Xray, Format::Mihomo]);
        let make_host = |remark: &str,
                         inbound_str: String,
                         addresses: Vec<&str>,
                         port: u16,
                         security: HostSecurity,
                         weight: u32| Host {
            remark: remark.into(),
            description: String::new(),
            node: "local".into(),
            inbound: inbound_str,
            addresses: addresses.into_iter().map(str::to_owned).collect(),
            port,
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
            formats: all_formats.clone(),
            security,
            weight,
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

        // Host A: CF CDN multi-address :port + TLS override over plaintext vless+ws
        let host_cf = make_host(
            "cf-ws",
            vless_ws_id.to_string(),
            vec![
                "cdn.example.com:8080",
                "104.16.1.1:443",
                "[2606:4700::1]:8443",
            ],
            0,
            HostSecurity::Tls,
            9,
        );
        // Host B: plaintext vless+ws (security = same)
        let host_plain_vless = make_host(
            "plain-vless-ws",
            vless_ws_id.to_string(),
            vec!["203.0.113.10"],
            0,
            HostSecurity::Same,
            1,
        );
        // Host C: plaintext trojan+ws (security = same)
        let host_plain_trojan = make_host(
            "plain-trojan-ws",
            trojan_ws_id.to_string(),
            vec!["203.0.113.10"],
            0,
            HostSecurity::Same,
            1,
        );
        // Host D: TLS trojan+grpc
        let host_grpc_trojan = make_host(
            "tls-trojan-grpc",
            trojan_grpc_id.to_string(),
            vec!["grpc.example.com"],
            0,
            HostSecurity::Same,
            1,
        );

        cat.hosts
            .insert(seed_host_uuid("wave1-cf"), host_cf.clone());
        cat.hosts.insert(
            seed_host_uuid("wave1-plain-vless"),
            host_plain_vless.clone(),
        );
        cat.hosts.insert(
            seed_host_uuid("wave1-plain-trojan"),
            host_plain_trojan.clone(),
        );
        cat.hosts.insert(
            seed_host_uuid("wave1-grpc-trojan"),
            host_grpc_trojan.clone(),
        );
        cfg.management = Some(cat);

        // Verify Xray inbound compilation
        let inbounds = compile_xray_inbounds(&cfg, &secrets, true).unwrap();
        let vws = inbounds
            .iter()
            .find(|i| i["tag"] == "vless-ws-plain")
            .unwrap();
        assert_eq!(vws["streamSettings"]["security"], "none");
        assert_eq!(vws["streamSettings"]["network"], "ws");
        assert!(vws["settings"]["clients"][0].get("flow").is_none());

        let uds = inbounds
            .iter()
            .find(|i| i["tag"] == "vless-ws-uds")
            .unwrap();
        assert_eq!(uds["listen"], "/run/xray/in.sock,0660");
        assert!(uds.get("port").is_none());
        assert!(
            inbounds.iter().all(|i| i["tag"] != "vless-ws-uds-ipv6"),
            "Dedicated UDS inbound must not spawn an IPv6 clone"
        );

        // Verify Nginx SharedHttps gRPC
        let nginx_blocks = compile_nginx_transports(&cfg);
        assert!(
            nginx_blocks
                .iter()
                .any(|b| b.contains("location ^~ /mygrpc") && b.contains("grpc_pass grpc://unix:")),
            "SharedHttps gRPC must emit grpc_pass grpc://unix:..."
        );

        // Verify effective listeners + UDS (no port 0, UDS registered, Mixed UDP registered)
        let (tcp_ports, udp_ports, uds_socks) = compile_effective_listeners_and_uds(&cfg);
        assert!(!tcp_ports.contains(&0));
        assert!(uds_socks.contains(&"/run/xray/in.sock".to_owned()));
        assert!(udp_ports.contains(&10808));

        // Verify CF multi-address :port across Xray, Mihomo, Sing-box, Share URI
        let cf_links = compile_host_share_links(
            &cfg,
            &secrets,
            &host_cf,
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert_eq!(cf_links.len(), 3);
        assert_eq!(
            (cf_links[0].address.as_str(), cf_links[0].port),
            ("cdn.example.com", 8080)
        );
        assert_eq!(
            (cf_links[1].address.as_str(), cf_links[1].port),
            ("104.16.1.1", 443)
        );
        assert_eq!(
            (cf_links[2].address.as_str(), cf_links[2].port),
            ("2606:4700::1", 8443)
        );
        assert!(cf_links[0].uri.contains("@cdn.example.com:8080?"));
        assert!(cf_links[1].uri.contains("@104.16.1.1:443?"));
        assert!(cf_links[2].uri.contains("@[2606:4700::1]:8443?"));
        assert!(cf_links[0].uri.contains("security=tls"));
        assert!(cf_links[0].uri.contains("sni=cdn.example.com"));

        // Verify Xray outbound + Mihomo + Sing-box for CF multi-address
        let xray_profiles = render_profiles(&cfg, &secrets).unwrap();
        let profs = xray_profiles["profiles"].as_array().unwrap();
        let cf1 = profs.iter().find(|p| p["name"] == "cf-ws-1").unwrap();
        assert_eq!(cf1["outbound"]["settings"]["address"], "cdn.example.com");
        assert_eq!(cf1["outbound"]["settings"]["port"], 8080);
        assert_eq!(cf1["outbound"]["streamSettings"]["security"], "tls");
        assert_eq!(
            cf1["outbound"]["streamSettings"]["tlsSettings"]["alpn"],
            json!(["http/1.1"])
        );
        let cf3 = profs.iter().find(|p| p["name"] == "cf-ws-3").unwrap();
        assert_eq!(cf3["outbound"]["settings"]["address"], "2606:4700::1");
        assert_eq!(cf3["outbound"]["settings"]["port"], 8443);

        // Plaintext VLESS WS: Xray omits empty Host, Mihomo has tls=false & no alpn/servername/fp
        let plain_v = profs
            .iter()
            .find(|p| p["name"] == "plain-vless-ws")
            .unwrap();
        assert_eq!(plain_v["outbound"]["settings"]["port"], 2082);
        assert_eq!(plain_v["outbound"]["streamSettings"]["security"], "none");
        assert!(
            plain_v["outbound"]["streamSettings"]["wsSettings"]
                .get("headers")
                .is_none()
        );

        let mihomo = mihomo_weighted_doc(&cfg, &secrets, None).unwrap();
        let m_proxies = mihomo["proxies"].as_array().unwrap();
        let m_plain_v = m_proxies
            .iter()
            .find(|p| p["name"] == "plain-vless-ws")
            .unwrap();
        assert_eq!(m_plain_v["tls"], false);
        assert!(m_plain_v.get("alpn").is_none());
        assert!(m_plain_v.get("servername").is_none());
        assert!(m_plain_v.get("client-fingerprint").is_none());
        assert!(m_plain_v.get("skip-cert-verify").is_none());

        // Plaintext Trojan WS: Share URI has security=none (NOT tls!) and Mihomo has tls=false
        let tr_plain_links = compile_host_share_links(
            &cfg,
            &secrets,
            &host_plain_trojan,
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(tr_plain_links[0].uri.contains("security=none"));
        assert!(tr_plain_links[0].uri.contains("type=ws"));
        assert!(tr_plain_links[0].uri.contains("path=%2Ftrws"));
        let m_plain_tr = m_proxies
            .iter()
            .find(|p| p["name"] == "plain-trojan-ws")
            .unwrap();
        assert_eq!(m_plain_tr["tls"], false);
        assert!(m_plain_tr.get("sni").is_none());
        assert!(m_plain_tr.get("alpn").is_none());

        // TLS Trojan gRPC: serviceName + authority + h2 ALPN
        let tr_grpc_links = compile_host_share_links(
            &cfg,
            &secrets,
            &host_grpc_trojan,
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(tr_grpc_links[0].uri.contains("serviceName=custom.GrpcSvc"));
        assert!(tr_grpc_links[0].uri.contains("authority=grpc.example.com"));
        let tr_grpc_prof = profs
            .iter()
            .find(|p| p["name"] == "tls-trojan-grpc")
            .unwrap();
        assert_eq!(
            tr_grpc_prof["outbound"]["streamSettings"]["grpcSettings"]["serviceName"],
            "custom.GrpcSvc"
        );
        assert_eq!(
            tr_grpc_prof["outbound"]["streamSettings"]["grpcSettings"]["authority"],
            "grpc.example.com"
        );
        assert_eq!(
            tr_grpc_prof["outbound"]["streamSettings"]["grpcSettings"]["multiMode"],
            true
        );
        assert_eq!(
            tr_grpc_prof["outbound"]["streamSettings"]["tlsSettings"]["alpn"],
            json!(["h2"])
        );

        // SWRR weight split: cf-ws has weight=9 across 3 addresses -> 3 each (total 9), NOT 27
        let shares = compute_swrr_shares(&cfg, &secrets).unwrap();
        let cf1_slots = shares.iter().find(|(n, ..)| n == "cf-ws-1").unwrap().1;
        let plain_slots = shares
            .iter()
            .find(|(n, ..)| n == "plain-vless-ws")
            .unwrap()
            .1;
        assert_eq!(
            cf1_slots,
            plain_slots * 3,
            "multi-address host weight=9 split across 3 addresses must give 3x weight=1, not 9x"
        );

        // Sing-box config inherits per-address port and omits tls on plaintext
        let sb = singbox_config_doc(&cfg, &secrets).unwrap();
        let sb_out = sb["outbounds"].as_array().unwrap();
        let sb_cf1 = sb_out.iter().find(|o| o["tag"] == "cf-ws-1").unwrap();
        assert_eq!(sb_cf1["server"], "cdn.example.com");
        assert_eq!(sb_cf1["server_port"], 8080);
        assert_eq!(sb_cf1["tls"]["enabled"], true);
        let sb_plain = sb_out
            .iter()
            .find(|o| o["tag"] == "plain-vless-ws")
            .unwrap();
        assert_eq!(sb_plain["server_port"], 2082);
        assert!(sb_plain.get("tls").is_none());
    }
}
