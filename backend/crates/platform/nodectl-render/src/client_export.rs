use crate::engine::render_profiles;
use nodectl_contracts::{Config, Secrets, catalogue::Host};
use nodectl_kernel::{DomainError, ErrorCode};
use qrcode::{QrCode, render::svg};
use serde_json::{Value, json};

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

fn mihomo_transport(node: &mut Value, stream: &Value, is_reality: bool) {
    match stream["network"].as_str() {
        Some("ws") => {
            node["alpn"] = json!(["http/1.1"]);
            node["ws-opts"] = stream["wsSettings"].clone();
        }
        Some("xhttp") => {
            // REALITY handshakes must not declare explicit ALPN on Mihomo.
            if !is_reality {
                node["alpn"] = json!(["h2", "http/1.1"]);
            }
            node["xhttp-opts"] = stream["xhttpSettings"].clone();
        }
        Some("raw") if node["network"].is_string() => {
            node["network"] = json!("tcp");
        }
        Some("grpc") => {
            node["network"] = json!("grpc");
            if !is_reality {
                node["alpn"] = json!(["h2"]);
            }
            node["grpc-opts"] = json!({
                "grpc-service-name": stream["grpcSettings"]["serviceName"]
            });
        }
        Some("httpupgrade") => {
            node["network"] = json!("ws");
            node["alpn"] = json!(["http/1.1"]);
            node["ws-opts"] = json!({
                "path": stream["httpupgradeSettings"]["path"],
                "v2ray-http-upgrade": true
            });
            if let Some(host) = stream["httpupgradeSettings"]["host"].as_str() {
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
    let real = stream["security"] == "reality";
    let tls = if real {
        &stream["realitySettings"]
    } else {
        &stream["tlsSettings"]
    };
    let mut node = json!({
        "name": name,
        "type": "vless",
        "server": address,
        "port": port,
        "uuid": uuid,
        "udp": true,
        "packet-encoding": "xudp",
        "tls": true,
        "servername": tls["serverName"],
        "client-fingerprint": tls["fingerprint"],
        "skip-cert-verify": false,
        "network": stream["network"]
    });
    mihomo_transport(&mut node, stream, real);
    if real {
        // Modern Xray-core REALITY requires X25519MLKEM768 key shares; Mihomo strips
        // the hybrid share unless `support-x25519mlkem768: true` is explicitly set.
        node["reality-opts"] = json!({
            "public-key": tls["password"],
            "short-id": tls["shortId"],
            "support-x25519mlkem768": true
        });
    }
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
        if !host.alpn.is_empty() && !real {
            node["alpn"] = json!(host.alpn);
        }
    }
    node
}

fn mihomo_managed_node(name: &str, o: &Value, host: Option<&Host>) -> Value {
    let protocol = o["protocol"].as_str().unwrap_or("vless");
    let settings = &o["settings"];
    let stream = &o["streamSettings"];
    let tls = stream["security"] == "tls";
    let mut node = match protocol {
        "vmess" => json!({
            "type": "vmess",
            "uuid": settings["id"],
            "alterId": 0,
            "cipher": "auto",
            "tls": tls,
            "servername": stream["tlsSettings"]["serverName"],
            "client-fingerprint": stream["tlsSettings"]["fingerprint"],
            "network": if stream["network"] == "raw" { "tcp" } else { stream["network"].as_str().unwrap_or("tcp") }
        }),
        "trojan" => json!({
            "type": "trojan",
            "password": settings["password"],
            "sni": stream["tlsSettings"]["serverName"],
            "client-fingerprint": stream["tlsSettings"]["fingerprint"]
        }),
        "shadowsocks" => json!({
            "type": "ss",
            "cipher": settings["method"],
            "password": settings["password"]
        }),
        "socks" | "http" => json!({
            "type": if protocol == "socks" { "socks5" } else { "http" },
            "tls": tls,
            "sni": stream["tlsSettings"]["serverName"],
            "username": settings["user"],
            "password": settings["pass"]
        }),
        "tuic" => json!({
            "type": "tuic",
            "uuid": settings["uuid"],
            "password": settings["password"],
            "sni": stream["tlsSettings"]["serverName"],
            "alpn": ["h3"],
            "udp-relay-mode": "native"
        }),
        "hysteria" | "hysteria2" => json!({
            "type": "hysteria2",
            "password": stream["hysteriaSettings"]["auth"],
            "sni": stream["tlsSettings"]["serverName"]
        }),
        _ => json!({ "type": protocol }),
    };
    node["name"] = json!(name);
    node["server"] = settings["address"].clone();
    node["port"] = settings["port"].clone();
    node["udp"] = json!(protocol != "http" && host.is_none_or(|h| h.mihomo_udp));
    mihomo_transport(&mut node, stream, false);
    if let Some(host) = host {
        node["ip-version"] = json!(host.mihomo_ip_version);
        if !host.alpn.is_empty() {
            node["alpn"] = json!(host.alpn);
        }
    }
    node
}

pub fn mihomo_nodes(c: &Config, s: &Secrets) -> Result<Vec<Value>, DomainError> {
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

pub fn mihomo_proxies_yaml(c: &Config, s: &Secrets) -> Result<Vec<u8>, DomainError> {
    let proxies = mihomo_nodes(c, s)?;
    serde_json::to_vec_pretty(&json!({ "proxies": proxies }))
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode mihomo YAML").with_source(e))
}

/// Complete Clash/Mihomo YAML 1.2 subscription profile with weighted round-robin load-balancing.
pub fn mihomo_weighted_yaml(
    c: &Config,
    s: &Secrets,
    browser_login: Option<&str>,
) -> Result<Vec<u8>, DomainError> {
    let proxies = mihomo_nodes(c, s)?;
    let mut protocols: [Vec<String>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut manual = Vec::new();
    for proxy in &proxies {
        let Some(name) = proxy["name"].as_str() else {
            continue;
        };
        manual.push(name.to_owned());
        if proxy["type"] != "vless"
            || !matches!(proxy["network"].as_str(), Some("xhttp" | "ws"))
            || proxy["ws-opts"]["v2ray-http-upgrade"] == true
        {
            continue;
        }
        let idx = if proxy["reality-opts"].is_object() {
            2
        } else if proxy["network"] == "ws" {
            1
        } else {
            0
        };
        protocols[idx].push(name.to_owned());
    }

    let weights = [
        c.clients.xhttp_weight,
        c.clients.ws_weight,
        c.clients.reality_weight,
    ];
    let total: u64 = weights.iter().map(|&w| u64::from(w)).sum();
    if total != 100 {
        return Err(DomainError::validation("client weights must sum to 100"));
    }

    let mut slots: Vec<String> = Vec::new();
    let mut credits = [0i32; 3];
    let mut next = [0usize; 3];
    for _ in 0..100 {
        for (credit, weight) in credits.iter_mut().zip(weights) {
            *credit += weight as i32;
        }
        let Some((protocol, _)) = (0..3)
            .filter(|&i| !protocols[i].is_empty() && weights[i] > 0)
            .map(|i| (i, credits[i]))
            .max_by_key(|&(_, score)| score)
        else {
            break;
        };
        credits[protocol] -= 100;
        let nodes = &protocols[protocol];
        slots.push(nodes[next[protocol] % nodes.len()].clone());
        next[protocol] += 1;
        if credits == [0; 3] {
            break;
        }
    }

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

    serde_json::to_vec_pretty(&profile).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "encode mihomo weighted YAML").with_source(e)
    })
}

pub fn render_qr_svg(payload: &str) -> Result<String, DomainError> {
    let code = QrCode::new(payload.as_bytes())
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode QR code").with_source(e))?;
    Ok(code.render::<svg::Color>().min_dimensions(180, 180).build())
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
            vless: encrypted.then(|| EncryptionSecrets {
                xhttp: pair(1),
                ws: pair(2),
                reality: pair(3),
            }),
            upstreams: Default::default(),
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
        let doc: Value = serde_json::from_slice(&yaml_bytes).unwrap();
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
        let weighted: Value = serde_json::from_slice(&weighted_bytes).unwrap();
        assert_eq!(weighted["mode"], "rule");
        assert_eq!(weighted["proxy-groups"][0]["name"], "nodectl");
        assert_eq!(weighted["proxy-groups"][1]["type"], "load-balance");
    }

    #[test]
    fn emits_vless_encryption_and_vision_flow_when_enabled() {
        let (cfg, secrets) = sample_config(true);
        let yaml_bytes = mihomo_proxies_yaml(&cfg, &secrets).unwrap();
        let doc: Value = serde_json::from_slice(&yaml_bytes).unwrap();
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
}
