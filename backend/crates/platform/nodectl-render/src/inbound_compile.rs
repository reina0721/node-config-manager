use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nodectl_contracts::{
    Config, Secrets,
    catalogue::{
        Inbound, Listener, Protocol, Security, Transport, Tun, TunnelNetwork, VlessFlow, XhttpMode,
        adapt_legacy_v1_to_catalogue, derive_inbound_secret_bytes, resolve_inbound_client_uuid,
        resolve_inbound_password, resolve_inbound_reality_keys, resolve_inbound_ss2022_key,
        resolve_inbound_vless_pair,
    },
};
use nodectl_kernel::DomainError;
use serde_json::{Value, json};
use std::collections::BTreeSet;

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

/// Compile every enabled Xray-managed inbound from the effective unified catalogue (`v7`).
pub fn compile_xray_inbounds(
    c: &Config,
    s: &Secrets,
    stats_enabled: bool,
) -> Result<Vec<Value>, DomainError> {
    let effective = adapt_legacy_v1_to_catalogue(c);
    let mut out = Vec::new();

    for (id, ib) in &effective.inbounds {
        if !ib.enabled || is_external_runtime_protocol(ib.protocol) {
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
                if vless_pair.is_some() || ib.flow == Some(VlessFlow::Vision) {
                    client["flow"] = json!("xtls-rprx-vision");
                }
                json!({
                    "clients": [client],
                    "decryption": decryption
                })
            }
            Protocol::Vmess => {
                let mut client = json!({ "id": resolve_inbound_client_uuid(s, *id) });
                if stats_enabled {
                    client["email"] = json!(format!("node-default:{tag}"));
                    client["level"] = json!(0);
                }
                json!({ "clients": [client] })
            }
            Protocol::Trojan => {
                let mut client = json!({ "password": resolve_inbound_password(s, *id) });
                if stats_enabled {
                    client["email"] = json!(format!("node-default:{tag}"));
                    client["level"] = json!(0);
                }
                json!({ "clients": [client] })
            }
            Protocol::Shadowsocks => json!({
                "method": "chacha20-ietf-poly1305",
                "password": resolve_inbound_password(s, *id),
                "network": "tcp,udp"
            }),
            Protocol::Shadowsocks2022 => json!({
                "method": "2022-blake3-aes-128-gcm",
                "password": resolve_inbound_ss2022_key(s, *id),
                "network": "tcp,udp"
            }),
            Protocol::Hysteria2 => json!({ "version": 2 }),
            Protocol::Http | Protocol::Mixed => json!({
                "accounts": [{
                    "user": "nodectl",
                    "pass": resolve_inbound_password(s, *id)
                }]
            }),
            Protocol::Wireguard => {
                let raw_key = derive_inbound_secret_bytes(s, *id, "wireguard-key");
                json!({
                    "secretKey": URL_SAFE_NO_PAD.encode(raw_key),
                    "peers": []
                })
            }
            Protocol::Tunnel => {
                if let Some(t) = &ib.tunnel {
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
                }
            }
            Protocol::Tun => json!({
                "name": Tun::device(*id),
                "MTU": 1500
            }),
            _ => json!({}),
        };

        let mut stream = json!({ "network": xray_network_name(stack.transport) });
        match stack.transport {
            Transport::Xhttp => {
                let mode = ib.xhttp_mode.unwrap_or(XhttpMode::StreamOne).as_str();
                stream["xhttpSettings"] = json!({
                    "path": ib.path,
                    "mode": mode
                });
            }
            Transport::Ws => {
                stream["wsSettings"] = json!({ "path": ib.path });
            }
            Transport::Grpc => {
                stream["grpcSettings"] = json!({
                    "serviceName": ib.path.trim_matches('/')
                });
            }
            Transport::Httpupgrade => {
                stream["httpupgradeSettings"] = json!({ "path": ib.path });
            }
            Transport::Mkcp => {
                stream["kcpSettings"] = json!({});
            }
            Transport::Hysteria => {
                stream["hysteriaSettings"] = json!({
                    "version": 2,
                    "auth": resolve_inbound_password(s, *id)
                });
            }
            _ => {}
        }

        if stack.owns_tls() {
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({
                "minVersion": "1.3",
                "certificates": [{
                    "certificateFile": format!("{}/fullchain.pem", c.tls.domain_cert_dir),
                    "keyFile": format!("{}/privkey.pem", c.tls.domain_cert_dir)
                }]
            });
        } else if stack.security == Security::Reality {
            let (priv_key, short_id) = resolve_inbound_reality_keys(s, *id);
            let target = ib
                .reality_target
                .clone()
                .unwrap_or_else(|| format!("127.0.0.1:{}", c.ports.https));
            let xver = ib.xver.unwrap_or(0);
            let server_names = ib.reality_server_names.clone().unwrap_or_else(|| c.sans());
            stream["security"] = json!("reality");
            stream["realitySettings"] = json!({
                "show": false,
                "target": target,
                "xver": xver,
                "serverNames": server_names,
                "privateKey": priv_key,
                "shortIds": [short_id],
                "minClientVer": ""
            });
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

        let mut node = json!({
            "tag": tag,
            "protocol": xray_protocol_name(ib.protocol),
            "settings": settings,
            "streamSettings": stream
        });

        match stack.listener {
            Listener::SharedHttps => {
                let sock = effective_uds_socket(&id_simple, ib);
                node["listen"] = json!(format!("{sock},0660"));
            }
            Listener::Dedicated => {
                let listen_addr = ib.listen.as_deref().unwrap_or("0.0.0.0");
                node["listen"] = json!(listen_addr);
                node["port"] = json!(ib.port);
            }
            Listener::Fallback | Listener::Namespace => {}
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
            node["sniffing"] = sniff;
        }

        let needs_v6_clone =
            stack.listener == Listener::Dedicated && ib.listen.is_none() && !c.node.ipv6.is_empty();

        if needs_v6_clone {
            let mut v6_node = node.clone();
            let v6_tag = format!("{tag}-ipv6");
            v6_node["tag"] = json!(v6_tag);
            v6_node["listen"] = json!("::");
            v6_node["streamSettings"]["sockopt"] = json!({ "v6only": true });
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
/// inbound in the effective unified catalogue (`v7`).
pub fn compile_nginx_transports(c: &Config) -> Vec<String> {
    let effective = adapt_legacy_v1_to_catalogue(c);
    let mut blocks = Vec::new();

    for (id, ib) in &effective.inbounds {
        if !ib.enabled || !ib.uses_nginx() {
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
            _ => continue,
        };
        blocks.push(block);
    }

    blocks
}

/// Compute effective `(tcp_ports, udp_ports, uds_sockets)` from the unified catalogue (`v7`).
pub fn compile_effective_listeners_and_uds(c: &Config) -> (Vec<u16>, Vec<u16>, Vec<String>) {
    let effective = adapt_legacy_v1_to_catalogue(c);
    let mut tcp = BTreeSet::from([c.ports.http, c.ports.https]);
    let mut udp = BTreeSet::new();
    if c.tls.http3 {
        udp.insert(c.ports.https);
    }
    let mut uds = Vec::new();

    for (id, ib) in &effective.inbounds {
        if !ib.enabled {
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
                if stack.uses_udp_socket() {
                    udp.insert(ib.port);
                } else {
                    tcp.insert(ib.port);
                }
            }
            Listener::Fallback | Listener::Namespace => {}
        }
    }

    (tcp.into_iter().collect(), udp.into_iter().collect(), uds)
}
