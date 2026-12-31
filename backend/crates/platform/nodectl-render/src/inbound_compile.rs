use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nodectl_contracts::{
    Config, Secrets,
    catalogue::{
        Inbound, Listener, Protocol, Security, Transport, Tun, TunnelNetwork, VlessFlow, XhttpMode,
        adapt_legacy_v1_to_catalogue, derive_inbound_secret_bytes, resolve_inbound_client_uuid,
        resolve_inbound_password, resolve_inbound_reality_keys, resolve_inbound_ss_method,
        resolve_inbound_ss2022_key, resolve_inbound_vless_pair,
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
                "method": resolve_inbound_ss_method(s, *id, ib.protocol),
                "password": resolve_inbound_password(s, *id),
                "network": "tcp,udp"
            }),
            Protocol::Shadowsocks2022 => json!({
                "method": resolve_inbound_ss_method(s, *id, ib.protocol),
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
            if let Some(sockopt) = v6_node["streamSettings"]
                .get_mut("sockopt")
                .and_then(Value::as_object_mut)
            {
                sockopt.insert("v6only".to_owned(), json!(true));
            } else {
                v6_node["streamSettings"]["sockopt"] = json!({ "v6only": true });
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
}
