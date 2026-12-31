use crate::{client_export::render_qr_svg, engine::format_host_remark};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use nodectl_contracts::{
    Config, Secrets,
    catalogue::{
        Catalogue, Host, InboundTargetSpec, Protocol, Security, Transport, VlessFlow, XhttpMode,
        resolve_inbound_client_uuid, resolve_inbound_password, resolve_inbound_reality_keys,
        resolve_inbound_ss2022_key, resolve_inbound_vless_pair,
    },
};
use nodectl_kernel::{DomainError, ErrorCode};
use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Serialize;

/// RFC 3986 query value encoding: encodes everything except unreserved `A-Z a-z 0-9 - . _ ~`.
const URI_COMPONENT_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// RFC 3986 userinfo encoding for `ss://`, `trojan://`, `vless://`, `hy2://` user/auth segment.
const USERINFO_SET: &AsciiSet = URI_COMPONENT_SET;

/// RFC 3986 fragment (`#remark`) encoding: preserves safe display punctuation, encodes spaces and `#`/`%`.
const FRAGMENT_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareClientIdentity {
    /// Default node-level master client credentials from `Secrets`.
    NodeDefault,
    /// Specific enrolled `proxy-access` device resolved via `ProxyClientLookupPort`.
    Device {
        device_id: String,
        label: String,
        transit_uuid: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledShareLink {
    pub inbound: String,
    pub remark: String,
    pub scheme: String,
    pub address: String,
    pub port: u16,
    pub security: Security,
    pub transport: Transport,
    pub uri: String,
    pub qr_svg: Option<String>,
}

/// Format `address:port`, wrapping bare IPv6 literals in RFC 3986 brackets `[addr]:port`.
pub fn format_uri_authority(address: &str, port: u16) -> String {
    if address.contains(':') {
        let clean = address.trim_start_matches('[').trim_end_matches(']');
        format!("[{clean}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn xhttp_mode_str(mode: XhttpMode) -> &'static str {
    match mode {
        XhttpMode::Auto => "auto",
        XhttpMode::PacketUp => "packet-up",
        XhttpMode::StreamUp => "stream-up",
        XhttpMode::StreamOne => "stream-one",
    }
}

fn transport_uri_type(t: Transport) -> Result<&'static str, DomainError> {
    match t {
        Transport::Raw => Ok("tcp"),
        Transport::Xhttp => Ok("xhttp"),
        Transport::Ws => Ok("ws"),
        Transport::Grpc => Ok("grpc"),
        Transport::Httpupgrade => Ok("httpupgrade"),
        Transport::Mkcp => Ok("kcp"),
        other => Err(DomainError::validation(format!(
            "transport `{other:?}` does not support standard URI export"
        ))),
    }
}

fn resolve_vless_or_vmess_uuid(
    target: &InboundTargetSpec,
    s: &Secrets,
    identity: &ShareClientIdentity,
) -> Result<String, DomainError> {
    if let ShareClientIdentity::Device { transit_uuid, .. } = identity {
        return Ok(transit_uuid.clone());
    }
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    Ok(resolve_inbound_client_uuid(s, uid))
}

fn resolve_password(target: &InboundTargetSpec, s: &Secrets) -> Result<String, DomainError> {
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    Ok(resolve_inbound_password(s, uid))
}

fn resolve_ss2022_key(target: &InboundTargetSpec, s: &Secrets) -> Result<String, DomainError> {
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    Ok(resolve_inbound_ss2022_key(s, uid))
}

#[derive(Serialize)]
struct VmessV2Payload<'a> {
    v: &'static str,
    ps: &'a str,
    add: &'a str,
    port: String,
    id: &'a str,
    aid: &'static str,
    scy: &'static str,
    net: &'a str,
    #[serde(rename = "type")]
    header_type: &'static str,
    host: &'a str,
    path: &'a str,
    tls: &'static str,
    sni: &'a str,
    alpn: String,
    fp: &'a str,
}

/// Whether `target` supports standard share URI export (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`).
pub fn target_supports_share_uri(target: &InboundTargetSpec) -> bool {
    match target.protocol {
        Protocol::Vless
        | Protocol::Xhttp
        | Protocol::Ws
        | Protocol::Reality
        | Protocol::Vmess
        | Protocol::Trojan => matches!(
            target.stack.transport,
            Transport::Raw
                | Transport::Xhttp
                | Transport::Ws
                | Transport::Grpc
                | Transport::Httpupgrade
                | Transport::Mkcp
        ),
        Protocol::Shadowsocks | Protocol::Shadowsocks2022 | Protocol::Hysteria2 => true,
        _ => false,
    }
}

/// Whether `target` authenticates per-device `proxy-access` `transit_uuid` credentials in Xray.
pub fn target_supports_device_scoped_share(target: &InboundTargetSpec) -> bool {
    target.builtin
        || matches!(
            target.protocol,
            Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality
        )
}

/// Compile a single deterministic share URI (and optional SVG QR) for `(host, address, identity)`.
pub fn compile_share_uri(
    c: &Config,
    s: &Secrets,
    host: &Host,
    address: &str,
    display_remark: &str,
    identity: &ShareClientIdentity,
    include_qr: bool,
) -> Result<CompiledShareLink, DomainError> {
    let target = Catalogue::resolve_inbound_target(c, &host.inbound)
        .ok_or_else(|| DomainError::validation("host references an unknown inbound"))?;
    if matches!(identity, ShareClientIdentity::Device { .. })
        && !target_supports_device_scoped_share(&target)
    {
        return Err(DomainError::validation(
            "device_id share links are only supported for device-scoped VLESS hosts",
        ));
    }
    let eff_sec = host.resolve_security(&target)?;
    let eff_sni = if host.sni.is_empty() {
        target.default_sni.as_str()
    } else {
        host.sni.as_str()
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

    let authority = format_uri_authority(address, host.port);
    let fragment = utf8_percent_encode(display_remark, FRAGMENT_SET).to_string();

    let (scheme, uri) = match target.protocol {
        Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality => {
            let target_uid = target
                .id
                .parse()
                .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
            let uuid = resolve_vless_or_vmess_uuid(&target, s, identity)?;
            let encoded_uuid = utf8_percent_encode(&uuid, USERINFO_SET);

            let vless_pair = if target.vless_encryption {
                resolve_inbound_vless_pair(s, target_uid)
            } else {
                None
            };
            let encryption = vless_pair
                .as_ref()
                .map(|p| p.encryption.as_str())
                .unwrap_or("none");
            let flow_vision = vless_pair.is_some() || target.flow == Some(VlessFlow::Vision);

            let mut params: Vec<(String, String)> = Vec::new();
            params.push((
                "encryption".into(),
                utf8_percent_encode(encryption, URI_COMPONENT_SET).to_string(),
            ));
            if flow_vision {
                params.push(("flow".into(), "xtls-rprx-vision".into()));
            }
            let sec_str = match eff_sec {
                Security::None => "none",
                Security::Tls => "tls",
                Security::Reality => "reality",
            };
            params.push(("security".into(), sec_str.into()));

            if eff_sec != Security::None {
                if !eff_sni.is_empty() {
                    params.push((
                        "sni".into(),
                        utf8_percent_encode(eff_sni, URI_COMPONENT_SET).to_string(),
                    ));
                }
                params.push((
                    "fp".into(),
                    utf8_percent_encode(eff_fp, URI_COMPONENT_SET).to_string(),
                ));
            }
            if eff_sec == Security::Tls && !host.alpn.is_empty() {
                let joined = host.alpn.join(",");
                params.push((
                    "alpn".into(),
                    utf8_percent_encode(&joined, URI_COMPONENT_SET).to_string(),
                ));
            }
            if eff_sec == Security::Reality {
                let (priv_key, default_sid) = resolve_inbound_reality_keys(s, target_uid);
                let pbk = match &host.reality_public_key {
                    Some(override_pbk) => override_pbk.clone(),
                    None => nodectl_contracts::config::public_key_from_private(&priv_key)?,
                };
                params.push((
                    "pbk".into(),
                    utf8_percent_encode(&pbk, URI_COMPONENT_SET).to_string(),
                ));
                let sid = host
                    .reality_short_id
                    .as_deref()
                    .unwrap_or(default_sid.as_str());
                if !sid.is_empty() {
                    params.push((
                        "sid".into(),
                        utf8_percent_encode(sid, URI_COMPONENT_SET).to_string(),
                    ));
                }
                if let Some(spx) = &host.reality_spider_x {
                    params.push((
                        "spx".into(),
                        utf8_percent_encode(spx, URI_COMPONENT_SET).to_string(),
                    ));
                }
            }
            if eff_sec == Security::Tls
                && let Some(pcs) = &host.pinned_peer_cert_sha256
            {
                params.push(("pcs".into(), pcs.to_ascii_lowercase()));
            }
            if eff_sec == Security::Tls
                && let Some(ech) = &host.ech_config_list
            {
                params.push((
                    "ech".into(),
                    utf8_percent_encode(ech, URI_COMPONENT_SET).to_string(),
                ));
            }

            let net_type = transport_uri_type(target.stack.transport)?;
            params.push(("type".into(), net_type.into()));

            match target.stack.transport {
                Transport::Xhttp => {
                    if !eff_host_header.is_empty() {
                        params.push((
                            "host".into(),
                            utf8_percent_encode(eff_host_header, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    if !eff_path.is_empty() {
                        params.push((
                            "path".into(),
                            utf8_percent_encode(eff_path, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    let mode = host
                        .xhttp_mode
                        .or(target.xhttp_mode)
                        .unwrap_or(XhttpMode::Auto);
                    params.push(("mode".into(), xhttp_mode_str(mode).into()));
                    if let Some(extra) = &host.xhttp_extra {
                        params.push((
                            "extra".into(),
                            utf8_percent_encode(extra, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                }
                Transport::Ws | Transport::Httpupgrade => {
                    if !eff_host_header.is_empty() {
                        params.push((
                            "host".into(),
                            utf8_percent_encode(eff_host_header, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    if !eff_path.is_empty() {
                        params.push((
                            "path".into(),
                            utf8_percent_encode(eff_path, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                }
                Transport::Grpc => {
                    let svc = eff_path.trim_matches('/');
                    if !svc.is_empty() {
                        params.push((
                            "serviceName".into(),
                            utf8_percent_encode(svc, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    if !eff_host_header.is_empty() {
                        params.push((
                            "authority".into(),
                            utf8_percent_encode(eff_host_header, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                }
                _ => {}
            }

            let query = params
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            (
                "vless".to_owned(),
                format!("vless://{encoded_uuid}@{authority}?{query}#{fragment}"),
            )
        }
        Protocol::Vmess => {
            let uuid = resolve_vless_or_vmess_uuid(&target, s, identity)?;
            let net_type = transport_uri_type(target.stack.transport)?;
            let payload = VmessV2Payload {
                v: "2",
                ps: display_remark,
                add: address,
                port: host.port.to_string(),
                id: &uuid,
                aid: "0",
                scy: "auto",
                net: net_type,
                header_type: "none",
                host: eff_host_header,
                path: eff_path,
                tls: if eff_sec == Security::Tls { "tls" } else { "" },
                sni: if eff_sec == Security::Tls {
                    eff_sni
                } else {
                    ""
                },
                alpn: if eff_sec == Security::Tls {
                    host.alpn.join(",")
                } else {
                    String::new()
                },
                fp: if eff_sec == Security::Tls { eff_fp } else { "" },
            };
            let json_bytes = serde_json::to_vec(&payload).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode vmess uri payload").with_source(e)
            })?;
            (
                "vmess".to_owned(),
                format!("vmess://{}", BASE64_STANDARD.encode(json_bytes)),
            )
        }
        Protocol::Trojan => {
            let password = resolve_password(&target, s)?;
            let encoded_pw = utf8_percent_encode(&password, USERINFO_SET);
            let mut params: Vec<(String, String)> = vec![
                ("security".into(), "tls".into()),
                (
                    "sni".into(),
                    utf8_percent_encode(eff_sni, URI_COMPONENT_SET).to_string(),
                ),
                (
                    "fp".into(),
                    utf8_percent_encode(eff_fp, URI_COMPONENT_SET).to_string(),
                ),
            ];
            if !host.alpn.is_empty() {
                params.push((
                    "alpn".into(),
                    utf8_percent_encode(&host.alpn.join(","), URI_COMPONENT_SET).to_string(),
                ));
            }
            if let Some(pcs) = &host.pinned_peer_cert_sha256 {
                params.push(("pcs".into(), pcs.to_ascii_lowercase()));
            }
            if let Some(ech) = &host.ech_config_list {
                params.push((
                    "ech".into(),
                    utf8_percent_encode(ech, URI_COMPONENT_SET).to_string(),
                ));
            }
            let net_type = transport_uri_type(target.stack.transport)?;
            params.push(("type".into(), net_type.into()));
            match target.stack.transport {
                Transport::Ws => {
                    if !eff_host_header.is_empty() {
                        params.push((
                            "host".into(),
                            utf8_percent_encode(eff_host_header, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    if !eff_path.is_empty() {
                        params.push((
                            "path".into(),
                            utf8_percent_encode(eff_path, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                }
                Transport::Grpc => {
                    let svc = eff_path.trim_matches('/');
                    if !svc.is_empty() {
                        params.push((
                            "serviceName".into(),
                            utf8_percent_encode(svc, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                }
                _ => {}
            }
            let query = params
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            (
                "trojan".to_owned(),
                format!("trojan://{encoded_pw}@{authority}?{query}#{fragment}"),
            )
        }
        Protocol::Shadowsocks => {
            let password = resolve_password(&target, s)?;
            let method = "chacha20-ietf-poly1305";
            let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{password}").as_bytes());
            (
                "ss".to_owned(),
                format!("ss://{userinfo}@{authority}#{fragment}"),
            )
        }
        Protocol::Shadowsocks2022 => {
            let key = resolve_ss2022_key(&target, s)?;
            let encoded_key = utf8_percent_encode(&key, USERINFO_SET);
            (
                "ss".to_owned(),
                format!("ss://2022-blake3-aes-128-gcm:{encoded_key}@{authority}#{fragment}"),
            )
        }
        Protocol::Hysteria2 => {
            let password = resolve_password(&target, s)?;
            let encoded_pw = utf8_percent_encode(&password, USERINFO_SET);
            let mut params: Vec<(String, String)> = Vec::new();
            if !eff_sni.is_empty() {
                params.push((
                    "sni".into(),
                    utf8_percent_encode(eff_sni, URI_COMPONENT_SET).to_string(),
                ));
            }
            if !host.alpn.is_empty() {
                params.push((
                    "alpn".into(),
                    utf8_percent_encode(&host.alpn.join(","), URI_COMPONENT_SET).to_string(),
                ));
            }
            if let Some(pcs) = &host.pinned_peer_cert_sha256 {
                params.push(("pinSHA256".into(), pcs.to_ascii_lowercase()));
            }
            if let Some(ech) = &host.ech_config_list {
                params.push((
                    "ech".into(),
                    utf8_percent_encode(ech, URI_COMPONENT_SET).to_string(),
                ));
            }
            let query = if params.is_empty() {
                String::new()
            } else {
                format!(
                    "?{}",
                    params
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&")
                )
            };
            (
                "hy2".to_owned(),
                format!("hy2://{encoded_pw}@{authority}{query}#{fragment}"),
            )
        }
        other => {
            return Err(DomainError::validation(format!(
                "protocol `{other:?}` does not support standard share URI export"
            )));
        }
    };

    let qr_svg = if include_qr {
        Some(render_qr_svg(&uri)?)
    } else {
        None
    };

    Ok(CompiledShareLink {
        inbound: host.inbound.clone(),
        remark: display_remark.to_owned(),
        scheme,
        address: address.to_owned(),
        port: host.port,
        security: eff_sec,
        transport: target.stack.transport,
        uri,
        qr_svg,
    })
}

/// Compile share links for every address of a `Host`.
pub fn compile_host_share_links(
    c: &Config,
    s: &Secrets,
    host: &Host,
    identity: &ShareClientIdentity,
    include_qr: bool,
) -> Result<Vec<CompiledShareLink>, DomainError> {
    let target = Catalogue::resolve_inbound_target(c, &host.inbound)
        .ok_or_else(|| DomainError::validation("host references an unknown inbound"))?;
    let username = match identity {
        ShareClientIdentity::NodeDefault => None,
        ShareClientIdentity::Device { label, .. } => Some(label.as_str()),
    };
    let multi = host.addresses.len() > 1;
    let mut out = Vec::with_capacity(host.addresses.len());
    for (idx, addr) in host.addresses.iter().enumerate() {
        let base_remark = if multi {
            format!("{}-{}", host.remark, idx + 1)
        } else {
            host.remark.clone()
        };
        let remark = format_host_remark(c, host, &target, addr, &base_remark, username);
        out.push(compile_share_uri(
            c, s, host, addr, &remark, identity, include_qr,
        )?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        catalogue::{
            Catalogue, HostSecurity, Inbound, IpVersion, Listener, materialize_default_hosts,
            seed_host_uuid,
        },
        config::{
            Clients, Config, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp,
            Website, Ws, Xhttp,
        },
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn golden_config_and_secrets() -> (Config, Secrets) {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        fp.insert("firefox".into(), 3);
        fp.insert("ios".into(), 2);
        fp.insert("qq".into(), 1);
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
                root: "/var/www/site".into(),
                reserved_paths: vec![],
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log/nodectl".into(),
            },
            vless: None,
            cn_warp: None,
            web_services: None,
            distribution: None,
            auth_portal: None,
            shared_console: false,
            management: None,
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
    fn golden_vectors_1_2_3_match_spec_bit_for_bit() {
        let (cfg, secrets) = golden_config_and_secrets();
        let hosts: BTreeMap<_, _> = materialize_default_hosts(&cfg)
            .into_iter()
            .map(|(_, id, h)| (id, h))
            .collect();

        // Golden Vector 1: XHTTP TLS H2/H3
        let h1 = &hosts[&seed_host_uuid("xhttp:chrome")];
        let l1 =
            compile_host_share_links(&cfg, &secrets, h1, &ShareClientIdentity::NodeDefault, true)
                .unwrap();
        assert_eq!(l1.len(), 1);
        assert_eq!(
            l1[0].uri,
            "vless://10a6cfe1-d381-4c46-865e-998b28b801a1@speedtest.example.com:443?encryption=none&security=tls&sni=speedtest.example.com&fp=chrome&alpn=h3%2Ch2&type=xhttp&host=speedtest.example.com&path=%2Fassets%2Fmodules%2F6b91d4e8a37fc205%2Fstream%2F&mode=stream-one#xhttp-chrome"
        );
        assert!(l1[0].qr_svg.as_deref().unwrap().contains("<svg"));

        // Golden Vector 2: WS TLS
        let h2 = &hosts[&seed_host_uuid("ws:default")];
        let l2 =
            compile_host_share_links(&cfg, &secrets, h2, &ShareClientIdentity::NodeDefault, false)
                .unwrap();
        assert_eq!(
            l2[0].uri,
            "vless://20a6cfe1-d381-4c46-865e-998b28b801a2@speedtest.example.com:443?encryption=none&security=tls&sni=speedtest.example.com&fp=chrome&alpn=http%2F1.1&type=ws&host=speedtest.example.com&path=%2Fapi%2Fevents%2Fc84f20a7d693be51%2Fchannel#ws"
        );
        assert!(l2[0].qr_svg.is_none());

        // Golden Vector 3: XHTTP REALITY with spiderX="/"
        let mut h3 = hosts[&seed_host_uuid("reality:default")].clone();
        h3.reality_spider_x = Some("/".into());
        let l3 = compile_host_share_links(
            &cfg,
            &secrets,
            &h3,
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert_eq!(
            l3[0].uri,
            "vless://30a6cfe1-d381-4c46-865e-998b28b801a3@speedtest.example.com:8443?encryption=none&security=reality&sni=files.example.com&fp=chrome&pbk=E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20&sid=0123456789abcdef&spx=%2F&type=xhttp&host=files.example.com&path=%2Fassets%2Fmodules%2Fa720d96c1e58fb34%2Fstream%2F&mode=stream-one#reality"
        );
    }

    #[test]
    fn supports_ipv6_authority_and_vmess_trojan_ss_ss2022_hy2_schemes() {
        assert_eq!(
            format_uri_authority("2001:db8::10", 443),
            "[2001:db8::10]:443"
        );
        assert_eq!(
            format_uri_authority("[2001:db8::10]", 8443),
            "[2001:db8::10]:8443"
        );
        assert_eq!(
            format_uri_authority("203.0.113.10", 443),
            "203.0.113.10:443"
        );

        let (mut cfg, secrets) = golden_config_and_secrets();
        let make_ib = |protocol, transport, security, port| Inbound {
            remark: format!("{protocol:?}"),
            protocol,
            path: "/custom/path".into(),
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
            tag: None,
            uds_socket: None,
            reality_server_names: None,
            reality_target: None,
            xver: None,
            listen: None,
            sniffing_override: None,
            route_only: None,
            stream_extra: None,
        };
        let uid_vmess = "11111111-1111-4111-8111-111111111111".parse().unwrap();
        let uid_trojan = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let uid_ss = "33333333-3333-4333-8333-333333333333".parse().unwrap();
        let uid_ss22 = "44444444-4444-4444-8444-444444444444".parse().unwrap();
        let uid_hy2 = "55555555-5555-4555-8555-555555555555".parse().unwrap();
        let mut cat = Catalogue::default();
        cat.inbounds.insert(
            uid_vmess,
            make_ib(Protocol::Vmess, Transport::Raw, Security::Tls, 10001),
        );
        cat.inbounds.insert(
            uid_trojan,
            make_ib(Protocol::Trojan, Transport::Raw, Security::Tls, 10002),
        );
        cat.inbounds.insert(
            uid_ss,
            make_ib(Protocol::Shadowsocks, Transport::Raw, Security::None, 10003),
        );
        cat.inbounds.insert(
            uid_ss22,
            make_ib(
                Protocol::Shadowsocks2022,
                Transport::Raw,
                Security::None,
                10004,
            ),
        );
        cat.inbounds.insert(
            uid_hy2,
            make_ib(
                Protocol::Hysteria2,
                Transport::Hysteria,
                Security::Tls,
                10005,
            ),
        );
        cfg.management = Some(cat);

        let make_host = |ib: String, port: u16, addr: &str| Host {
            remark: "edge".into(),
            description: String::new(),
            node: "local".into(),
            inbound: ib,
            addresses: vec![addr.into()],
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
            formats: BTreeSet::new(),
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

        let vm = compile_host_share_links(
            &cfg,
            &secrets,
            &make_host(uid_vmess.to_string(), 10001, "2001:db8::10"),
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(vm[0].uri.starts_with("vmess://"));

        let tr = compile_host_share_links(
            &cfg,
            &secrets,
            &make_host(uid_trojan.to_string(), 10002, "2001:db8::10"),
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(tr[0].uri.starts_with("trojan://") && tr[0].uri.contains("@[2001:db8::10]:10002?"));

        let ss = compile_host_share_links(
            &cfg,
            &secrets,
            &make_host(uid_ss.to_string(), 10003, "203.0.113.10"),
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(ss[0].uri.starts_with("ss://") && ss[0].uri.contains("@203.0.113.10:10003#edge"));

        let ss22 = compile_host_share_links(
            &cfg,
            &secrets,
            &make_host(uid_ss22.to_string(), 10004, "203.0.113.10"),
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(ss22[0].uri.starts_with("ss://2022-blake3-aes-128-gcm:"));

        let hy2 = compile_host_share_links(
            &cfg,
            &secrets,
            &make_host(uid_hy2.to_string(), 10005, "speedtest.example.com"),
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(
            hy2[0].uri.starts_with("hy2://") && hy2[0].uri.contains("sni=speedtest.example.com")
        );

        // P1-2: Device-scoped identity must reject non-VLESS shared-secret / unauthenticated protocols
        let dev_identity = ShareClientIdentity::Device {
            device_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            label: "iphone".into(),
            transit_uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
        };
        for (ib_id, port) in [
            (uid_vmess.to_string(), 10001),
            (uid_trojan.to_string(), 10002),
            (uid_ss.to_string(), 10003),
            (uid_ss22.to_string(), 10004),
            (uid_hy2.to_string(), 10005),
        ] {
            let err = compile_host_share_links(
                &cfg,
                &secrets,
                &make_host(ib_id, port, "speedtest.example.com"),
                &dev_identity,
                false,
            )
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert!(
                err.detail.contains(
                    "device_id share links are only supported for device-scoped VLESS hosts"
                ),
                "unexpected error detail: {}",
                err.detail
            );
        }

        // Builtin VLESS succeeds with per-device transit_uuid
        let dev_vless = compile_host_share_links(
            &cfg,
            &secrets,
            &make_host("xhttp".into(), 443, "speedtest.example.com"),
            &dev_identity,
            false,
        )
        .unwrap();
        assert!(
            dev_vless[0]
                .uri
                .starts_with("vless://bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb@")
        );
    }

    #[test]
    fn share_uri_emits_xhttp_extra_ech_and_expands_remark_template() {
        let (cfg, secrets) = golden_config_and_secrets();
        let hosts: BTreeMap<_, _> = materialize_default_hosts(&cfg)
            .into_iter()
            .map(|(_, id, h)| (id, h))
            .collect();
        let mut h = hosts[&seed_host_uuid("xhttp:chrome")].clone();
        h.remark_template = Some("{REMARK}-{PROTOCOL}-{USERNAME}-{PORT}".into());
        h.xhttp_extra = Some(r#"{"noGRPCHeader":true}"#.into());
        h.ech_config_list = Some("ech-config-v1".into());

        let dev_identity = ShareClientIdentity::Device {
            device_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            label: "macbook".into(),
            transit_uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
        };
        let links = compile_host_share_links(&cfg, &secrets, &h, &dev_identity, false).unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].remark, "xhttp-chrome-vless-macbook-443");
        assert!(links[0].uri.contains("&ech=ech-config-v1"));
        assert!(
            links[0]
                .uri
                .contains("&extra=%7B%22noGRPCHeader%22%3Atrue%7D")
        );
        assert!(links[0].uri.ends_with("#xhttp-chrome-vless-macbook-443"));
    }
}
