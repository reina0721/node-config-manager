use crate::{client_export::render_qr_svg, engine::format_host_remark};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use nodectl_contracts::{
    Config, Secrets,
    catalogue::{
        Catalogue, Format, Host, HostSecurity, InboundTargetSpec, IpVersion, Listener,
        MkcpHeaderType, Protocol, Security, SubSortMode, Transport, VlessFlow, XhttpMode,
        adapt_legacy_v1_to_catalogue, derive_ss2022_user_key, parse_host_address_entry,
        resolve_host_effective_sni, resolve_inbound_client_uuid, resolve_inbound_password,
        resolve_inbound_reality_keys, resolve_inbound_ss_method, resolve_inbound_ss2022_key,
        resolve_inbound_vless_pair,
    },
    ports::SubscriptionClientView,
};
use nodectl_kernel::{DomainError, ErrorCode};
use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn mkcp_header_type_str(ht: MkcpHeaderType) -> Option<&'static str> {
    match ht {
        MkcpHeaderType::None => None,
        MkcpHeaderType::Srtp => Some("srtp"),
        MkcpHeaderType::Utp => Some("utp"),
        MkcpHeaderType::WechatVideo => Some("wechat-video"),
        MkcpHeaderType::Dtls => Some("dtls"),
        MkcpHeaderType::Wireguard => Some("wireguard"),
        MkcpHeaderType::Dns => Some("dns"),
    }
}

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
    /// Direct multi-protocol client resolved via `ProxyClientLookupPort::get_client_by_sub_id`.
    SubscriptionClient {
        account_id: String,
        name: String,
        uuid: String,
        password: String,
        flow: Option<String>,
    },
}

impl ShareClientIdentity {
    pub fn from_subscription_client(view: &SubscriptionClientView) -> Self {
        Self::SubscriptionClient {
            account_id: view.account_id.to_string(),
            name: view.name.clone(),
            uuid: view.uuid.to_string(),
            password: view.password.clone(),
            flow: view.flow.clone(),
        }
    }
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
    match identity {
        ShareClientIdentity::Device { transit_uuid, .. } => return Ok(transit_uuid.clone()),
        ShareClientIdentity::SubscriptionClient { uuid, .. } if !uuid.is_empty() => {
            return Ok(uuid.clone());
        }
        _ => {}
    }
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    Ok(resolve_inbound_client_uuid(s, uid))
}

fn resolve_password(
    target: &InboundTargetSpec,
    s: &Secrets,
    identity: &ShareClientIdentity,
) -> Result<String, DomainError> {
    if let ShareClientIdentity::SubscriptionClient { password, .. } = identity
        && !password.is_empty()
    {
        return Ok(password.clone());
    }
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    Ok(resolve_inbound_password(s, uid))
}

fn resolve_ss_method(target: &InboundTargetSpec, s: &Secrets) -> Result<String, DomainError> {
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    Ok(resolve_inbound_ss_method(s, uid, target.protocol))
}

fn resolve_ss2022_userinfo(
    target: &InboundTargetSpec,
    s: &Secrets,
    identity: &ShareClientIdentity,
) -> Result<(String, String), DomainError> {
    let uid = target
        .id
        .parse()
        .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
    let method = resolve_inbound_ss_method(s, uid, target.protocol);
    let server_key = resolve_inbound_ss2022_key(s, uid);
    let encoded_server = utf8_percent_encode(&server_key, USERINFO_SET).to_string();
    if let ShareClientIdentity::SubscriptionClient { password, .. } = identity
        && !password.is_empty()
    {
        let user_key = derive_ss2022_user_key(password, &method);
        let encoded_user = utf8_percent_encode(&user_key, USERINFO_SET).to_string();
        return Ok((method, format!("{encoded_server}:{encoded_user}")));
    }
    Ok((method, encoded_server))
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
    if !target.is_effective_enabled(now_unix_secs()) {
        return Err(DomainError::validation(
            "host references a disabled or expired inbound",
        ));
    }
    if matches!(identity, ShareClientIdentity::Device { .. })
        && !target_supports_device_scoped_share(&target)
    {
        return Err(DomainError::validation(
            "device_id share links are only supported for device-scoped VLESS hosts",
        ));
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
    let grpc_svc = if !host.path.is_empty() {
        host.path.trim_matches('/')
    } else {
        target
            .transport_settings
            .as_ref()
            .and_then(|ts| ts.grpc_service_name.as_deref())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| target.path.trim_matches('/'))
    };
    let grpc_authority = if !host.host_header.is_empty() {
        host.host_header.as_str()
    } else {
        target
            .transport_settings
            .as_ref()
            .and_then(|ts| ts.grpc_authority.as_deref())
            .filter(|v| !v.is_empty())
            .unwrap_or(eff_sni)
    };

    let authority = format_uri_authority(&addr_host, addr_port);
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
            let supports_vision = target.stack.transport == Transport::Raw
                && matches!(target.stack.security, Security::Tls | Security::Reality)
                && matches!(eff_sec, Security::Tls | Security::Reality);
            let effective_flow = if supports_vision {
                match identity {
                    ShareClientIdentity::SubscriptionClient { flow: Some(f), .. }
                        if !f.trim().is_empty() =>
                    {
                        Some(f.trim())
                    }
                    _ if vless_pair.is_some() || target.flow == Some(VlessFlow::Vision) => {
                        Some("xtls-rprx-vision")
                    }
                    _ => None,
                }
            } else {
                None
            };

            let mut params: Vec<(String, String)> = Vec::new();
            params.push((
                "encryption".into(),
                utf8_percent_encode(encryption, URI_COMPONENT_SET).to_string(),
            ));
            if let Some(flow_val) = effective_flow {
                params.push((
                    "flow".into(),
                    utf8_percent_encode(flow_val, URI_COMPONENT_SET).to_string(),
                ));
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
            let default_tls_alpn = match target.stack.transport {
                Transport::Ws | Transport::Httpupgrade => Some("http/1.1"),
                Transport::Grpc => Some("h2"),
                _ => None,
            };
            if eff_sec == Security::Tls {
                if !host.alpn.is_empty() {
                    let joined = host.alpn.join(",");
                    params.push((
                        "alpn".into(),
                        utf8_percent_encode(&joined, URI_COMPONENT_SET).to_string(),
                    ));
                } else if let Some(def_alpn) = default_tls_alpn {
                    params.push((
                        "alpn".into(),
                        utf8_percent_encode(def_alpn, URI_COMPONENT_SET).to_string(),
                    ));
                }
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
                    if !grpc_svc.is_empty() {
                        params.push((
                            "serviceName".into(),
                            utf8_percent_encode(grpc_svc, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    if !grpc_authority.is_empty() {
                        params.push((
                            "authority".into(),
                            utf8_percent_encode(grpc_authority, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                }
                Transport::Mkcp => {
                    if let Some(ts) = target.transport_settings.as_ref() {
                        if let Some(ht) = ts.kcp_header_type.and_then(mkcp_header_type_str) {
                            params.push(("headerType".into(), ht.into()));
                        }
                        if let Some(seed) = ts.kcp_seed.as_deref().filter(|v| !v.is_empty()) {
                            params.push((
                                "seed".into(),
                                utf8_percent_encode(seed, URI_COMPONENT_SET).to_string(),
                            ));
                        }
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
            let kcp_header = if target.stack.transport == Transport::Mkcp {
                target
                    .transport_settings
                    .as_ref()
                    .and_then(|ts| ts.kcp_header_type)
                    .and_then(mkcp_header_type_str)
                    .unwrap_or("none")
            } else {
                "none"
            };
            let vmess_path = if target.stack.transport == Transport::Mkcp && eff_path.is_empty() {
                target
                    .transport_settings
                    .as_ref()
                    .and_then(|ts| ts.kcp_seed.as_deref())
                    .filter(|v| !v.is_empty())
                    .unwrap_or("")
            } else if target.stack.transport == Transport::Grpc {
                grpc_svc
            } else {
                eff_path
            };
            let vmess_host = if target.stack.transport == Transport::Grpc {
                grpc_authority
            } else {
                eff_host_header
            };
            let payload = VmessV2Payload {
                v: "2",
                ps: display_remark,
                add: &addr_host,
                port: addr_port.to_string(),
                id: &uuid,
                aid: "0",
                scy: "auto",
                net: net_type,
                header_type: kcp_header,
                host: vmess_host,
                path: vmess_path,
                tls: if eff_sec == Security::Tls { "tls" } else { "" },
                sni: if eff_sec == Security::Tls {
                    eff_sni
                } else {
                    ""
                },
                alpn: if eff_sec == Security::Tls {
                    if !host.alpn.is_empty() {
                        host.alpn.join(",")
                    } else {
                        match target.stack.transport {
                            Transport::Ws | Transport::Httpupgrade => "http/1.1".to_owned(),
                            Transport::Grpc => "h2".to_owned(),
                            _ => String::new(),
                        }
                    }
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
            let target_uid = target
                .id
                .parse()
                .map_err(|_| DomainError::validation("invalid inbound uuid"))?;
            let password = resolve_password(&target, s, identity)?;
            let encoded_pw = utf8_percent_encode(&password, USERINFO_SET);
            let sec_str = match eff_sec {
                Security::None => "none",
                Security::Tls => "tls",
                Security::Reality => "reality",
            };
            let mut params: Vec<(String, String)> = vec![("security".into(), sec_str.into())];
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
            if eff_sec == Security::Tls {
                if !host.alpn.is_empty() {
                    params.push((
                        "alpn".into(),
                        utf8_percent_encode(&host.alpn.join(","), URI_COMPONENT_SET).to_string(),
                    ));
                } else if let Some(def_alpn) = match target.stack.transport {
                    Transport::Ws | Transport::Httpupgrade => Some("http/1.1"),
                    Transport::Grpc => Some("h2"),
                    _ => None,
                } {
                    params.push((
                        "alpn".into(),
                        utf8_percent_encode(def_alpn, URI_COMPONENT_SET).to_string(),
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
                    if !grpc_svc.is_empty() {
                        params.push((
                            "serviceName".into(),
                            utf8_percent_encode(grpc_svc, URI_COMPONENT_SET).to_string(),
                        ));
                    }
                    if !grpc_authority.is_empty() {
                        params.push((
                            "authority".into(),
                            utf8_percent_encode(grpc_authority, URI_COMPONENT_SET).to_string(),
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
            let method = resolve_ss_method(&target, s)?;
            if method.starts_with("2022-blake3-") {
                let (method, encoded_keys) = resolve_ss2022_userinfo(&target, s, identity)?;
                (
                    "ss".to_owned(),
                    format!("ss://{method}:{encoded_keys}@{authority}#{fragment}"),
                )
            } else {
                let password = resolve_password(&target, s, identity)?;
                let userinfo = URL_SAFE_NO_PAD.encode(format!("{method}:{password}").as_bytes());
                (
                    "ss".to_owned(),
                    format!("ss://{userinfo}@{authority}#{fragment}"),
                )
            }
        }
        Protocol::Shadowsocks2022 => {
            let (method, encoded_keys) = resolve_ss2022_userinfo(&target, s, identity)?;
            (
                "ss".to_owned(),
                format!("ss://{method}:{encoded_keys}@{authority}#{fragment}"),
            )
        }
        Protocol::Hysteria2 => {
            let password = resolve_password(&target, s, identity)?;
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
            if let Some(pw) = target
                .protocol_settings
                .as_ref()
                .and_then(|ps| ps.hy2_salamander_password.as_deref())
                .filter(|v| !v.is_empty())
            {
                params.push(("obfs".into(), "salamander".into()));
                params.push((
                    "obfs-password".into(),
                    utf8_percent_encode(pw, URI_COMPONENT_SET).to_string(),
                ));
            }
            if let Some(hop) = target
                .protocol_settings
                .as_ref()
                .and_then(|ps| ps.hy2_udphop.as_ref())
                .filter(|h| !h.ports.is_empty())
            {
                params.push((
                    "mport".into(),
                    utf8_percent_encode(&hop.ports, URI_COMPONENT_SET).to_string(),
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
        address: addr_host,
        port: addr_port,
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
    if !target.is_effective_enabled(now_unix_secs()) {
        return Err(DomainError::validation(
            "host references a disabled or expired inbound",
        ));
    }
    let username = match identity {
        ShareClientIdentity::NodeDefault => None,
        ShareClientIdentity::Device { label, .. } => Some(label.as_str()),
        ShareClientIdentity::SubscriptionClient { name, .. } => Some(name.as_str()),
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

/// Synthesize an on-the-fly Direct Host fallback for an enabled `InboundTargetSpec` that has
/// zero attached `Host` records, using the node's primary domain (or public IPv4/IPv6),
/// effective port (`ports.https` for `SharedHttps`), and effective security (`HostSecurity::Tls`
/// for `SharedHttps`, `HostSecurity::Same` otherwise).
pub fn synthesize_direct_host(c: &Config, target: &InboundTargetSpec) -> Option<Host> {
    if !target.is_effective_enabled(now_unix_secs()) {
        return None;
    }
    let address = if !c.node.domain.trim().is_empty() {
        c.node.domain.trim().to_owned()
    } else if !c.node.ipv4.trim().is_empty() {
        c.node.ipv4.trim().to_owned()
    } else if !c.node.ipv6.trim().is_empty() {
        c.node.ipv6.trim().to_owned()
    } else {
        return None;
    };

    let is_shared_https = target.stack.listener == Listener::SharedHttps;
    let port = if is_shared_https {
        if c.ports.https > 0 {
            c.ports.https
        } else {
            443
        }
    } else if target.port > 0 {
        target.port
    } else {
        return None;
    };

    let security = if is_shared_https {
        HostSecurity::Tls
    } else {
        HostSecurity::Same
    };

    let alpn = if is_shared_https {
        match target.stack.transport {
            Transport::Ws | Transport::Httpupgrade => vec!["http/1.1".to_owned()],
            Transport::Grpc => vec!["h2".to_owned()],
            _ if c.tls.http3 => vec!["h3".to_owned(), "h2".to_owned()],
            _ => vec!["h2".to_owned(), "http/1.1".to_owned()],
        }
    } else {
        Vec::new()
    };

    let remark = if !target.remark.trim().is_empty() {
        target.remark.clone()
    } else {
        format!("{:?}-{port}", target.protocol).to_ascii_lowercase()
    };

    Some(Host {
        remark,
        description: String::new(),
        node: "local".to_owned(),
        inbound: target.id.clone(),
        addresses: vec![address],
        port,
        tags: Vec::new(),
        enabled: true,
        sni: String::new(),
        alpn,
        host_header: String::new(),
        path: String::new(),
        fingerprint: String::new(),
        order: u16::MAX,
        mihomo_ip_version: IpVersion::Dual,
        mihomo_udp: true,
        formats: BTreeSet::from([Format::Xray, Format::Mihomo]),
        security,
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
    })
}

/// Collect all enabled, non-hidden explicit `Host` records sorted by `sub_sort_mode`,
/// plus synthesized Direct Host fallbacks for any enabled `Inbound` that has zero
/// attached `Host` records.
pub fn collect_hosts_with_direct_fallback(c: &Config) -> Vec<(Option<String>, Host)> {
    let cat = adapt_legacy_v1_to_catalogue(c);
    let mut attached_inbounds: BTreeSet<String> = BTreeSet::new();
    for h in cat.hosts.values() {
        if let Some(target) = Catalogue::resolve_inbound_target(c, &h.inbound) {
            attached_inbounds.insert(target.id);
        } else {
            attached_inbounds.insert(h.inbound.clone());
        }
    }

    let mut explicit: Vec<(String, &Host)> = cat
        .hosts
        .iter()
        .filter(|(_, h)| h.enabled && !h.hidden)
        .map(|(id, h)| (id.to_string(), h))
        .collect();
    match cat.sub_sort_mode {
        SubSortMode::HostOrder => {
            explicit.sort_by(|(aid, a), (bid, b)| a.order.cmp(&b.order).then_with(|| aid.cmp(bid)))
        }
        SubSortMode::InboundGrouped => {
            explicit.sort_by(|(aid, a), (bid, b)| {
                a.inbound
                    .cmp(&b.inbound)
                    .then_with(|| a.order.cmp(&b.order))
                    .then_with(|| aid.cmp(bid))
            });
        }
    }

    let now_unix = now_unix_secs();
    let mut out: Vec<(Option<String>, Host)> = explicit
        .into_iter()
        .filter(|(_, h)| {
            Catalogue::resolve_inbound_target(c, &h.inbound)
                .is_some_and(|t| t.is_effective_enabled(now_unix))
        })
        .map(|(id, h)| (Some(id), h.clone()))
        .collect();

    for (ib_id, ib) in &cat.inbounds {
        if !ib.is_effective_enabled(now_unix) {
            continue;
        }
        let id_str = ib_id.to_string();
        if attached_inbounds.contains(&id_str) {
            continue;
        }
        if let Some(target) = Catalogue::resolve_inbound_target(c, &id_str)
            && target.is_effective_enabled(now_unix)
            && let Some(direct) = synthesize_direct_host(c, &target)
        {
            out.push((None, direct));
        }
    }

    out
}

/// Collect effective `(Option<HostId>, Host)` entries authorized for a `SubscriptionClientView`,
/// applying Direct Host fallback for standalone inbounds and filtering to the client's bound
/// `inbounds` + `groups` (or all enabled inbounds when both are empty).
pub fn collect_client_hosts(
    c: &Config,
    client: &SubscriptionClientView,
) -> Vec<(Option<String>, Host)> {
    let cat = adapt_legacy_v1_to_catalogue(c);
    let all_hosts = collect_hosts_with_direct_fallback(c);
    let now_unix = now_unix_secs();

    let scoped = !client.inbounds.is_empty() || !client.groups.is_empty();
    let mut allowed_host_ids: BTreeSet<String> = BTreeSet::new();
    let mut allowed_inbound_ids: BTreeSet<String> = BTreeSet::new();
    if scoped {
        for ib_id in &client.inbounds {
            allowed_inbound_ids.insert(ib_id.to_string());
        }
        for gid in &client.groups {
            if let Some(group) = cat.groups.get(gid)
                && group.enabled
            {
                for hid in &group.hosts {
                    allowed_host_ids.insert(hid.to_string());
                }
                for ib_id in &group.inbounds {
                    allowed_inbound_ids.insert(ib_id.to_string());
                }
            }
        }
    }

    all_hosts
        .into_iter()
        .filter(|(hid, host)| {
            let Some(target) = Catalogue::resolve_inbound_target(c, &host.inbound) else {
                return false;
            };
            if !target.is_effective_enabled(now_unix) {
                return false;
            }
            if !scoped {
                return true;
            }
            let in_hosts = hid.as_ref().is_some_and(|id| allowed_host_ids.contains(id));
            let in_inbounds = allowed_inbound_ids.contains(&target.id)
                || allowed_inbound_ids.contains(&host.inbound);
            in_hosts || in_inbounds
        })
        .collect()
}

/// Compile share links for a `SubscriptionClientView` across all authorized hosts (including
/// synthesized Direct Host fallbacks for standalone inbounds).
pub fn compile_client_share_links(
    c: &Config,
    s: &Secrets,
    client: &SubscriptionClientView,
    include_qr: bool,
) -> Result<Vec<CompiledShareLink>, DomainError> {
    let identity = ShareClientIdentity::from_subscription_client(client);
    let hosts = collect_client_hosts(c, client);
    let now_unix = now_unix_secs();
    let mut out = Vec::new();
    for (_, host) in hosts {
        let Some(target) = Catalogue::resolve_inbound_target(c, &host.inbound) else {
            continue;
        };
        if !target.is_effective_enabled(now_unix) || !target_supports_share_uri(&target) {
            continue;
        }
        let compiled = compile_host_share_links(c, s, &host, &identity, include_qr)?;
        out.extend(compiled);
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
            sniffing_metadata_only: None,
            sniffing_domains_excluded: Vec::new(),
            sniffing_ips_excluded: Vec::new(),
            protocol_settings: None,
            transport_settings: None,
            security_settings: None,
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

    #[test]
    fn direct_host_fallback_and_subscription_client_multi_protocol_export() {
        use nodectl_contracts::ports::{ProxyAuthMode, SubscriptionClientView};

        let (mut cfg, mut secrets) = golden_config_and_secrets();
        let ib_shared_id = "11111111-1111-4111-8111-111111111111".parse().unwrap();
        let ib_ss22_id = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let ib_trojan_id = "33333333-3333-4333-8333-333333333333".parse().unwrap();
        let ib_raw_reality_id = "44444444-4444-4444-8444-444444444444".parse().unwrap();
        let ib_ss_with_2022_method_id = "55555555-5555-4555-8555-555555555555".parse().unwrap();
        let disabled_group_id = "66666666-6666-4666-8666-666666666666".parse().unwrap();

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
            ib_shared_id,
            make_ib(
                "standalone-ws",
                Protocol::Vless,
                Transport::Ws,
                Security::Tls,
                Listener::SharedHttps,
                0,
                "/ws-direct",
            ),
        );
        cat.inbounds.insert(
            ib_ss22_id,
            make_ib(
                "standalone-ss22",
                Protocol::Shadowsocks2022,
                Transport::Raw,
                Security::None,
                Listener::Dedicated,
                10446,
                "",
            ),
        );
        cat.inbounds.insert(
            ib_trojan_id,
            make_ib(
                "standalone-trojan",
                Protocol::Trojan,
                Transport::Raw,
                Security::Tls,
                Listener::Dedicated,
                10445,
                "",
            ),
        );
        cat.inbounds.insert(
            ib_raw_reality_id,
            make_ib(
                "standalone-raw-reality",
                Protocol::Vless,
                Transport::Raw,
                Security::Reality,
                Listener::Dedicated,
                10447,
                "",
            ),
        );
        cat.inbounds.insert(
            ib_ss_with_2022_method_id,
            make_ib(
                "standalone-ss-2022-method",
                Protocol::Shadowsocks,
                Transport::Raw,
                Security::None,
                Listener::Dedicated,
                10448,
                "",
            ),
        );
        cat.groups.insert(
            disabled_group_id,
            nodectl_contracts::catalogue::Group {
                name: "disabled-grp".into(),
                description: String::new(),
                enabled: false,
                inbounds: BTreeSet::from([ib_trojan_id]),
                hosts: BTreeSet::new(),
            },
        );
        secrets
            .inbounds
            .entry(ib_ss_with_2022_method_id)
            .or_default()
            .ss_method = Some("2022-blake3-aes-256-gcm".into());
        // Zero Host records attached!
        cfg.management = Some(cat);

        let fallback_hosts = collect_hosts_with_direct_fallback(&cfg);
        assert_eq!(fallback_hosts.len(), 5);
        let ws_host = fallback_hosts
            .iter()
            .find(|(_, h)| h.inbound == ib_shared_id.to_string())
            .map(|(_, h)| h)
            .unwrap();
        assert_eq!(ws_host.port, 443);
        assert_eq!(ws_host.security, HostSecurity::Tls);
        assert_eq!(ws_host.addresses, vec!["speedtest.example.com"]);

        let client_uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".parse().unwrap();
        let client = SubscriptionClientView {
            account_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".parse().unwrap(),
            name: "Alice".into(),
            auth_mode: ProxyAuthMode::Direct,
            uuid: client_uuid,
            password: "alice-secret-password".into(),
            flow: Some("xtls-rprx-vision".into()),
            sub_id: "sub_alice_123".into(),
            enabled: true,
            active: true,
            groups: vec![disabled_group_id],
            inbounds: vec![
                ib_shared_id,
                ib_ss22_id,
                ib_raw_reality_id,
                ib_ss_with_2022_method_id,
            ],
            used_up_bytes: 100,
            used_down_bytes: 200,
            quota_bytes: Some(1024),
            expires_at: Some(2_000_000_000),
            external_links: Vec::new(),
        };

        // Scoped to 4 inbounds + disabled_group_id (disabled group must NOT grant ib_trojan_id)
        let links = compile_client_share_links(&cfg, &secrets, &client, false).unwrap();
        assert_eq!(links.len(), 4);
        assert!(!links.iter().any(|l| l.scheme == "trojan"));

        // P0-1: VLESS WS must OMIT flow; VLESS Raw+Reality must INCLUDE flow
        let ws_link = links
            .iter()
            .find(|l| l.inbound == ib_shared_id.to_string())
            .unwrap();
        assert!(ws_link.uri.contains(&client_uuid.to_string()));
        assert!(
            !ws_link.uri.contains("flow="),
            "VLESS WS URI must never emit flow, got: {}",
            ws_link.uri
        );
        assert!(ws_link.uri.contains("security=tls"));

        let reality_link = links
            .iter()
            .find(|l| l.inbound == ib_raw_reality_id.to_string())
            .unwrap();
        assert!(reality_link.uri.contains(&client_uuid.to_string()));
        assert!(
            reality_link.uri.contains("flow=xtls-rprx-vision"),
            "VLESS Raw+Reality URI must emit vision flow, got: {}",
            reality_link.uri
        );

        let ss22_link = links
            .iter()
            .find(|l| l.inbound == ib_ss22_id.to_string())
            .unwrap();
        let expected_user_key =
            derive_ss2022_user_key("alice-secret-password", "2022-blake3-aes-128-gcm");
        let encoded_user_key = utf8_percent_encode(&expected_user_key, USERINFO_SET).to_string();
        assert!(
            ss22_link.uri.contains(&format!(":{encoded_user_key}@")),
            "SS-2022 URI must embed derived SIP022 user key, got: {}",
            ss22_link.uri
        );

        // P1-4: Protocol::Shadowsocks with 2022-blake3-* method also emits SIP022 server_psk:user_psk
        let ss_2022_method_link = links
            .iter()
            .find(|l| l.inbound == ib_ss_with_2022_method_id.to_string())
            .unwrap();
        let expected_256_user_key =
            derive_ss2022_user_key("alice-secret-password", "2022-blake3-aes-256-gcm");
        let encoded_256_user_key =
            utf8_percent_encode(&expected_256_user_key, USERINFO_SET).to_string();
        assert!(
            ss_2022_method_link
                .uri
                .starts_with("ss://2022-blake3-aes-256-gcm:")
                && ss_2022_method_link
                    .uri
                    .contains(&format!(":{encoded_256_user_key}@")),
            "Protocol::Shadowsocks with 2022-blake3-* must emit SIP022 userinfo, got: {}",
            ss_2022_method_link.uri
        );

        // Unscoped (empty inbounds + empty groups) includes all 5 enabled inbounds
        let mut unscoped_client = client.clone();
        unscoped_client.inbounds.clear();
        unscoped_client.groups.clear();
        let all_links =
            compile_client_share_links(&cfg, &secrets, &unscoped_client, false).unwrap();
        assert_eq!(all_links.len(), 5);
        let tr_link = all_links.iter().find(|l| l.scheme == "trojan").unwrap();
        assert!(tr_link.uri.starts_with("trojan://alice-secret-password@"));
    }

    #[test]
    fn share_uri_emits_mkcp_params_hy2_salamander_and_enforces_expires() {
        use nodectl_contracts::catalogue::{InboundProtocolSettings, InboundTransportSettings};

        let (mut cfg, secrets) = golden_config_and_secrets();
        let uid_vless_kcp = "11111111-1111-4111-8111-111111111101".parse().unwrap();
        let uid_vmess_kcp = "11111111-1111-4111-8111-111111111102".parse().unwrap();
        let uid_hy2 = "11111111-1111-4111-8111-111111111103".parse().unwrap();
        let uid_expired = "11111111-1111-4111-8111-111111111104".parse().unwrap();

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
        let mut vl_kcp = mk_ib(
            "vl-kcp",
            Protocol::Vless,
            Transport::Mkcp,
            Security::None,
            20001,
        );
        vl_kcp.transport_settings = Some(InboundTransportSettings {
            kcp_header_type: Some(MkcpHeaderType::WechatVideo),
            kcp_seed: Some("kcp-seed-1".into()),
            ..Default::default()
        });
        let mut vm_kcp = mk_ib(
            "vm-kcp",
            Protocol::Vmess,
            Transport::Mkcp,
            Security::None,
            20002,
        );
        vm_kcp.transport_settings = Some(InboundTransportSettings {
            kcp_header_type: Some(MkcpHeaderType::Srtp),
            kcp_seed: Some("vmess-seed".into()),
            ..Default::default()
        });
        let mut hy2 = mk_ib(
            "hy2-sal",
            Protocol::Hysteria2,
            Transport::Hysteria,
            Security::Tls,
            20003,
        );
        hy2.protocol_settings = Some(InboundProtocolSettings {
            hy2_salamander_password: Some("sal-pw".into()),
            hy2_udphop: Some(nodectl_contracts::catalogue::HysteriaUdphop {
                ports: "20000-25000".into(),
                interval: Some("30".into()),
            }),
            ..Default::default()
        });
        let mut expired = mk_ib(
            "exp-tr",
            Protocol::Trojan,
            Transport::Raw,
            Security::Tls,
            20004,
        );
        expired.expires = Some(1);

        cat.inbounds.insert(uid_vless_kcp, vl_kcp);
        cat.inbounds.insert(uid_vmess_kcp, vm_kcp);
        cat.inbounds.insert(uid_hy2, hy2);
        cat.inbounds.insert(uid_expired, expired);
        cfg.management = Some(cat);

        // collect_hosts_with_direct_fallback omits expired inbound
        let collected = collect_hosts_with_direct_fallback(&cfg);
        assert_eq!(collected.len(), 3);
        assert!(
            collected
                .iter()
                .all(|(_, h)| h.inbound != uid_expired.to_string())
        );

        // VLESS mKCP URI
        let vl_host = &collected
            .iter()
            .find(|(_, h)| h.inbound == uid_vless_kcp.to_string())
            .unwrap()
            .1;
        let vl_link = compile_share_uri(
            &cfg,
            &secrets,
            vl_host,
            "speedtest.example.com",
            "vl-kcp",
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(vl_link.uri.contains("type=kcp"));
        assert!(vl_link.uri.contains("headerType=wechat-video"));
        assert!(vl_link.uri.contains("seed=kcp-seed-1"));

        // VMess mKCP URI
        let vm_host = &collected
            .iter()
            .find(|(_, h)| h.inbound == uid_vmess_kcp.to_string())
            .unwrap()
            .1;
        let vm_link = compile_share_uri(
            &cfg,
            &secrets,
            vm_host,
            "speedtest.example.com",
            "vm-kcp",
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        let vm_b64 = vm_link.uri.strip_prefix("vmess://").unwrap();
        let vm_json: serde_json::Value =
            serde_json::from_slice(&BASE64_STANDARD.decode(vm_b64).unwrap()).unwrap();
        assert_eq!(vm_json["net"], "kcp");
        assert_eq!(vm_json["type"], "srtp");
        assert_eq!(vm_json["path"], "vmess-seed");

        // Hysteria2 Salamander URI
        let hy2_host = &collected
            .iter()
            .find(|(_, h)| h.inbound == uid_hy2.to_string())
            .unwrap()
            .1;
        let hy2_link = compile_share_uri(
            &cfg,
            &secrets,
            hy2_host,
            "speedtest.example.com",
            "hy2-sal",
            &ShareClientIdentity::NodeDefault,
            false,
        )
        .unwrap();
        assert!(hy2_link.uri.contains("obfs=salamander"));
        assert!(hy2_link.uri.contains("obfs-password=sal-pw"));
        assert!(hy2_link.uri.contains("mport=20000-25000"));

        // synthesize_direct_host returns None for expired inbound even when enabled=true
        let exp_target = Catalogue::resolve_inbound_target(&cfg, &uid_expired.to_string()).unwrap();
        assert!(synthesize_direct_host(&cfg, &exp_target).is_none());

        // Expired inbound rejected directly by compile_share_uri
        let mut exp_host = hy2_host.clone();
        exp_host.inbound = uid_expired.to_string();
        assert!(
            compile_share_uri(
                &cfg,
                &secrets,
                &exp_host,
                "speedtest.example.com",
                "exp",
                &ShareClientIdentity::NodeDefault,
                false,
            )
            .is_err()
        );
    }
}
