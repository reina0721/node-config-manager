use crate::{
    ProxyAccessDomain,
    dto::{
        BatchAccountInput, DeviceLinksData, DeviceLinksResponse, DeviceProfileData,
        DeviceProfileResponse, ProxyAccessActionRequest, ProxyAccessActionResponse,
        ProxyAccessActionResult, ProxyAccessData, ProxyAccessExportData, ProxyAccessExportResponse,
        ProxyAccessResponse, ProxyAccountSummary, ProxyDeviceSummary,
    },
};
use axum::{
    Json, Router,
    extract::{Path, State},
    response::Response,
    routing::get,
};
use nodectl_contracts::{
    api_dto::ApiErrorResponse,
    ports::{ClientResetCycle, ProxyAuthMode, ProxyClientLookupPort},
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, error_response,
    json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::{
    client_export::secrets_for_subscription_client, mihomo_proxies_yaml, mihomo_weighted_yaml,
    render_profiles, render_qr_svg,
};
use std::sync::Arc;
use utoipa::OpenApi;
use uuid::Uuid;

fn resolve_public_base_url(store: &nodectl_sys_store::ReleaseStore) -> String {
    store
        .load_raw_inputs()
        .ok()
        .and_then(|(c, _)| {
            let has_override = c
                .distribution
                .as_ref()
                .and_then(|d| d.public_base_url.as_deref())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if has_override || !c.node.domain.trim().is_empty() {
                Some(c.public_subscription_base_url())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

/// Build zero-header `/nodes/sub/{sub_id}` subscription URLs for a Direct (or token-bearing) account.
pub(crate) fn build_direct_sub_links(
    id: Uuid,
    account_id: Uuid,
    label: String,
    auth_mode: ProxyAuthMode,
    sub_id: &str,
    base_or_domain: &str,
) -> DeviceLinksData {
    let trimmed = base_or_domain.trim().trim_end_matches('/');
    let sub_base = if trimmed.is_empty() {
        format!("/nodes/sub/{sub_id}")
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        format!("{trimmed}/nodes/sub/{sub_id}")
    } else {
        format!("https://{trimmed}/nodes/sub/{sub_id}")
    };
    let qr_svg = render_qr_svg(&sub_base).ok();
    DeviceLinksData {
        id,
        account_id,
        label,
        auth_mode,
        sub_id: Some(sub_id.to_owned()),
        url: sub_base.clone(),
        base64_url: format!("{sub_base}?format=base64"),
        mihomo_url: format!("{sub_base}?format=mihomo"),
        mihomo_weighted_url: format!("{sub_base}?format=mihomo-weighted"),
        singbox_url: format!("{sub_base}?format=singbox"),
        xray_url: format!("{sub_base}?format=xray"),
        html_url: format!("{sub_base}?format=html"),
        qr_svg,
    }
}

#[utoipa::path(
    get,
    path = "/proxy-access",
    tag = "access",
    security(("session" = [])),
    responses((status = 200, body = ProxyAccessResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_proxy_access_get(
    _auth: AuthedRead,
    State(state): State<DomainState<ProxyAccessDomain>>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let res = state
        .http
        .blocking
        .run(move || {
            Ok(ProxyAccessResponse {
                data: domain.snapshot()?,
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/proxy-access",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    request_body = ProxyAccessActionRequest,
    responses((status = 200, body = ProxyAccessActionResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_proxy_access_post(
    _auth: AuthedWrite,
    State(state): State<DomainState<ProxyAccessDomain>>,
    Json(req): Json<ProxyAccessActionRequest>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let result = domain.execute_action(&req.action, &req.payload)?;
            // best-effort: state mutation already committed atomically before telemetry append.
            let _ = audit.append("admin", &format!("proxy_access:{}", req.action), true, None);
            Ok(ProxyAccessActionResponse { data: result })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/proxy-access/export",
    tag = "access",
    security(("session" = [])),
    responses((status = 200, body = ProxyAccessExportResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_proxy_access_export(
    _auth: AuthedRead,
    State(state): State<DomainState<ProxyAccessDomain>>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let db = domain.load()?;
            let base = resolve_public_base_url(&store);
            let url = if base.is_empty() {
                "/nodes/".to_owned()
            } else {
                format!("{base}/nodes/")
            };
            let qr_svg = render_qr_svg(&url).ok();
            let accounts = db
                .accounts
                .values()
                .map(|a| BatchAccountInput {
                    username: a.username.clone(),
                    auth_mode: a.auth_mode,
                    device_limit: a.device_limit,
                    password: None,
                    uuid: Some(a.uuid),
                    sub_id: Some(a.sub_id.clone()),
                    flow: a.flow.clone(),
                    limit_ip: a.limit_ip,
                    start_after_first_use: a.start_after_first_use,
                    reset_cycle: a.reset_cycle,
                    quota_bytes: a.quota_bytes,
                    expires_at: a.expires_at,
                    inbounds: a.inbounds.iter().copied().collect(),
                    groups: a.groups.iter().copied().collect(),
                    external_links: a.external_links.clone(),
                })
                .collect();
            Ok(ProxyAccessExportResponse {
                data: ProxyAccessExportData {
                    subscription_url: url,
                    qr_svg,
                    accounts,
                },
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/proxy-access/client-links/{id}",
    tag = "access",
    security(("session" = [])),
    params(("id" = Uuid, Path, description = "Account UUID (Direct/DeviceClaim) or registered device UUID")),
    responses((status = 200, body = DeviceLinksResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_proxy_access_client_links(
    _auth: AuthedRead,
    State(state): State<DomainState<ProxyAccessDomain>>,
    Path(id): Path<Uuid>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let db = domain.load()?;
            let cfg_base = resolve_public_base_url(&store);

            if let Some(acct) = db.accounts.get(&id) {
                return Ok(DeviceLinksResponse {
                    data: build_direct_sub_links(
                        acct.id,
                        acct.id,
                        acct.username.clone(),
                        acct.auth_mode,
                        &acct.sub_id,
                        &cfg_base,
                    ),
                });
            }

            let device = db.devices.get(&id).ok_or_else(|| {
                DomainError::new(
                    ErrorCode::NotFound,
                    "proxy-access account or device not found",
                )
            })?;
            if let Some(acct) = db.accounts.get(&device.account_id)
                && acct.auth_mode == ProxyAuthMode::Direct
            {
                return Ok(DeviceLinksResponse {
                    data: build_direct_sub_links(
                        device.id,
                        acct.id,
                        device.label.clone(),
                        acct.auth_mode,
                        &acct.sub_id,
                        &cfg_base,
                    ),
                });
            }

            let base = if cfg_base.is_empty() {
                "/nodes/".to_owned()
            } else {
                format!("{cfg_base}/nodes/")
            };
            let url = format!("{base}?device={id}");
            let qr_svg = render_qr_svg(&url).ok();
            Ok(DeviceLinksResponse {
                data: DeviceLinksData {
                    id: device.id,
                    account_id: device.account_id,
                    label: device.label.clone(),
                    auth_mode: ProxyAuthMode::DeviceClaim,
                    sub_id: db
                        .accounts
                        .get(&device.account_id)
                        .map(|a| a.sub_id.clone()),
                    url: url.clone(),
                    base64_url: format!("{base}api/profiles/xray?device={id}"),
                    mihomo_url: format!("{base}api/profiles/mihomo?device={id}"),
                    mihomo_weighted_url: format!("{base}api/profiles/mihomo-weighted?device={id}"),
                    singbox_url: format!("{base}api/profiles/singbox?device={id}"),
                    xray_url: format!("{base}api/profiles/xray?device={id}"),
                    html_url: url,
                    qr_svg,
                },
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

fn resolve_profile_secrets(
    domain: &ProxyAccessDomain,
    validated: &nodectl_contracts::ValidatedConfig,
    id: Uuid,
) -> Result<nodectl_contracts::Secrets, DomainError> {
    if let Some(client) = domain.get_account_client(id)? {
        if !client.active || !client.enabled {
            return Err(DomainError::new(
                ErrorCode::Forbidden,
                "proxy-access account is disabled, expired, or over quota",
            ));
        }
        return Ok(secrets_for_subscription_client(
            validated.config(),
            validated.secrets(),
            &client,
        ));
    }

    let device = domain
        .get_client(id)?
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "proxy-access device not found"))?;
    if !device.active {
        return Err(DomainError::new(
            ErrorCode::Forbidden,
            "proxy-access device is revoked or account is disabled, expired, or over quota",
        ));
    }
    let dev_uuid = device.transit_uuid.to_string();
    let mut secrets = validated.secrets().clone();
    // Bind this exported client profile exclusively to the device's dedicated UUID
    // across ALL VLESS inbounds (materialized defaults + custom VLESS inbounds).
    secrets.xhttp_uuid = dev_uuid.clone();
    secrets.ws_uuid = dev_uuid.clone();
    secrets.reality_uuid = dev_uuid.clone();
    let cat = nodectl_contracts::catalogue::adapt_legacy_v1_to_catalogue(validated.config());
    for (ib_id, ib) in &cat.inbounds {
        if matches!(
            ib.protocol,
            nodectl_contracts::catalogue::Protocol::Vless
                | nodectl_contracts::catalogue::Protocol::Xhttp
                | nodectl_contracts::catalogue::Protocol::Ws
                | nodectl_contracts::catalogue::Protocol::Reality
        ) {
            secrets.inbounds.entry(*ib_id).or_default().client_uuid = Some(dev_uuid.clone());
        }
    }
    Ok(secrets)
}

#[utoipa::path(
    get,
    path = "/proxy-access/profile/{id}/{format}",
    tag = "access",
    security(("session" = [])),
    params(
        ("id" = Uuid, Path, description = "Account UUID or registered device UUID"),
        ("format" = String, Path, description = "xray | mihomo | mihomo-weighted")
    ),
    responses((status = 200, body = DeviceProfileResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_proxy_access_profile(
    _auth: AuthedRead,
    State(state): State<DomainState<ProxyAccessDomain>>,
    Path((id, format)): Path<(Uuid, String)>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let validated = store.load_validated_inputs()?;
            let secrets = resolve_profile_secrets(&domain, &validated, id)?;

            let (filename, content_type, content) = match format.as_str() {
                "xray" => {
                    let profiles = render_profiles(validated.config(), &secrets)?;
                    let body = serde_json::to_string_pretty(&profiles).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "encode xray profile").with_source(e)
                    })?;
                    (
                        format!("nodectl-device-{}.xray.json", id.simple()),
                        "application/json".to_owned(),
                        body,
                    )
                }
                "mihomo" => {
                    let bytes = mihomo_proxies_yaml(validated.config(), &secrets)?;
                    let yaml = String::from_utf8(bytes).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "decode mihomo YAML").with_source(e)
                    })?;
                    (
                        format!("nodectl-device-{}.mihomo.yaml", id.simple()),
                        "application/yaml".to_owned(),
                        yaml,
                    )
                }
                "mihomo-weighted" => {
                    let bytes = mihomo_weighted_yaml(validated.config(), &secrets, None)?;
                    let yaml = String::from_utf8(bytes).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML")
                            .with_source(e)
                    })?;
                    (
                        format!("nodectl-device-{}.mihomo-weighted.yaml", id.simple()),
                        "application/yaml".to_owned(),
                        yaml,
                    )
                }
                other => {
                    return Err(DomainError::validation(format!(
                        "unsupported client export format `{other}`"
                    )));
                }
            };
            Ok(DeviceProfileResponse {
                data: DeviceProfileData {
                    device_id: id,
                    format,
                    filename,
                    content_type,
                    content,
                },
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        handle_proxy_access_get,
        handle_proxy_access_post,
        handle_proxy_access_export,
        handle_proxy_access_client_links,
        handle_proxy_access_profile,
    ),
    components(schemas(
        ProxyAuthMode,
        ClientResetCycle,
        ProxyAccountSummary,
        ProxyDeviceSummary,
        ProxyAccessData,
        ProxyAccessResponse,
        BatchAccountInput,
        ProxyAccessActionRequest,
        ProxyAccessActionResult,
        ProxyAccessActionResponse,
        ProxyAccessExportData,
        ProxyAccessExportResponse,
        DeviceLinksData,
        DeviceLinksResponse,
        DeviceProfileData,
        DeviceProfileResponse,
    ))
)]
pub struct ProxyAccessApiDoc;

pub struct ProxyAccessHttpContributor {
    domain: Arc<ProxyAccessDomain>,
}

impl ProxyAccessHttpContributor {
    pub fn new(domain: Arc<ProxyAccessDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for ProxyAccessHttpContributor {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route(
                "/proxy-access",
                get(handle_proxy_access_get).post(handle_proxy_access_post),
            )
            .route("/proxy-access/export", get(handle_proxy_access_export))
            .route(
                "/proxy-access/client-links/{id}",
                get(handle_proxy_access_client_links),
            )
            .route(
                "/proxy-access/profile/{id}/{format}",
                get(handle_proxy_access_profile),
            )
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        ProxyAccessApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        Config, Secrets, ValidatedConfig,
        catalogue::{
            Catalogue, Inbound, Listener, Protocol, Security, Transport, derive_ss2022_user_key,
        },
        config::{
            Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp, Website,
            Ws, Xhttp,
        },
    };
    use nodectl_sys_store::ReleaseStore;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn profile_secrets_enforces_expiry_and_populates_vmess_trojan_ss2022_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = ProxyAccessDomain::new(store, None);

        let active_id = dom
            .execute_action(
                "create_account",
                &json!({
                    "username": "multi_proto_user",
                    "password": "client-secret-pw"
                }),
            )
            .unwrap()
            .id
            .unwrap();
        let expired_id = dom
            .execute_action(
                "create_account",
                &json!({
                    "username": "expired_profile_user",
                    "expires_at": 1
                }),
            )
            .unwrap()
            .id
            .unwrap();

        let vmess_id = Uuid::new_v4();
        let trojan_id = Uuid::new_v4();
        let ss22_id = Uuid::new_v4();
        let make_ib = |remark: &str, protocol, transport, security, port| Inbound {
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
        cat.inbounds.insert(
            vmess_id,
            make_ib(
                "vmess",
                Protocol::Vmess,
                Transport::Raw,
                Security::Tls,
                11001,
            ),
        );
        cat.inbounds.insert(
            trojan_id,
            make_ib(
                "trojan",
                Protocol::Trojan,
                Transport::Raw,
                Security::Tls,
                11002,
            ),
        );
        cat.inbounds.insert(
            ss22_id,
            make_ib(
                "ss22",
                Protocol::Shadowsocks2022,
                Transport::Raw,
                Security::None,
                11003,
            ),
        );
        let cfg = Config {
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
            management: Some(cat),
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
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();

        // Expired account must be rejected with Forbidden
        let err = resolve_profile_secrets(&dom, &validated, expired_id).unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // Active account receives VMess UUID, Trojan password, and SIP022 SS-2022 server:user PSK
        let acct = dom.get_account_client(active_id).unwrap().unwrap();
        let resolved = resolve_profile_secrets(&dom, &validated, active_id).unwrap();
        assert_eq!(
            resolved.inbounds[&vmess_id].client_uuid.as_deref(),
            Some(acct.uuid.to_string().as_str())
        );
        assert_eq!(
            resolved.inbounds[&trojan_id].password.as_deref(),
            Some("client-secret-pw")
        );
        let expected_user_key =
            derive_ss2022_user_key("client-secret-pw", "2022-blake3-aes-128-gcm");
        assert!(
            resolved.inbounds[&ss22_id]
                .password
                .as_deref()
                .unwrap()
                .ends_with(&format!(":{expected_user_key}"))
        );
    }
}
