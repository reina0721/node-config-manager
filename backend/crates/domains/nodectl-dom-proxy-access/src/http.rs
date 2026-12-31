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
    ports::{ClientResetCycle, ProxyAuthMode},
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, error_response,
    json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::{mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles, render_qr_svg};
use std::sync::Arc;
use utoipa::OpenApi;
use uuid::Uuid;

/// Build zero-header `/nodes/sub/{sub_id}` subscription URLs for a Direct (or token-bearing) account.
pub(crate) fn build_direct_sub_links(
    id: Uuid,
    account_id: Uuid,
    label: String,
    auth_mode: ProxyAuthMode,
    sub_id: &str,
    cfg_domain: &str,
) -> DeviceLinksData {
    let sub_base = if cfg_domain.trim().is_empty() {
        format!("/nodes/sub/{sub_id}")
    } else {
        format!("https://{cfg_domain}/nodes/sub/{sub_id}")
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
            let cfg_domain = store
                .load_raw_inputs()
                .ok()
                .map(|(c, _)| c.node.domain)
                .unwrap_or_default();
            let url = format!("https://{cfg_domain}/nodes/");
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
            let cfg_domain = store
                .load_raw_inputs()
                .ok()
                .map(|(c, _)| c.node.domain)
                .unwrap_or_default();

            if let Some(acct) = db.accounts.get(&id) {
                return Ok(DeviceLinksResponse {
                    data: build_direct_sub_links(
                        acct.id,
                        acct.id,
                        acct.username.clone(),
                        acct.auth_mode,
                        &acct.sub_id,
                        &cfg_domain,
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
                        &cfg_domain,
                    ),
                });
            }

            let base = format!("https://{cfg_domain}/nodes/");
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
            let db = domain.load()?;
            let dev_uuid = if let Some(acct) = db.accounts.get(&id) {
                if acct.disabled {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "proxy-access account is disabled",
                    ));
                }
                acct.uuid.to_string()
            } else {
                let device = db.devices.get(&id).ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "proxy-access device not found")
                })?;
                if !device.active {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "proxy-access device has been revoked",
                    ));
                }
                device.transit_uuid.to_string()
            };

            let validated = store.load_validated_inputs()?;
            let mut secrets = validated.secrets().clone();
            // Bind this exported client profile exclusively to the client's dedicated UUID
            // across ALL VLESS inbounds (materialized defaults + custom VLESS inbounds).
            secrets.xhttp_uuid = dev_uuid.clone();
            secrets.ws_uuid = dev_uuid.clone();
            secrets.reality_uuid = dev_uuid.clone();
            let cat =
                nodectl_contracts::catalogue::adapt_legacy_v1_to_catalogue(validated.config());
            for (ib_id, ib) in &cat.inbounds {
                if matches!(
                    ib.protocol,
                    nodectl_contracts::catalogue::Protocol::Vless
                        | nodectl_contracts::catalogue::Protocol::Xhttp
                        | nodectl_contracts::catalogue::Protocol::Ws
                        | nodectl_contracts::catalogue::Protocol::Reality
                ) {
                    secrets.inbounds.entry(*ib_id).or_default().client_uuid =
                        Some(dev_uuid.clone());
                }
            }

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
