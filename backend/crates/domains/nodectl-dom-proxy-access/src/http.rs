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
use nodectl_contracts::api_dto::ApiErrorResponse;
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, error_response,
    json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::{mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles, render_qr_svg};
use std::sync::Arc;
use utoipa::OpenApi;
use uuid::Uuid;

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
                    device_limit: a.device_limit,
                    password: None,
                    expires_at: a.expires_at,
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
    params(("id" = Uuid, Path, description = "Registered device UUID")),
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
            let device = db.devices.get(&id).ok_or_else(|| {
                DomainError::new(ErrorCode::NotFound, "proxy-access device not found")
            })?;
            let cfg_domain = store
                .load_raw_inputs()
                .ok()
                .map(|(c, _)| c.node.domain)
                .unwrap_or_default();
            let base = format!("https://{cfg_domain}/nodes/");
            let url = format!("{base}?device={id}");
            let qr_svg = render_qr_svg(&url).ok();
            Ok(DeviceLinksResponse {
                data: DeviceLinksData {
                    id: device.id,
                    account_id: device.account_id,
                    label: device.label.clone(),
                    url,
                    mihomo_url: format!("{base}api/profiles/mihomo?device={id}"),
                    mihomo_weighted_url: format!("{base}api/profiles/mihomo-weighted?device={id}"),
                    xray_url: format!("{base}api/profiles/xray?device={id}"),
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
        ("id" = Uuid, Path, description = "Registered device UUID"),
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
            let device = db.devices.get(&id).ok_or_else(|| {
                DomainError::new(ErrorCode::NotFound, "proxy-access device not found")
            })?;
            if !device.active {
                return Err(DomainError::new(
                    ErrorCode::Forbidden,
                    "proxy-access device has been revoked",
                ));
            }
            let validated = store.load_validated_inputs()?;
            let mut secrets = validated.secrets().clone();
            // Bind this exported client profile exclusively to the device's dedicated transit UUID
            // across ALL VLESS inbounds (materialized defaults + custom VLESS inbounds).
            let dev_uuid = device.transit_uuid.to_string();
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
