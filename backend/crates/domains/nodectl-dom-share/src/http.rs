use crate::{
    SHARE_SOCKET, ShareDomain,
    dto::{
        ShareRevokeData, ShareRevokeResponse, ShareRotateData, ShareRotateResponse,
        ShareStatusData, ShareStatusResponse,
    },
};
use axum::{
    Router,
    extract::State,
    response::Response,
    routing::{get, post},
};
use nodectl_contracts::api_dto::ApiErrorResponse;
use nodectl_http::{
    AuthedRead, DomainHttpContributor, DomainState, HttpRuntime, StepUpWrite, error_response,
    json_ok,
};
use nodectl_render::render_qr_svg;
use std::sync::Arc;
use utoipa::OpenApi;

#[utoipa::path(
    get,
    path = "/share",
    tag = "access",
    security(("session" = [])),
    responses((status = 200, body = ShareStatusResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_share_status(
    _auth: AuthedRead,
    State(state): State<DomainState<ShareDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let status = ShareDomain::access_status(&store);
            let cfg = store.load_raw_inputs().ok().map(|(c, _)| c);
            let enabled_in_config = cfg.as_ref().is_some_and(|c| c.distributes());
            let endpoint_url = cfg
                .as_ref()
                .map(|c| format!("{}/nodes/", c.public_subscription_base_url()))
                .unwrap_or_default();
            Ok(ShareStatusResponse {
                data: ShareStatusData {
                    enabled_in_config,
                    configured: status["configured"].as_bool().unwrap_or(false),
                    revoked: status["revoked"].as_bool().unwrap_or(false),
                    endpoint_url,
                    socket_path: SHARE_SOCKET.to_owned(),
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
    post,
    path = "/share/rotate",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    responses((status = 200, body = ShareRotateResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_share_rotate(
    _auth: StepUpWrite,
    State(state): State<DomainState<ShareDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let token = ShareDomain::rotate_token(&store)?;
            let endpoint_url = store
                .load_raw_inputs()
                .ok()
                .map(|(c, _)| format!("{}/nodes/", c.public_subscription_base_url()))
                .unwrap_or_else(|| "https:///nodes/".to_owned());
            let qr_svg = render_qr_svg(&endpoint_url).ok();
            // best-effort: token already atomically rotated on disk.
            let _ = audit.append("admin", "share_rotate", true, None);
            Ok(ShareRotateResponse {
                data: ShareRotateData {
                    token,
                    endpoint_url,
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
    post,
    path = "/share/revoke",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    responses((status = 200, body = ShareRevokeResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_share_revoke(
    _auth: StepUpWrite,
    State(state): State<DomainState<ShareDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            ShareDomain::revoke_token(&store)?;
            // best-effort: distribution access already atomically revoked.
            let _ = audit.append("admin", "share_revoke", true, None);
            Ok(ShareRevokeResponse {
                data: ShareRevokeData { revoked: true },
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
    paths(handle_share_status, handle_share_rotate, handle_share_revoke),
    components(schemas(
        ShareStatusData,
        ShareStatusResponse,
        ShareRotateData,
        ShareRotateResponse,
        ShareRevokeData,
        ShareRevokeResponse,
    ))
)]
pub struct ShareApiDoc;

pub struct ShareHttpContributor {
    domain: Arc<ShareDomain>,
}

impl ShareHttpContributor {
    pub fn new(domain: Arc<ShareDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for ShareHttpContributor {
    fn id(&self) -> &'static str {
        "dom.share"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/share", get(handle_share_status))
            .route("/share/rotate", post(handle_share_rotate))
            .route("/share/revoke", post(handle_share_revoke))
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        ShareApiDoc::openapi()
    }
}
