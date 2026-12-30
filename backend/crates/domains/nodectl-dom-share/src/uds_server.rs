use crate::{
    SHARE_APP_CSS, SHARE_APP_JS, SHARE_CLAIM_HTML, SHARE_CLAIM_JS, SHARE_INDEX_HTML, ShareDomain,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nodectl_contracts::ports::EnrollmentPort;
use nodectl_http::{BlockingPool, error_response};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use nodectl_render::{json_to_yaml, mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles};
use nodectl_sys_store::ReleaseStore;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

pub struct SharePortalState {
    pub store: ReleaseStore,
    pub enrollment: Option<Arc<dyn EnrollmentPort>>,
    pub shutdown: ShutdownCoordinator,
    pub blocking: BlockingPool,
}

fn portal_asset(bytes: &'static [u8], content_type: &'static str) -> Response {
    let mut resp = ([(header::CONTENT_TYPE, content_type)], bytes).into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

fn extract_share_token(headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = headers
        .get("x-share-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok.to_owned());
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn check_clean_release(store: &ReleaseStore) -> Result<(), DomainError> {
    for dirty in ["transaction.json", "deployment.json", "uninstall.json"] {
        if store.state_dir.join(dirty).exists() {
            return Err(DomainError::new(
                ErrorCode::InterruptedTransaction,
                "node distribution paused while recovery is pending",
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct VerifyTokenRequest {
    token: String,
}

async fn handle_verify(
    State(state): State<Arc<SharePortalState>>,
    Json(req): Json<VerifyTokenRequest>,
) -> Response {
    let store = state.store.clone();
    let res = state
        .blocking
        .run(move || {
            check_clean_release(&store)?;
            if !ShareDomain::verify_token(&store, req.token.trim()) {
                return Err(DomainError::new(
                    ErrorCode::Unauthorized,
                    "invalid distribution token",
                ));
            }
            let validated = store.load_validated_inputs()?;
            let c = validated.config();
            Ok(json!({
                "ok": true,
                "domain": c.node.domain,
                "weights": {
                    "xhttp": c.clients.xhttp_weight,
                    "ws": c.clients.ws_weight,
                    "reality": c.clients.reality_weight,
                },
                "formats": ["mihomo-weighted", "mihomo", "xray"],
            }))
        })
        .await;
    match res {
        Ok(val) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(val),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

async fn handle_profile(
    State(state): State<Arc<SharePortalState>>,
    headers: HeaderMap,
    Path(format): Path<String>,
) -> Response {
    let Some(token) = extract_share_token(&headers) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing distribution token",
        ));
    };
    let store = state.store.clone();
    let res = state
        .blocking
        .run(move || {
            check_clean_release(&store)?;
            if !ShareDomain::verify_token(&store, &token) {
                return Err(DomainError::new(
                    ErrorCode::Unauthorized,
                    "invalid distribution token",
                ));
            }
            let validated = store.load_validated_inputs()?;
            match format.as_str() {
                "xray" => {
                    let profiles = render_profiles(validated.config(), validated.secrets())?;
                    let body = serde_json::to_string_pretty(&profiles).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "encode xray").with_source(e)
                    })?;
                    Ok(("application/json; charset=utf-8", body))
                }
                "mihomo" => {
                    let bytes = mihomo_proxies_yaml(validated.config(), validated.secrets())?;
                    let val: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "decode mihomo YAML").with_source(e)
                    })?;
                    Ok(("application/yaml; charset=utf-8", json_to_yaml(&val)))
                }
                "mihomo-weighted" => {
                    let bytes =
                        mihomo_weighted_yaml(validated.config(), validated.secrets(), None)?;
                    let val: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML")
                            .with_source(e)
                    })?;
                    Ok(("application/yaml; charset=utf-8", json_to_yaml(&val)))
                }
                other => Err(DomainError::validation(format!(
                    "unsupported subscription format `{other}`"
                ))),
            }
        })
        .await;

    match res {
        Ok((ct, body)) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, ct),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct ClaimAuthRequest {
    request: Uuid,
    username: String,
    password: String,
}

async fn handle_claim_auth(
    State(state): State<Arc<SharePortalState>>,
    Json(req): Json<ClaimAuthRequest>,
) -> Response {
    let Some(enroll) = state.enrollment.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "proxy-access enrollment is not enabled",
        ));
    };
    let res = state
        .blocking
        .run(move || enroll.claim_authenticate(req.request, &req.username, &req.password))
        .await;
    match res {
        Ok(val) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(val),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

/// Build the `/nodes/` Axum router served over `/run/nodectl-share/api.sock`.
pub fn build_share_router(state: Arc<SharePortalState>) -> Router {
    Router::new()
        .route(
            "/nodes",
            get(|| async { portal_asset(SHARE_INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/nodes/",
            get(|| async { portal_asset(SHARE_INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/nodes/app.js",
            get(|| async { portal_asset(SHARE_APP_JS, "application/javascript; charset=utf-8") }),
        )
        .route(
            "/nodes/app.css",
            get(|| async { portal_asset(SHARE_APP_CSS, "text/css; charset=utf-8") }),
        )
        .route(
            "/nodes/claim",
            get(|| async { portal_asset(SHARE_CLAIM_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/nodes/claim.js",
            get(|| async { portal_asset(SHARE_CLAIM_JS, "application/javascript; charset=utf-8") }),
        )
        .route("/nodes/api/verify", post(handle_verify))
        .route("/nodes/api/profiles/{format}", get(handle_profile))
        .route("/nodes/claim/authenticate", post(handle_claim_auth))
        .with_state(state)
}
