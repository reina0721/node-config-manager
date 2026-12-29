use crate::{
    auth::{AdminAuth, SESSION_IDLE_TIMEOUT, SESSION_LIFETIME, STEP_UP_LIFETIME, now_secs},
    openapi::AdminApiDoc,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nodectl_contracts::{
    PresetDescriptor,
    api_dto::{
        ConfigPreviewRequest, ConfigPreviewResponse, ConfigResponse, GenericPayloadResponse,
        LoginRequest, LoginResponse, OverviewResponse, PanelStatusResponse, PresetsResponse,
        SessionResponse, SetupInitRequest, UnlockRequest, UnlockResponse,
    },
    catalogue::inbound_capabilities,
    evaluate_mutation,
    ports::SetupPort,
    spi::RenderContributor,
};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use nodectl_render::{mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles};
use nodectl_sys_host::HostMeter;
use nodectl_sys_store::{AuditLog, ReleaseStore};
use nodectl_tx::{
    JobRunner, PlanCache, StagedPlan, error_response,
    http_policy::{MAX_API_BODY_BYTES, security_headers},
};
use serde_json::json;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use utoipa::OpenApi;
use uuid::Uuid;

pub struct AdminAppState {
    pub store: ReleaseStore,
    pub allowed_origin: String,
    pub development: bool,
    pub presets: Vec<PresetDescriptor>,
    pub default_preset: String,
    pub render_contributors: Vec<Arc<dyn RenderContributor>>,
    pub setup: Option<Arc<dyn SetupPort>>,
    pub static_dir: Option<PathBuf>,
    pub shutdown: ShutdownCoordinator,
    pub auth: Mutex<AdminAuth>,
    pub meter: Mutex<HostMeter>,
    pub plans: Mutex<PlanCache>,
    pub jobs: Mutex<JobRunner>,
    pub audit: AuditLog,
}

impl AdminAppState {
    pub fn new(
        store: ReleaseStore,
        allowed_origin: String,
        development: bool,
        presets: Vec<PresetDescriptor>,
        default_preset: String,
        render_contributors: Vec<Arc<dyn RenderContributor>>,
    ) -> Self {
        let admin_dir = store.state_dir.join("admin");
        Self {
            jobs: Mutex::new(JobRunner::load(admin_dir.clone())),
            audit: AuditLog::new(admin_dir),
            store,
            allowed_origin,
            development,
            presets,
            default_preset,
            render_contributors,
            setup: None,
            static_dir: None,
            shutdown: ShutdownCoordinator::new(),
            auth: Mutex::new(AdminAuth::default()),
            meter: Mutex::new(HostMeter::default()),
            plans: Mutex::new(PlanCache::default()),
        }
    }

    pub fn with_setup(mut self, setup: Option<Arc<dyn SetupPort>>) -> Self {
        self.setup = setup;
        self
    }

    pub fn with_static_dir(mut self, static_dir: Option<PathBuf>) -> Self {
        self.static_dir = static_dir;
        self
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let (k, v) = pair.trim().split_once('=')?;
        if k == name {
            return Some(v.to_owned());
        }
    }
    None
}

fn extract_session_id(headers: &HeaderMap, dev: bool) -> Option<String> {
    if dev && let Some(v) = cookie_value(headers, "nodectl_admin_dev") {
        return Some(v);
    }
    cookie_value(headers, "__Secure-nodectl_nc")
        .or_else(|| cookie_value(headers, "__Host-nodectl_admin"))
}

fn verify_origin(state: &AdminAppState, headers: &HeaderMap) -> Result<(), DomainError> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if origin != state.allowed_origin {
        return Err(DomainError::new(
            ErrorCode::OriginDenied,
            "request origin does not match configured console origin",
        ));
    }
    Ok(())
}

fn json_ok<T: serde::Serialize>(payload: T) -> Response {
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    security_headers(resp.headers_mut());
    resp
}

async fn handle_login(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    let Some(_in_flight) = state.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };
    if let Err(err) = verify_origin(&state, &headers) {
        return error_response(err);
    }
    let result = {
        let mut auth = state.auth.lock().expect("auth mutex");
        auth.login(&state.store, &req.token)
    };
    match result {
        Ok((sid, csrf)) => {
            let _ = state.audit.append("admin", "login", true, None);
            let cookie = if state.development {
                format!("nodectl_admin_dev={sid}; Path=/; HttpOnly; SameSite=Strict")
            } else {
                format!("__Secure-nodectl_nc={sid}; Path=/nc/; HttpOnly; SameSite=Strict; Secure")
            };
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: SESSION_LIFETIME,
                idle_timeout: SESSION_IDLE_TIMEOUT,
            });
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        Err(err) => {
            let _ = state.audit.append("admin", "login", false, None);
            error_response(err)
        }
    }
}

async fn handle_session(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    let Some(sid) = extract_session_id(&headers, state.development) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing session cookie",
        ));
    };
    let mut auth = state.auth.lock().expect("auth mutex");
    match auth.validate_session(&state.store, &sid, None) {
        Ok(session) => {
            let now = now_secs();
            let remaining = session
                .unlock_ticket
                .as_ref()
                .and_then(|(_, exp)| exp.checked_sub(now))
                .filter(|&r| r > 0);
            json_ok(SessionResponse {
                csrf: session.csrf.clone(),
                expires_in: SESSION_LIFETIME.saturating_sub(now.saturating_sub(session.born)),
                idle_timeout: SESSION_IDLE_TIMEOUT,
                unlocked: remaining.is_some(),
                unlock_expires_in: remaining,
            })
        }
        Err(err) => error_response(err),
    }
}

async fn handle_logout(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_origin(&state, &headers) {
        return error_response(err);
    }
    if let Some(sid) = extract_session_id(&headers, state.development) {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let mut auth = state.auth.lock().expect("auth mutex");
        if let Err(err) = auth.validate_session(&state.store, &sid, Some(csrf)) {
            return error_response(err);
        }
        auth.logout(&sid);
    }
    json_ok(GenericPayloadResponse {
        data: json!({ "logged_out": true }),
    })
}

async fn handle_unlock(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<UnlockRequest>,
) -> Response {
    if let Err(err) = verify_origin(&state, &headers) {
        return error_response(err);
    }
    let Some(sid) = extract_session_id(&headers, state.development) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing session cookie",
        ));
    };
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let mut auth = state.auth.lock().expect("auth mutex");
    match auth.issue_step_up(&state.store, &sid, csrf, &req.token) {
        Ok(unlock) => json_ok(UnlockResponse {
            unlock,
            expires_in: STEP_UP_LIFETIME,
        }),
        Err(err) => error_response(err),
    }
}

fn require_get_auth(state: &AdminAppState, headers: &HeaderMap) -> Result<(), DomainError> {
    let sid = extract_session_id(headers, state.development)
        .ok_or_else(|| DomainError::new(ErrorCode::Unauthorized, "missing session cookie"))?;
    let mut auth = state.auth.lock().expect("auth mutex");
    auth.validate_session(&state.store, &sid, None)?;
    Ok(())
}

async fn handle_overview(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let telemetry = state.meter.lock().expect("meter mutex").sample_typed();
    let deployed = state.store.pointer_raw("current").ok().flatten();
    let preset = state
        .store
        .load_raw_inputs()
        .ok()
        .and_then(|(c, _)| c.preset)
        .unwrap_or_else(|| state.default_preset.clone());
    json_ok(OverviewResponse {
        version: env!("CARGO_PKG_VERSION").into(),
        preset,
        deployed_release: deployed.clone(),
        healthy: deployed.is_some(),
        telemetry,
        services: Vec::new(),
        checks: Vec::new(),
    })
}

async fn handle_presets(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    json_ok(PresetsResponse {
        default_preset: state.default_preset.clone(),
        presets: state.presets.clone(),
    })
}

async fn handle_config_get(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let (config, _) = match state.store.load_raw_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let revision = match state.store.fingerprint() {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    let preset = config
        .preset
        .clone()
        .unwrap_or_else(|| state.default_preset.clone());
    let policy = config.effective_policy();
    json_ok(ConfigResponse {
        revision,
        preset,
        policy,
        config,
        capabilities: inbound_capabilities(),
    })
}

async fn handle_config_preview(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigPreviewRequest>,
) -> Response {
    if let Err(err) = verify_origin(&state, &headers) {
        return error_response(err);
    }
    let Some(sid) = extract_session_id(&headers, state.development) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing session cookie",
        ));
    };
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let unlocked = {
        let mut auth = state.auth.lock().expect("auth mutex");
        match auth.verify_step_up(&state.store, &sid, csrf, req.unlock.as_deref()) {
            Ok(v) => v,
            Err(err) => return error_response(err),
        }
    };
    let (old_cfg, secrets) = match state.store.load_raw_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let policy = req.config.effective_policy();
    let changes = match evaluate_mutation(&old_cfg, &req.config, &policy, unlocked) {
        Ok(c) => c,
        Err(err) => return error_response(err),
    };
    if let Err(err) = nodectl_contracts::config::validate_preview(&req.config, &secrets) {
        return error_response(err);
    }
    let revision = match state.store.fingerprint() {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    let plan_id = Uuid::new_v4().simple().to_string();
    state.plans.lock().expect("plans mutex").insert(StagedPlan {
        id: plan_id.clone(),
        created: 0,
        revision: revision.clone(),
        config: req.config,
        secrets,
        changes: changes.clone(),
        checked_release: None,
    });
    json_ok(ConfigPreviewResponse {
        plan: plan_id,
        revision,
        changes,
        diff: String::new(),
    })
}

async fn handle_job_status(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let jobs = state.jobs.lock().expect("jobs mutex");
    match jobs.get(&job_id) {
        Some(record) => json_ok(nodectl_contracts::api_dto::JobStatusResponse::from(record)),
        None => error_response(DomainError::new(ErrorCode::NotFound, "job not found")),
    }
}

async fn handle_panel(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let configured = crate::auth::generation(&state.store).is_ok();
    let sub_enabled = state
        .store
        .load_raw_inputs()
        .ok()
        .is_some_and(|(c, _)| c.distributes());
    json_ok(PanelStatusResponse {
        administrator_configured: configured,
        session_lifetime: SESSION_LIFETIME,
        session_idle_timeout: SESSION_IDLE_TIMEOUT,
        subscription_enabled: sub_enabled,
        subscription_access: json!({}),
        browser_access: state
            .store
            .state_dir
            .join("proxy-access/access.json")
            .exists(),
        browser_ttl: 86_400,
    })
}

async fn handle_setup_status(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let Some(setup) = &state.setup else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "setup domain is not enabled in this build",
        ));
    };
    match setup.setup_status() {
        Ok(res) => json_ok(res),
        Err(err) => error_response(err),
    }
}

async fn handle_setup_initialize(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<SetupInitRequest>,
) -> Response {
    let Some(_in_flight) = state.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };
    if let Err(err) = verify_origin(&state, &headers) {
        return error_response(err);
    }
    let Some(sid) = extract_session_id(&headers, state.development) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing session cookie",
        ));
    };
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    {
        let mut auth = state.auth.lock().expect("auth mutex");
        if let Err(err) = auth.validate_session(&state.store, &sid, Some(csrf)) {
            return error_response(err);
        }
    }
    let Some(setup) = &state.setup else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "setup domain is not enabled in this build",
        ));
    };
    match setup.initialize_minimal(&req) {
        Ok(res) => {
            if req.execute {
                let _ = state.audit.append("admin", "setup_initialize", true, None);
            }
            json_ok(res)
        }
        Err(err) => {
            if req.execute {
                let _ = state.audit.append("admin", "setup_initialize", false, None);
            }
            error_response(err)
        }
    }
}

async fn handle_clients_export(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Path(format): Path<String>,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let validated = match state.store.load_validated_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let c = validated.config();
    let s = validated.secrets();
    let payload = match format.as_str() {
        "xray" => render_profiles(c, s),
        "mihomo" => mihomo_proxies_yaml(c, s).and_then(|b| {
            serde_json::from_slice(&b).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "decode mihomo YAML").with_source(e)
            })
        }),
        "mihomo-weighted" => mihomo_weighted_yaml(c, s, None).and_then(|b| {
            serde_json::from_slice(&b).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML").with_source(e)
            })
        }),
        _ => Err(DomainError::validation(
            "format must be one of: xray, mihomo, mihomo-weighted",
        )),
    };
    match payload {
        Ok(data) => json_ok(GenericPayloadResponse { data }),
        Err(err) => error_response(err),
    }
}

async fn handle_openapi(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    json_ok(AdminApiDoc::openapi())
}

fn static_content_type(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

async fn handle_static_console(
    State(state): State<Arc<AdminAppState>>,
    uri: axum::http::Uri,
) -> Response {
    let Some(root) = &state.static_dir else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let rel = uri
        .path()
        .strip_prefix("/nc/")
        .or_else(|| uri.path().strip_prefix("/nc"))
        .unwrap_or("")
        .trim_start_matches('/');
    if rel.contains("..") || rel.contains('\\') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let candidate = if rel.is_empty() {
        root.join("index.html")
    } else {
        root.join(rel)
    };
    let target = if candidate.is_file() {
        candidate
    } else if root.join("200.html").is_file() {
        root.join("200.html")
    } else {
        root.join("index.html")
    };
    let Ok(bytes) = std::fs::read(&target) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(static_content_type(&target)),
    );
    security_headers(headers);
    resp
}

fn api_routes() -> Router<Arc<AdminAppState>> {
    Router::new()
        .route("/login", post(handle_login))
        .route("/logout", post(handle_logout))
        .route("/session", get(handle_session))
        .route("/unlock", post(handle_unlock))
        .route("/setup/status", get(handle_setup_status))
        .route("/setup/initialize", post(handle_setup_initialize))
        .route("/overview", get(handle_overview))
        .route("/presets", get(handle_presets))
        .route("/config", get(handle_config_get))
        .route("/config/preview", post(handle_config_preview))
        .route("/clients/{format}", get(handle_clients_export))
        .route("/jobs/{job}", get(handle_job_status))
        .route("/panel", get(handle_panel))
        .route("/openapi", get(handle_openapi))
}

/// Mounts identical API routes under both `/nc/api` (current shared-443 default)
/// and `/admin/api` (legacy 9443 backward-compatibility prefix), plus optional
/// direct static `/nc/` console serving in bootstrap setup mode.
pub fn build_router(state: Arc<AdminAppState>) -> Router {
    let mut router = Router::new()
        .nest("/nc/api", api_routes())
        .nest("/admin/api", api_routes());
    if state.static_dir.is_some() {
        router = router
            .route("/nc", get(handle_static_console))
            .route("/nc/", get(handle_static_console))
            .route("/nc/{*path}", get(handle_static_console));
    }
    router
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state)
}
