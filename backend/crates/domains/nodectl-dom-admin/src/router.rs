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
    JobStepStatus, NodePhase, OriginPolicy, PresetDescriptor,
    api_dto::{
        ChangePasswordRequest, ConfigApplyRequest, ConfigCheckRequest, ConfigPreviewRequest,
        ConfigPreviewResponse, ConfigResponse, DnsStatusData, DnsStatusResponse, DnsUpdateData,
        DnsUpdateRequest, DnsUpdateResponse, DnsVerifyRequest, FleetData, FleetLocalNode,
        FleetResponse, GenericPayloadResponse, LoginRequest, LoginResponse, NetworkData,
        NetworkPortsData, NetworkResponse, NodeInboundSummary, NodesData, NodesResponse,
        OperationsListData, OperationsListResponse, OperationsRequest, OverviewResponse,
        PanelStatusResponse, PresetsResponse, ProxyAccessActionRequest, ProxyAccessData,
        ProxyAccessResponse, RoutingMatchRequest, RoutingMatchResponse, ServiceInfo,
        SessionResponse, SetupClaimRequest, SetupInitRequest, TaskResponse, UnlockRequest,
        UnlockResponse, VersionsData, VersionsResponse, XraySnapshotResponse,
    },
    catalogue::inbound_capabilities,
    evaluate_mutation,
    ports::{DnsTlsProvisionPort, HostProvisionerPort, SetupPort, SystemdPort},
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
    pub origin_policy: OriginPolicy,
    pub development: bool,
    pub presets: Vec<PresetDescriptor>,
    pub default_preset: String,
    pub render_contributors: Vec<Arc<dyn RenderContributor>>,
    pub setup: Option<Arc<dyn SetupPort>>,
    pub systemd: Option<Arc<dyn SystemdPort>>,
    pub provisioner: Option<Arc<dyn HostProvisionerPort>>,
    pub dns_tls: Option<Arc<dyn DnsTlsProvisionPort>>,
    pub static_dir: Option<PathBuf>,
    pub static_csp: Option<HeaderValue>,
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
        origin_policy: OriginPolicy,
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
            origin_policy,
            development,
            presets,
            default_preset,
            render_contributors,
            setup: None,
            systemd: None,
            provisioner: None,
            dns_tls: None,
            static_dir: None,
            static_csp: None,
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

    pub fn with_systemd(mut self, systemd: Option<Arc<dyn SystemdPort>>) -> Self {
        self.systemd = systemd;
        self
    }

    pub fn with_provisioner(mut self, provisioner: Option<Arc<dyn HostProvisionerPort>>) -> Self {
        self.provisioner = provisioner;
        self
    }

    pub fn with_dns_tls(mut self, dns_tls: Option<Arc<dyn DnsTlsProvisionPort>>) -> Self {
        self.dns_tls = dns_tls;
        self
    }

    pub fn with_static_dir(mut self, static_dir: Option<PathBuf>) -> Self {
        self.static_csp = static_dir.as_deref().and_then(build_static_csp_header);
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
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !state.origin_policy.verify(origin, host) {
        return Err(DomainError::new(
            ErrorCode::OriginDenied,
            "request origin does not match configured console origin policy",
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
        auth.login_with_credentials(
            &state.store,
            req.username.as_deref(),
            req.password.as_deref(),
            req.token.as_deref(),
        )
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
    match auth.issue_step_up_with_credentials(
        &state.store,
        &sid,
        csrf,
        req.password.as_deref(),
        req.token.as_deref(),
    ) {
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

async fn handle_setup_claim(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<SetupClaimRequest>,
) -> Response {
    let Some(_in_flight) = state.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };
    if let Err(err) = verify_origin(&state, &headers) {
        return error_response(err);
    }
    if let Some(setup) = &state.setup
        && setup.node_phase() != NodePhase::Uninitialized
    {
        return error_response(DomainError::new(
            ErrorCode::Conflict,
            "node is already initialized; sign in with administrator token",
        ));
    }
    let result = {
        let mut auth = state.auth.lock().expect("auth mutex");
        auth.redeem_claim(&state.store, &req.claim)
    };
    match result {
        Ok((sid, csrf)) => {
            let _ = state.audit.append("admin", "setup_claim", true, None);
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
            let _ = state.audit.append("admin", "setup_claim", false, None);
            error_response(err)
        }
    }
}

async fn handle_setup_status(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    let configured = state.store.config_dir.join("node.toml").is_file();
    if configured && let Err(err) = require_get_auth(&state, &headers) {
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
    if state.store.config_dir.join("node.toml").is_file() {
        return error_response(DomainError::new(
            ErrorCode::Conflict,
            "node is already configured",
        ));
    }

    // Check whether caller already holds a valid admin session; if not, allow zero-token
    // first-run setup when no admin account has been created yet.
    let session_authenticated =
        extract_session_id(&headers, state.development).is_some_and(|sid| {
            let csrf = headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            let mut auth = state.auth.lock().expect("auth mutex");
            auth.validate_session(&state.store, &sid, Some(csrf))
                .is_ok()
        });
    if !session_authenticated && crate::auth::has_admin_account(&state.store) {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "administrator login required",
        ));
    }

    let Some(setup) = &state.setup else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "setup domain is not enabled in this build",
        ));
    };
    if !req.execute {
        return match setup.initialize_minimal(&req) {
            Ok(res) => json_ok(res),
            Err(err) => error_response(err),
        };
    }

    // Validate requested admin account credentials upfront before writing node files.
    let account_creds = match (
        req.admin_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        req.admin_password.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => {
            if let Err(err) =
                crate::auth::validate_username(u).and_then(|_| crate::auth::validate_password(p))
            {
                return error_response(err);
            }
            Some((u.to_owned(), p.to_owned()))
        }
        (None, None) if session_authenticated => None,
        _ => {
            return error_response(DomainError::validation(
                "admin_username and admin_password are required for initial setup",
            ));
        }
    };

    let step_ids = [
        "config",
        "dependencies",
        "dns_tls",
        "render_verify",
        "cutover",
    ];
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps("setup_initialize", &step_ids) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let state_for_steps = Arc::clone(&state);
    let jid_for_steps = job_id.clone();
    let observer = move |step: &str, status: JobStepStatus, detail: Option<&str>| {
        if let Ok(mut jobs) = state_for_steps.jobs.lock() {
            let _ = jobs.update_step(&jid_for_steps, step, status, detail.map(str::to_owned));
        }
    };

    match setup.execute_setup_stepwise(&req, &observer) {
        Ok(mut res) => {
            res.job_id = Some(job_id.clone());
            let mut set_cookie_header: Option<HeaderValue> = None;
            if let Some((u, p)) = account_creds {
                if let Err(err) = crate::auth::set_admin_account(&state.store, &u, &p) {
                    return error_response(err);
                }
                let session_res = {
                    let mut auth = state.auth.lock().expect("auth mutex");
                    auth.create_session_after_setup(&state.store)
                };
                if let Ok((sid, csrf)) = session_res {
                    res.csrf = Some(csrf);
                    let cookie = if state.development {
                        format!("nodectl_admin_dev={sid}; Path=/; HttpOnly; SameSite=Strict")
                    } else {
                        format!(
                            "__Secure-nodectl_nc={sid}; Path=/nc/; HttpOnly; SameSite=Strict; Secure"
                        )
                    };
                    set_cookie_header = HeaderValue::from_str(&cookie).ok();
                }
            }
            if let Ok(mut jobs) = state.jobs.lock() {
                let _ = jobs.finish(
                    &job_id,
                    Ok(json!({
                        "release_id": res.release_id,
                        "domain": res.config.node.domain,
                        "console_url": res.console_url,
                        "cutover_required": res.cutover_required,
                    })),
                );
            }
            let _ = state.audit.append("admin", "setup_initialize", true, None);
            let mut resp = json_ok(res);
            if let Some(val) = set_cookie_header {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        Err(err) => {
            if let Ok(mut jobs) = state.jobs.lock() {
                let job_err = DomainError::new(err.code, err.detail.clone());
                let _ = jobs.finish(&job_id, Err(job_err));
            }
            let _ = state.audit.append("admin", "setup_initialize", false, None);
            error_response(err)
        }
    }
}

async fn handle_config_check(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigCheckRequest>,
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
    {
        let mut auth = state.auth.lock().expect("auth mutex");
        if let Err(err) = auth.validate_session(&state.store, &sid, Some(csrf)) {
            return error_response(err);
        }
    }
    let plan = {
        let mut plans = state.plans.lock().expect("plans mutex");
        match plans.get(&req.plan) {
            Ok(p) => p.clone(),
            Err(err) => return error_response(err),
        }
    };
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps("config_check", &["validate", "render"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let outcome = nodectl_contracts::ValidatedConfig::try_new(plan.config, plan.secrets).and_then(
        |validated| {
            let files = nodectl_render::render_files(
                &validated,
                &state.render_contributors,
                nodectl_render::TEMPLATE_VERSION,
            )?;
            state.store.commit_rendered_release(
                &validated,
                nodectl_render::TEMPLATE_VERSION,
                env!("CARGO_PKG_VERSION"),
                files,
            )
        },
    );
    if let Ok(mut jobs) = state.jobs.lock() {
        match outcome {
            Ok(rel_id) => {
                let _ = jobs.update_step(&job.id, "validate", JobStepStatus::Done, None);
                let _ =
                    jobs.update_step(&job.id, "render", JobStepStatus::Done, Some(rel_id.clone()));
                if let Ok(mut plans) = state.plans.lock()
                    && let Ok(p) = plans.get_mut(&req.plan)
                {
                    p.checked_release = Some(rel_id.clone());
                }
                let _ = jobs.finish(&job.id, Ok(json!({ "release": rel_id })));
            }
            Err(err) => {
                let _ = jobs.update_step(
                    &job.id,
                    "validate",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                let _ = jobs.finish(&job.id, Err(err));
            }
        }
    }
    json_ok(TaskResponse { job: job.id })
}

async fn handle_config_apply(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigApplyRequest>,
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
    {
        let mut auth = state.auth.lock().expect("auth mutex");
        if let Err(err) = auth.validate_session(&state.store, &sid, Some(csrf)) {
            return error_response(err);
        }
    }
    let plan = {
        let mut plans = state.plans.lock().expect("plans mutex");
        match plans.get(&req.plan) {
            Ok(p) => p.clone(),
            Err(err) => return error_response(err),
        }
    };
    if req.confirm != plan.id {
        return error_response(DomainError::validation(
            "apply confirmation must match staged plan id",
        ));
    }
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps("config_apply", &["save", "render", "commit"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let outcome = nodectl_contracts::ValidatedConfig::try_new(plan.config, plan.secrets).and_then(
        |validated| {
            let _lock = state.store.lock()?;
            state.store.save_inputs(&validated)?;
            let id = nodectl_render::render_to_store(&state.store, &state.render_contributors)?;
            state.store.set_pointer("current", Some(&id))?;
            if cfg!(target_os = "linux")
                && let (Some(prov), Some(systemd), Ok(rel_dir)) = (
                    &state.provisioner,
                    &state.systemd,
                    state.store.release_path(&id),
                )
            {
                for (src, unit) in [
                    ("systemd/xray.service", "xray.service"),
                    ("systemd/nginx.service", "nginx.service"),
                ] {
                    if let Ok(content) = std::fs::read_to_string(rel_dir.join(src)) {
                        let _ = prov.write_systemd_unit(unit, &content);
                    }
                }
                let _ = systemd.daemon_reload();
                let _ = systemd.restart("xray");
                let _ = systemd.restart("nginx");
            }
            Ok(id)
        },
    );
    if let Ok(mut jobs) = state.jobs.lock() {
        match outcome {
            Ok(rel_id) => {
                let _ = jobs.update_step(&job.id, "save", JobStepStatus::Done, None);
                let _ = jobs.update_step(&job.id, "render", JobStepStatus::Done, None);
                let _ =
                    jobs.update_step(&job.id, "commit", JobStepStatus::Done, Some(rel_id.clone()));
                let _ = jobs.finish(&job.id, Ok(json!({ "release": rel_id })));
                let _ = state.audit.append("admin", "config_apply", true, None);
            }
            Err(err) => {
                let _ = jobs.finish(&job.id, Err(err));
                let _ = state.audit.append("admin", "config_apply", false, None);
            }
        }
    }
    json_ok(TaskResponse { job: job.id })
}

async fn handle_services(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let mut services = Vec::new();
    if let Some(systemd) = &state.systemd {
        for name in ["nginx", "xray", "nodectl-admin", "nodectl-share"] {
            if let Ok(st) = systemd.status(name) {
                services.push(ServiceInfo {
                    name: st.name,
                    active: st.active_state == "active",
                    active_state: st.active_state,
                    sub_state: st.sub_state,
                    enabled: st.load_state == "loaded",
                });
            }
        }
    }
    json_ok(services)
}

async fn handle_xray(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let validated = match state.store.load_validated_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let release = state
        .store
        .pointer_raw("current")
        .ok()
        .flatten()
        .unwrap_or_else(|| "staged".into());
    match nodectl_render::render_xray(
        &validated,
        &state.render_contributors,
        nodectl_render::TEMPLATE_VERSION,
    ) {
        Ok(configuration) => json_ok(XraySnapshotResponse {
            release,
            configuration,
            encrypted: validated.config().encrypted(),
            browser_access: state
                .store
                .state_dir
                .join("proxy-access/access.json")
                .exists(),
            managed_routing: validated.config().management.is_some(),
        }),
        Err(err) => error_response(err),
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

fn require_post_auth(state: &AdminAppState, headers: &HeaderMap) -> Result<(), DomainError> {
    verify_origin(state, headers)?;
    let Some(sid) = extract_session_id(headers, state.development) else {
        return Err(DomainError::new(
            ErrorCode::Unauthorized,
            "missing session cookie",
        ));
    };
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let mut auth = state.auth.lock().expect("auth mutex");
    auth.validate_session(&state.store, &sid, Some(csrf))
        .map(|_| ())
}

async fn handle_proxy_access_get(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let access_file = state.store.state_dir.join("proxy-access/access.json");
    let enabled = access_file.is_file();
    let users = std::fs::read_to_string(&access_file)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .unwrap_or_else(|| json!({ "users": [], "sessions": [] }));
    json_ok(ProxyAccessResponse {
        data: ProxyAccessData {
            enabled,
            ttl_seconds: 86_400,
            state: users,
        },
    })
}

async fn handle_proxy_access_post(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<ProxyAccessActionRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let _ = state
        .audit
        .append("admin", &format!("proxy_access:{}", req.action), true, None);
    json_ok(GenericPayloadResponse {
        data: json!({
            "action": req.action,
            "accepted": true,
        }),
    })
}

async fn handle_operations_get(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let current = state.store.pointer_raw("current").ok().flatten();
    let previous = state.store.pointer_raw("previous").ok().flatten();
    let recent_jobs: Vec<nodectl_contracts::api_dto::JobStatusResponse> = {
        let jobs = state.jobs.lock().expect("jobs mutex");
        jobs.recent(20)
            .iter()
            .map(nodectl_contracts::api_dto::JobStatusResponse::from)
            .collect()
    };
    json_ok(OperationsListResponse {
        data: OperationsListData {
            current_release: current,
            previous_release: previous,
            supported_operations: vec!["restart".into(), "render".into(), "status".into()],
            jobs: recent_jobs,
        },
    })
}

async fn handle_operations_post(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<OperationsRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps(&format!("op_{}", req.operation), &["execute"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let outcome: Result<serde_json::Value, DomainError> = match req.operation.as_str() {
        "restart" => {
            let service = req.service.as_deref().unwrap_or("xray");
            if let Some(systemd) = &state.systemd {
                systemd
                    .restart(service)
                    .map(|()| json!({ "service": service, "restarted": true }))
            } else {
                Ok(json!({ "service": service, "restarted": false }))
            }
        }
        "render" => nodectl_render::render_to_store(&state.store, &state.render_contributors)
            .map(|rel| json!({ "release": rel })),
        "status" => Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "current_release": state.store.pointer_raw("current").ok().flatten(),
        })),
        other => Err(DomainError::validation(format!(
            "unsupported operation `{other}`"
        ))),
    };
    if let Ok(mut jobs) = state.jobs.lock() {
        match outcome {
            Ok(val) => {
                let _ = jobs.update_step(&job.id, "execute", JobStepStatus::Done, None);
                let _ = jobs.finish(&job.id, Ok(val));
                let _ = state.audit.append("admin", "operation", true, None);
            }
            Err(err) => {
                let _ = jobs.update_step(
                    &job.id,
                    "execute",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                let _ = jobs.finish(&job.id, Err(err));
                let _ = state.audit.append("admin", "operation", false, None);
            }
        }
    }
    json_ok(TaskResponse { job: job.id })
}

async fn handle_fleet_get(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let peers_path = state.store.state_dir.join("fleet/peers.json");
    let peers = std::fs::read_to_string(&peers_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .unwrap_or_else(|| json!([]));
    json_ok(FleetResponse {
        data: FleetData {
            local: FleetLocalNode {
                id: "local".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                domain: state
                    .store
                    .load_raw_inputs()
                    .ok()
                    .map(|(c, _)| c.node.domain),
            },
            peers,
        },
    })
}

async fn handle_versions_get(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let locked = nodectl_kernel::versions_lock();
    let components = ["xray", "mihomo", "sing-box", "usque", "acme.sh", "geodata"]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                locked.version(name).unwrap_or("unknown").to_owned(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    json_ok(VersionsResponse {
        data: VersionsData {
            nodectl: env!("CARGO_PKG_VERSION").into(),
            current_release: state.store.pointer_raw("current").ok().flatten(),
            previous_release: state.store.pointer_raw("previous").ok().flatten(),
            components,
        },
    })
}

async fn handle_nodes_get(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let validated = match state.store.load_validated_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let c = validated.config();
    json_ok(NodesResponse {
        data: NodesData {
            domain: c.node.domain.clone(),
            reality_domain: c.node.reality_domain.clone(),
            ipv4: c.node.ipv4.clone(),
            ipv6: c.node.ipv6.clone(),
            inbounds: vec![
                NodeInboundSummary {
                    tag: "xhttp".into(),
                    protocol: "vless".into(),
                    port: c.ports.https,
                    weight: c.clients.xhttp_weight,
                },
                NodeInboundSummary {
                    tag: "ws".into(),
                    protocol: "vless".into(),
                    port: c.ports.https,
                    weight: c.clients.ws_weight,
                },
                NodeInboundSummary {
                    tag: "reality".into(),
                    protocol: "vless".into(),
                    port: c.ports.reality,
                    weight: c.clients.reality_weight,
                },
            ],
            export_formats: vec!["mihomo-weighted".into(), "mihomo".into(), "xray".into()],
        },
    })
}

async fn handle_network_get(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let cfg = state.store.load_raw_inputs().ok().map(|(c, _)| c);
    json_ok(NetworkResponse {
        data: NetworkData {
            ipv4: cfg
                .as_ref()
                .map(|c| c.node.ipv4.clone())
                .unwrap_or_default(),
            ipv6: cfg
                .as_ref()
                .map(|c| c.node.ipv6.clone())
                .unwrap_or_default(),
            ports: cfg.as_ref().map(|c| NetworkPortsData {
                http: c.ports.http,
                https: c.ports.https,
                reality: c.ports.reality,
            }),
            warp_enabled: cfg.as_ref().is_some_and(|c| c.warp.enabled),
            cn_warp_enabled: cfg
                .as_ref()
                .is_some_and(|c| c.cn_warp.as_ref().is_some_and(|w| w.enabled)),
        },
    })
}

async fn handle_dns_get(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let cfg = state.store.load_raw_inputs().ok().map(|(c, _)| c);
    let cred_dir = state.store.config_dir.join("credentials");
    let cert_exists = cfg.as_ref().is_some_and(|c| {
        std::path::Path::new(&c.tls.domain_cert_dir)
            .join("fullchain.pem")
            .is_file()
    });
    json_ok(DnsStatusResponse {
        data: DnsStatusData {
            domain: cfg
                .as_ref()
                .map(|c| c.node.domain.clone())
                .unwrap_or_default(),
            reality_domain: cfg
                .as_ref()
                .map(|c| c.node.reality_domain.clone())
                .unwrap_or_default(),
            cloudflare_token_configured: cred_dir.join("cloudflare-token").is_file(),
            acme_email_configured: cred_dir.join("acme-email").is_file(),
            tls_cert_present: cert_exists,
        },
    })
}

async fn handle_dns_verify(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<DnsVerifyRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let Some(dns_tls) = &state.dns_tls else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "DNS/TLS provisioner is not enabled in this build",
        ));
    };
    let cred_dir = state.store.config_dir.join("credentials");
    let token = req
        .cloudflare_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::fs::read_to_string(cred_dir.join("cloudflare-token"))
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    let Some(token) = token else {
        return error_response(DomainError::validation(
            "no Cloudflare API token provided or saved on host",
        ));
    };

    let cfg = state.store.load_raw_inputs().ok().map(|(c, _)| c);
    let mut domains = Vec::new();
    let primary = req
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| cfg.as_ref().map(|c| c.node.domain.clone()));
    let reality = req
        .reality_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| cfg.as_ref().map(|c| c.node.reality_domain.clone()));
    if let Some(d) = primary.filter(|s| !s.is_empty()) {
        domains.push(d);
    }
    if let Some(r) = reality.filter(|s| !s.is_empty()) {
        domains.push(r);
    }

    match dns_tls.verify_cloudflare_token(&token, &domains) {
        Ok(result) => json_ok(result),
        Err(err) => error_response(err),
    }
}

async fn handle_dns_post(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<DnsUpdateRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let cred_dir = state.store.config_dir.join("credentials");
    if let Some(tok) = req
        .cloudflare_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if tok.chars().any(char::is_control) {
            return error_response(DomainError::validation("invalid Cloudflare API token"));
        }
        if let Err(err) = nodectl_kernel::fs_atomic::private_dir(&cred_dir).and_then(|()| {
            nodectl_kernel::fs_atomic::atomic_write(
                &cred_dir.join("cloudflare-token"),
                tok.as_bytes(),
            )
        }) {
            return error_response(err);
        }
    }
    if let Some(email) = req
        .acme_email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Err(err) = nodectl_kernel::fs_atomic::private_dir(&cred_dir).and_then(|()| {
            nodectl_kernel::fs_atomic::atomic_write(&cred_dir.join("acme-email"), email.as_bytes())
        })
    {
        return error_response(err);
    }

    let mut provisioned: Option<String> = None;
    if req.provision {
        let Some(dns_tls) = &state.dns_tls else {
            return error_response(DomainError::new(
                ErrorCode::DependencyMissing,
                "DNS/TLS provisioner is not enabled in this build",
            ));
        };
        let validated = match state.store.load_validated_inputs() {
            Ok(v) => v,
            Err(err) => return error_response(err),
        };
        let cfg = validated.config();
        let cf_token = std::fs::read_to_string(cred_dir.join("cloudflare-token"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let acme_email = std::fs::read_to_string(cred_dir.join("acme-email"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let cert_dir = std::path::Path::new(&cfg.tls.domain_cert_dir);
        let result = if let Some(token) = cf_token {
            dns_tls.provision_cloudflare(
                &cfg.node.domain,
                &cfg.node.reality_domain,
                &cfg.node.ipv4,
                (!cfg.node.ipv6.is_empty()).then_some(cfg.node.ipv6.as_str()),
                cert_dir,
                &token,
                acme_email.as_deref(),
            )
        } else {
            dns_tls.provision_http01(&cfg.node.domain, cert_dir, acme_email.as_deref())
        };
        match result {
            Ok(msg) => provisioned = Some(msg),
            Err(err) => return error_response(err),
        }
    }
    let _ = state.audit.append("admin", "dns_update", true, None);
    json_ok(DnsUpdateResponse {
        data: DnsUpdateData {
            saved: true,
            provisioned,
        },
    })
}

async fn handle_panel_password(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    if crate::auth::has_admin_account(&state.store) {
        let current = req.current_password.as_deref().unwrap_or_default();
        if !crate::auth::verify_admin_password_only(&state.store, current) {
            return error_response(DomainError::new(
                ErrorCode::Unauthorized,
                "current password is incorrect",
            ));
        }
    }
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin");
    if let Err(err) = crate::auth::set_admin_account(&state.store, username, &req.new_password) {
        return error_response(err);
    }
    let session_res = {
        let mut auth = state.auth.lock().expect("auth mutex");
        auth.create_session_after_setup(&state.store)
    };
    let _ = state.audit.append("admin", "change_password", true, None);
    match session_res {
        Ok((sid, csrf)) => {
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
        Err(err) => error_response(err),
    }
}

async fn handle_routing_match(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<RoutingMatchRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let domain = req.domain.to_ascii_lowercase();
    let cfg = state.store.load_raw_inputs().ok().map(|(c, _)| c);
    let (rule_name, outbound) = if cfg
        .as_ref()
        .is_some_and(|c| c.cn_warp.as_ref().is_some_and(|w| w.enabled))
        && (domain.ends_with(".cn") || domain.contains("bilibili") || domain.contains("qq.com"))
    {
        (Some("cn-warp-default".to_owned()), "cn-warp".to_owned())
    } else if cfg.as_ref().is_some_and(|c| c.warp.enabled)
        && (domain.contains("openai.com") || domain.contains("chatgpt.com"))
    {
        (Some("warp-ai-default".to_owned()), "warp".to_owned())
    } else {
        (Some("direct-default".to_owned()), "direct".to_owned())
    };
    json_ok(RoutingMatchResponse {
        matched_rule: None,
        rule_name,
        outbound,
    })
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

fn build_static_csp_header(root: &std::path::Path) -> Option<HeaderValue> {
    let mut html_files = std::collections::BTreeMap::new();
    for name in ["index.html", "200.html", "404.html"] {
        if let Ok(bytes) = std::fs::read(root.join(name)) {
            html_files.insert(name.to_owned(), bytes);
        }
    }
    let hashes = crate::install::compute_html_script_csp_hashes(&html_files).unwrap_or_default();
    let script_src = if hashes.is_empty() {
        "'self'".to_owned()
    } else {
        format!("'self' {}", hashes.join(" "))
    };
    let csp = format!(
        "default-src 'none'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    HeaderValue::from_str(&csp).ok()
}

fn static_security_headers(headers: &mut HeaderMap, csp: Option<&HeaderValue>, is_html: bool) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if is_html {
            "no-store"
        } else {
            "public, max-age=31536000, immutable"
        }),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    if let Some(csp_val) = csp {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp_val.clone());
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
    if rel.contains('\\')
        || rel.contains('\0')
        || (!rel.is_empty()
            && !std::path::Path::new(rel)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))))
    {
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
    let content_type = static_content_type(&target);
    let is_html = content_type.starts_with("text/html");
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    static_security_headers(headers, state.static_csp.as_ref(), is_html);
    resp
}

fn api_routes() -> Router<Arc<AdminAppState>> {
    Router::new()
        .route("/login", post(handle_login))
        .route("/logout", post(handle_logout))
        .route("/session", get(handle_session))
        .route("/unlock", post(handle_unlock))
        .route("/setup/claim", post(handle_setup_claim))
        .route("/setup/status", get(handle_setup_status))
        .route("/setup/initialize", post(handle_setup_initialize))
        .route("/overview", get(handle_overview))
        .route("/presets", get(handle_presets))
        .route("/config", get(handle_config_get))
        .route("/config/preview", post(handle_config_preview))
        .route("/config/check", post(handle_config_check))
        .route("/config/apply", post(handle_config_apply))
        .route("/clients/{format}", get(handle_clients_export))
        .route(
            "/proxy-access",
            get(handle_proxy_access_get).post(handle_proxy_access_post),
        )
        .route("/services", get(handle_services))
        .route(
            "/operations",
            get(handle_operations_get).post(handle_operations_post),
        )
        .route("/fleet", get(handle_fleet_get))
        .route("/versions", get(handle_versions_get))
        .route("/nodes", get(handle_nodes_get))
        .route("/network", get(handle_network_get))
        .route("/dns", get(handle_dns_get).post(handle_dns_post))
        .route("/dns/verify", post(handle_dns_verify))
        .route("/routing/match", post(handle_routing_match))
        .route("/xray", get(handle_xray))
        .route("/jobs/{job}", get(handle_job_status))
        .route("/panel", get(handle_panel))
        .route("/panel/password", post(handle_panel_password))
        .route("/openapi", get(handle_openapi))
}

async fn normalize_h2_host(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !req.headers().contains_key(header::HOST)
        && let Some(authority) = req.uri().authority()
        && let Ok(val) = HeaderValue::from_str(authority.as_str())
    {
        req.headers_mut().insert(header::HOST, val);
    }
    next.run(req).await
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
        .layer(axum::middleware::from_fn(normalize_h2_host))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::service::Service;
    use hyper_util::service::TowerToHyperService;

    #[tokio::test]
    async fn http2_authority_without_host_header_passes_same_host_origin_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let claim = crate::auth::issue_setup_claim(&store).unwrap();
        let state = Arc::new(AdminAppState::new(
            store,
            OriginPolicy::SameHost { allow_http: false },
            false,
            Vec::new(),
            "dmit".into(),
            Vec::new(),
        ));
        let svc = TowerToHyperService::new(build_router(state));

        // Simulate HTTP/2 request: :authority in URI, NO HTTP/1.1 Host header.
        let body = serde_json::to_string(&json!({ "claim": claim })).unwrap();
        let req = hyper::Request::builder()
            .method("POST")
            .uri("https://167.179.98.188/nc/api/setup/claim")
            .header(header::ORIGIN, "https://167.179.98.188")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let resp = svc.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
