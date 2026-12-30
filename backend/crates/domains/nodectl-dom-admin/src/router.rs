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
        AuditLogEntry, AuditLogsResponse, BackupPreviewRequest, CataloguePreviewRequest,
        ChangePasswordRequest, ConfigApplyRequest, ConfigCheckRequest, ConfigPreviewRequest,
        ConfigPreviewResponse, ConfigResponse, ConfigRevisionItem, ConfigRevisionsResponse,
        ConfigRollbackRequest, CredentialsInventoryItem, CredentialsInventoryResponse,
        CredentialsRequest, DnsProvisionRequest, DnsStatusData, DnsStatusResponse, DnsUpdateData,
        DnsUpdateRequest, DnsUpdateResponse, DnsVerifyRequest, FleetCopyPreviewRequest, FleetData,
        FleetGrantRequest, FleetLocalNode, FleetRegisterRequest, FleetRemoveRequest, FleetResponse,
        GenericPayloadResponse, LoginRequest, LoginResponse, NetworkData, NetworkPortsData,
        NetworkResponse, NodeInboundSummary, NodesData, NodesResponse, OperationsListData,
        OperationsListResponse, OperationsRequest, OutboundTestRequest, OverviewResponse,
        PanelStatusResponse, PresetsResponse, ProxyAccessActionRequest, ProxyAccessData,
        ProxyAccessResponse, RoutingMatchRequest, RoutingMatchResponse, ServiceInfo,
        ServiceLogsResponse, SessionResponse, SetupClaimRequest, SetupInitRequest, TaskResponse,
        UnlockRequest, UnlockResponse, VersionsData, VersionsResponse, XraySnapshotResponse,
    },
    build_config_catalog,
    catalogue::inbound_capabilities,
    evaluate_mutation,
    ports::{DnsTlsProvisionPort, HostProvisionerPort, SetupPort, SystemdPort},
    spi::RenderContributor,
};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use nodectl_render::{
    json_to_yaml, mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles, render_qr_svg,
};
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
    let mut resp = json_ok(GenericPayloadResponse {
        data: json!({ "logged_out": true }),
    });
    let clear_cookie = if state.development {
        "nodectl_admin_dev=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
    } else {
        "__Secure-nodectl_nc=; Path=/nc/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"
    };
    if let Ok(val) = HeaderValue::from_str(clear_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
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

const ALLOWED_SYSTEMD_SERVICES: &[&str] = &[
    "nginx",
    "xray",
    "nodectl-admin",
    "nodectl-share",
    "usque-warp",
    "usque-cn",
    "librespeed",
    "openlist",
    "nodectl-proxy-access",
];

fn collect_services(state: &AdminAppState) -> Vec<ServiceInfo> {
    let mut services = Vec::new();
    if let Some(systemd) = &state.systemd {
        for name in ALLOWED_SYSTEMD_SERVICES {
            if let Ok(st) = systemd.status(name)
                && (st.load_state == "loaded"
                    || matches!(*name, "nginx" | "xray" | "nodectl-admin"))
            {
                services.push(ServiceInfo {
                    name: st.name,
                    active: st.active_state == "active",
                    active_state: st.active_state,
                    sub_state: st.sub_state,
                    enabled: st.enabled,
                });
            }
        }
    }
    services
}

async fn handle_overview(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let telemetry = state.meter.lock().expect("meter mutex").sample_typed();
    let deployed = state.store.pointer_raw("current").ok().flatten();
    let raw_cfg = state.store.load_raw_inputs().ok().map(|(c, _)| c);
    let preset = raw_cfg
        .as_ref()
        .and_then(|c| c.preset.clone())
        .unwrap_or_else(|| state.default_preset.clone());
    let services = collect_services(&state);
    let mut checks = Vec::new();
    checks.push(nodectl_contracts::spi::HealthCheck {
        component: "configuration".into(),
        ok: raw_cfg.is_some(),
        summary: raw_cfg
            .as_ref()
            .map(|c| c.node.domain.clone())
            .unwrap_or_else(|| "not initialized".into()),
    });
    if let Some(cfg) = &raw_cfg {
        let cert_ok = std::path::Path::new(&cfg.tls.domain_cert_dir)
            .join("fullchain.pem")
            .is_file();
        checks.push(nodectl_contracts::spi::HealthCheck {
            component: "tls_certificate".into(),
            ok: cert_ok,
            summary: if cert_ok {
                cfg.tls.domain_cert_dir.clone()
            } else {
                "pending issuance".into()
            },
        });
    }
    for svc in &services {
        if matches!(svc.name.as_str(), "nginx" | "xray" | "nodectl-admin") {
            checks.push(nodectl_contracts::spi::HealthCheck {
                component: format!("service:{}", svc.name),
                ok: svc.active,
                summary: format!("{} ({})", svc.active_state, svc.sub_state),
            });
        }
    }
    let healthy = deployed.is_some()
        && services
            .iter()
            .filter(|s| matches!(s.name.as_str(), "nginx" | "xray"))
            .all(|s| s.active);
    json_ok(OverviewResponse {
        version: env!("CARGO_PKG_VERSION").into(),
        preset,
        deployed_release: deployed,
        healthy,
        telemetry,
        services,
        checks,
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
    let catalog = build_config_catalog(&policy);
    json_ok(ConfigResponse {
        revision,
        preset,
        policy,
        config,
        capabilities: inbound_capabilities(),
        catalog,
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
    // Always evaluate mutation policy against persisted baseline `old_cfg`, NEVER caller-supplied `req.config`.
    let policy = old_cfg.effective_policy();
    let changes = match evaluate_mutation(&old_cfg, &req.config, &policy, unlocked) {
        Ok(c) => c,
        Err(err) => return error_response(err),
    };
    if let Err(err) = nodectl_contracts::config::validate_preview(&req.config, &secrets) {
        return error_response(err);
    }
    let diff = changes
        .iter()
        .map(|c| {
            format!(
                "{} {}: {} -> {}",
                if c.protected { "[protected]" } else { "[safe]" },
                c.field,
                c.before,
                c.after
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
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
        diff,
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
    json_ok(collect_services(&state))
}

async fn handle_service_logs(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Path(unit): Path<String>,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    if !ALLOWED_SYSTEMD_SERVICES.contains(&unit.as_str()) {
        return error_response(DomainError::validation(format!(
            "unsupported systemd unit `{unit}`"
        )));
    }
    let Some(systemd) = &state.systemd else {
        return json_ok(ServiceLogsResponse {
            unit,
            lines: Vec::new(),
        });
    };
    match systemd.journal_tail(&unit, 120) {
        Ok(lines) => json_ok(ServiceLogsResponse { unit, lines }),
        Err(err) => error_response(err),
    }
}

async fn handle_audit_get(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let entries = state
        .audit
        .recent(100)
        .unwrap_or_default()
        .into_iter()
        .map(|e| AuditLogEntry {
            timestamp: e.ts,
            actor: e.actor,
            action: e.action,
            ok: e.ok,
            detail: e.detail.map(|v| match v {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            }),
        })
        .collect();
    json_ok(AuditLogsResponse { entries })
}

async fn handle_config_revisions(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let current = state.store.pointer_raw("current").ok().flatten();
    let previous = state.store.pointer_raw("previous").ok().flatten();
    let mut ids = Vec::new();
    let releases_dir = state.store.state_dir.join("releases");
    if let Ok(read_dir) = std::fs::read_dir(&releases_dir) {
        for entry in read_dir.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && let Some(name) = entry.file_name().to_str()
            {
                ids.push(name.to_owned());
            }
        }
    }
    ids.sort();
    ids.reverse();
    let revisions = ids
        .into_iter()
        .map(|id| ConfigRevisionItem {
            current: current.as_deref() == Some(id.as_str()),
            previous: previous.as_deref() == Some(id.as_str()),
            id,
        })
        .collect();
    json_ok(ConfigRevisionsResponse { revisions })
}

async fn handle_config_rollback(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigRollbackRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    if req.release.trim().is_empty() || req.confirm != req.release {
        return error_response(DomainError::validation(
            "rollback confirmation must match target release id",
        ));
    }
    let rel_dir = match state.store.release_path(&req.release) {
        Ok(d) if d.is_dir() => d,
        _ => {
            return error_response(DomainError::new(
                ErrorCode::NotFound,
                format!("release `{}` not found", req.release),
            ));
        }
    };
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps("config_rollback", &["switch_pointer", "reload_services"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let prev = state.store.pointer_raw("current").ok().flatten();
    let outcome = state
        .store
        .set_pointer("previous", prev.as_deref())
        .and_then(|()| state.store.set_pointer("current", Some(&req.release)))
        .and_then(|()| {
            if cfg!(target_os = "linux")
                && let (Some(prov), Some(systemd)) = (&state.provisioner, &state.systemd)
            {
                for (src, dest) in [
                    ("xray.json", "/etc/xray/config.json"),
                    ("nginx.conf", "/etc/nginx/nginx.conf"),
                ] {
                    if let Ok(bytes) = std::fs::read(rel_dir.join(src)) {
                        let _ = nodectl_kernel::fs_atomic::atomic_write(
                            std::path::Path::new(dest),
                            &bytes,
                        );
                    }
                }
                for (src, unit) in [
                    ("systemd/xray.service", "xray.service"),
                    ("systemd/nginx.service", "nginx.service"),
                ] {
                    if let Ok(content) = std::fs::read_to_string(rel_dir.join(src)) {
                        let _ = prov.write_systemd_unit(unit, &content);
                    }
                }
                systemd.daemon_reload()?;
                systemd.restart("xray")?;
                systemd
                    .reload("nginx")
                    .or_else(|_| systemd.restart("nginx"))?;
            }
            Ok(json!({ "release": req.release }))
        });
    if let Ok(mut jobs) = state.jobs.lock() {
        match outcome {
            Ok(val) => {
                let _ = jobs.update_step(&job.id, "switch_pointer", JobStepStatus::Done, None);
                let _ = jobs.update_step(&job.id, "reload_services", JobStepStatus::Done, None);
                let _ = jobs.finish(&job.id, Ok(val));
                let _ = state.audit.append(
                    "admin",
                    "config_rollback",
                    true,
                    Some(json!({ "release": req.release })),
                );
            }
            Err(err) => {
                let _ = jobs.update_step(
                    &job.id,
                    "reload_services",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                let _ = jobs.finish(&job.id, Err(err));
                let _ = state.audit.append(
                    "admin",
                    "config_rollback",
                    false,
                    Some(json!({ "release": req.release })),
                );
            }
        }
    }
    json_ok(TaskResponse { job: job.id })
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
            let mut val: serde_json::Value = serde_json::from_slice(&b).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "decode mihomo YAML").with_source(e)
            })?;
            let yaml = json_to_yaml(&val);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("yaml".into(), json!(yaml));
            }
            Ok(val)
        }),
        "mihomo-weighted" => mihomo_weighted_yaml(c, s, None).and_then(|b| {
            let mut val: serde_json::Value = serde_json::from_slice(&b).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML").with_source(e)
            })?;
            let yaml = json_to_yaml(&val);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("yaml".into(), json!(yaml));
            }
            Ok(val)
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

fn sanitize_proxy_access_json(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for secret_key in [
                "password_hash",
                "password_salt",
                "transit_uuid",
                "portal_uuid",
            ] {
                map.remove(secret_key);
            }
            for child in map.values_mut() {
                sanitize_proxy_access_json(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                sanitize_proxy_access_json(item);
            }
        }
        _ => {}
    }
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
    let mut users = std::fs::read_to_string(&access_file)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .unwrap_or_else(|| json!({ "users": [], "sessions": [] }));
    sanitize_proxy_access_json(&mut users);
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
        "restart" | "start" | "stop" | "reload" => {
            let service = req.service.as_deref().unwrap_or("xray");
            if !ALLOWED_SYSTEMD_SERVICES.contains(&service) {
                Err(DomainError::validation(format!(
                    "service `{service}` is not in the managed systemd allowlist"
                )))
            } else if let Some(systemd) = &state.systemd {
                let op_res = match req.operation.as_str() {
                    "start" => systemd.start(service),
                    "stop" => systemd.stop(service),
                    "reload" => systemd.reload(service),
                    _ => systemd.restart(service),
                };
                op_res
                    .map(|()| json!({ "service": service, "operation": req.operation, "ok": true }))
            } else {
                Ok(json!({ "service": service, "operation": req.operation, "ok": false }))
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

async fn handle_catalogue_preview(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<CataloguePreviewRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let (old_cfg, mut secrets) = match state.store.load_raw_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let mut next_cfg = old_cfg.clone();
    if let Err(err) = req.edit.apply(&mut next_cfg, &mut secrets) {
        return error_response(err);
    }
    let policy = old_cfg.effective_policy();
    let changes = match evaluate_mutation(&old_cfg, &next_cfg, &policy, false) {
        Ok(c) => c,
        Err(err) => return error_response(err),
    };
    if let Err(err) = nodectl_contracts::config::validate_preview(&next_cfg, &secrets) {
        return error_response(err);
    }
    let revision = state.store.fingerprint().unwrap_or_default();
    let diff = changes
        .iter()
        .map(|c| format!("{}: {} -> {}", c.field, c.before, c.after))
        .collect::<Vec<_>>()
        .join("\n");
    let plan_id = Uuid::new_v4().simple().to_string();
    state.plans.lock().expect("plans mutex").insert(StagedPlan {
        id: plan_id.clone(),
        created: 0,
        revision: revision.clone(),
        config: next_cfg,
        secrets,
        changes: changes.clone(),
        checked_release: None,
    });
    json_ok(ConfigPreviewResponse {
        plan: plan_id,
        revision,
        changes,
        diff,
    })
}

async fn handle_catalogue_copy_source(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let cat = state
        .store
        .load_raw_inputs()
        .ok()
        .and_then(|(c, _)| c.management)
        .unwrap_or_default();
    json_ok(GenericPayloadResponse {
        data: serde_json::to_value(cat).unwrap_or_else(|_| json!({})),
    })
}

async fn handle_copy_preview(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<FleetCopyPreviewRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let revision = state.store.fingerprint().unwrap_or_default();
    let diff = req
        .resources
        .iter()
        .map(|r| format!("copy {}:{}", r.kind, r.id))
        .collect::<Vec<_>>()
        .join("\n");
    json_ok(ConfigPreviewResponse {
        plan: req.request.simple().to_string(),
        revision,
        changes: Vec::new(),
        diff,
    })
}

async fn handle_outbounds_test(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<OutboundTestRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps("outbound_test", &["probe"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let target = state
        .store
        .load_raw_inputs()
        .ok()
        .and_then(|(c, _)| c.management)
        .and_then(|mut m| m.upstreams.remove(&req.id));
    let outcome = match target {
        Some(up) => {
            let addr = format!("{}:{}", up.address, up.port);
            let started = std::time::Instant::now();
            match std::net::TcpStream::connect_timeout(
                &addr
                    .parse()
                    .unwrap_or_else(|_| "127.0.0.1:0".parse().unwrap()),
                std::time::Duration::from_secs(5),
            ) {
                Ok(_) => Ok(json!({
                    "id": req.id,
                    "reachable": true,
                    "latency_ms": started.elapsed().as_millis() as u64,
                })),
                Err(e) => Ok(json!({
                    "id": req.id,
                    "reachable": false,
                    "error": e.to_string(),
                })),
            }
        }
        None => Err(DomainError::new(
            ErrorCode::NotFound,
            format!("upstream outbound {} not found", req.id),
        )),
    };
    if let Ok(mut jobs) = state.jobs.lock() {
        let ok = outcome.is_ok();
        let _ = jobs.update_step(
            &job.id,
            "probe",
            if ok {
                JobStepStatus::Done
            } else {
                JobStepStatus::Failed
            },
            None,
        );
        let _ = jobs.finish(&job.id, outcome);
    }
    json_ok(TaskResponse { job: job.id })
}

async fn handle_proxy_access_export(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let domain = state
        .store
        .load_raw_inputs()
        .ok()
        .map(|(c, _)| c.node.domain)
        .unwrap_or_default();
    let url = format!("https://{domain}/nodes/");
    let qr_svg = render_qr_svg(&url).ok();
    json_ok(GenericPayloadResponse {
        data: json!({ "subscription_url": url, "qr_svg": qr_svg }),
    })
}

async fn handle_proxy_access_client_links(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let domain = state
        .store
        .load_raw_inputs()
        .ok()
        .map(|(c, _)| c.node.domain)
        .unwrap_or_default();
    let url = format!("https://{domain}/nodes/?client={id}");
    let qr_svg = render_qr_svg(&url).ok();
    json_ok(GenericPayloadResponse {
        data: json!({ "id": id, "url": url, "qr_svg": qr_svg }),
    })
}

async fn handle_proxy_access_profile(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Path((_id, format)): Path<(Uuid, String)>,
) -> Response {
    handle_clients_export(State(state), headers, Path(format)).await
}

fn load_fleet_doc(state: &AdminAppState) -> serde_json::Value {
    let path = state.store.state_dir.join("admin/fleet.json");
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "peers": [], "grants": [] }))
}

fn save_fleet_doc(state: &AdminAppState, doc: &serde_json::Value) -> Result<(), DomainError> {
    let dir = state.store.state_dir.join("admin");
    nodectl_kernel::fs_atomic::private_dir(&dir)?;
    let bytes = serde_json::to_vec_pretty(doc)
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode fleet.json").with_source(e))?;
    nodectl_kernel::fs_atomic::atomic_write(&dir.join("fleet.json"), &bytes)
}

async fn handle_fleet_grant(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<FleetGrantRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let mut doc = load_fleet_doc(&state);
    let id = Uuid::new_v4();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    if let Some(grants) = doc["grants"].as_array_mut() {
        grants.push(json!({ "id": id, "name": req.name, "scope": req.scope }));
    }
    if let Err(err) = save_fleet_doc(&state, &doc) {
        return error_response(err);
    }
    let _ = state.audit.append("admin", "fleet_grant", true, None);
    json_ok(GenericPayloadResponse {
        data: json!({ "id": id, "name": req.name, "scope": req.scope, "token": token }),
    })
}

async fn handle_fleet_register(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<FleetRegisterRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let mut doc = load_fleet_doc(&state);
    let id = Uuid::new_v4();
    if let Some(peers) = doc["peers"].as_array_mut() {
        peers.push(json!({
            "id": id,
            "name": req.name,
            "hostname": req.hostname,
            "address": req.address,
            "port": req.port,
        }));
    }
    if let Err(err) = save_fleet_doc(&state, &doc) {
        return error_response(err);
    }
    let _ = state.audit.append("admin", "fleet_register", true, None);
    json_ok(GenericPayloadResponse {
        data: json!({ "id": id, "registered": true }),
    })
}

async fn handle_fleet_remove(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<FleetRemoveRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let mut doc = load_fleet_doc(&state);
    let key = if req.grant { "grants" } else { "peers" };
    let target = req.id.to_string();
    if let Some(arr) = doc[key].as_array_mut() {
        arr.retain(|item| item["id"].as_str() != Some(target.as_str()));
    }
    if let Err(err) = save_fleet_doc(&state, &doc) {
        return error_response(err);
    }
    let _ = state.audit.append("admin", "fleet_remove", true, None);
    json_ok(GenericPayloadResponse {
        data: json!({ "removed": true, "id": req.id }),
    })
}

async fn handle_backups_preview(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<BackupPreviewRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let Ok(rel_dir) = state.store.release_path(&req.snapshot) else {
        return error_response(DomainError::new(
            ErrorCode::NotFound,
            format!("snapshot `{}` not found", req.snapshot),
        ));
    };
    let target_toml = std::fs::read_to_string(rel_dir.join("source/node.toml")).unwrap_or_default();
    let current_toml = state
        .store
        .load_raw_inputs()
        .ok()
        .and_then(|(c, _)| toml::to_string_pretty(&c).ok())
        .unwrap_or_default();
    let diff = if target_toml == current_toml {
        "no configuration differences".to_owned()
    } else {
        format!(
            "snapshot {} differs from active node.toml ({} bytes vs {} bytes)",
            req.snapshot,
            target_toml.len(),
            current_toml.len()
        )
    };
    let revision = state.store.fingerprint().unwrap_or_default();
    json_ok(ConfigPreviewResponse {
        plan: req.snapshot,
        revision,
        changes: Vec::new(),
        diff,
    })
}

async fn handle_credentials_get(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let sid = extract_session_id(&headers, state.development).unwrap_or_default();
    let unlocked = state
        .auth
        .lock()
        .expect("auth mutex")
        .validate_session(&state.store, &sid, None)
        .ok()
        .is_some_and(|s| {
            s.unlock_ticket
                .as_ref()
                .is_some_and(|(_, exp)| *exp > now_secs())
        });
    let secrets = state.store.load_raw_inputs().ok().map(|(_, s)| s);
    let cred_dir = state.store.config_dir.join("credentials");
    let items = vec![
        CredentialsInventoryItem {
            key: "xhttp_uuid".into(),
            kind: "vless_uuid".into(),
            configured: secrets.as_ref().is_some_and(|s| !s.xhttp_uuid.is_empty()),
            rotatable: true,
            value: unlocked
                .then(|| secrets.as_ref().map(|s| s.xhttp_uuid.clone()))
                .flatten(),
        },
        CredentialsInventoryItem {
            key: "ws_uuid".into(),
            kind: "vless_uuid".into(),
            configured: secrets.as_ref().is_some_and(|s| !s.ws_uuid.is_empty()),
            rotatable: true,
            value: unlocked
                .then(|| secrets.as_ref().map(|s| s.ws_uuid.clone()))
                .flatten(),
        },
        CredentialsInventoryItem {
            key: "reality_uuid".into(),
            kind: "vless_uuid".into(),
            configured: secrets.as_ref().is_some_and(|s| !s.reality_uuid.is_empty()),
            rotatable: true,
            value: unlocked
                .then(|| secrets.as_ref().map(|s| s.reality_uuid.clone()))
                .flatten(),
        },
        CredentialsInventoryItem {
            key: "reality_short_id".into(),
            kind: "reality_short_id".into(),
            configured: secrets
                .as_ref()
                .is_some_and(|s| !s.reality_short_id.is_empty()),
            rotatable: true,
            value: unlocked
                .then(|| secrets.as_ref().map(|s| s.reality_short_id.clone()))
                .flatten(),
        },
        CredentialsInventoryItem {
            key: "cloudflare_token".into(),
            kind: "api_token".into(),
            configured: cred_dir.join("cloudflare-token").is_file(),
            rotatable: false,
            value: None,
        },
    ];
    json_ok(CredentialsInventoryResponse { items })
}

async fn handle_credentials_post(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<CredentialsRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let sid = extract_session_id(&headers, state.development).unwrap_or_default();
    let unlocked = state
        .auth
        .lock()
        .expect("auth mutex")
        .validate_session(&state.store, &sid, None)
        .ok()
        .is_some_and(|s| {
            s.unlock_ticket
                .as_ref()
                .is_some_and(|(_, exp)| *exp > now_secs())
        });
    if !unlocked {
        return error_response(DomainError::new(
            ErrorCode::StepUpRequired,
            "step-up unlock required to rotate credentials",
        ));
    }
    if req.action != "rotate" {
        return error_response(DomainError::validation(format!(
            "unsupported credentials action `{}`",
            req.action
        )));
    }
    let (cfg, mut secrets) = match state.store.load_raw_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let mut rotated = Vec::new();
    for field in &req.fields {
        match field.as_str() {
            "xhttp_uuid" => {
                secrets.xhttp_uuid = Uuid::new_v4().to_string();
                rotated.push("xhttp_uuid");
            }
            "ws_uuid" => {
                secrets.ws_uuid = Uuid::new_v4().to_string();
                rotated.push("ws_uuid");
            }
            "reality_uuid" => {
                secrets.reality_uuid = Uuid::new_v4().to_string();
                rotated.push("reality_uuid");
            }
            "reality_short_id" => {
                secrets.reality_short_id = Uuid::new_v4().simple().to_string()[..16].to_owned();
                rotated.push("reality_short_id");
            }
            _ => {}
        }
    }
    if !rotated.is_empty() {
        let validated = match nodectl_contracts::ValidatedConfig::try_new(cfg, secrets) {
            Ok(v) => v,
            Err(err) => return error_response(err),
        };
        if let Err(err) = state.store.save_inputs(&validated) {
            return error_response(err);
        }
    }
    let _ = state.audit.append(
        "admin",
        "credentials_rotate",
        true,
        Some(json!({ "fields": rotated })),
    );
    json_ok(GenericPayloadResponse {
        data: json!({ "rotated": rotated }),
    })
}

async fn handle_fleet_get(State(state): State<Arc<AdminAppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = require_get_auth(&state, &headers) {
        return error_response(err);
    }
    let doc = load_fleet_doc(&state);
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
            peers: doc["peers"].clone(),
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
    let components = [
        ("xray", "xray"),
        ("mihomo", "mihomo"),
        ("sing-box", "sing-box"),
        ("usque", "usque"),
        ("acme.sh", "acme"),
        ("geodata", "geodata"),
    ]
    .into_iter()
    .map(|(display, key)| {
        (
            display.to_owned(),
            locked.version(key).unwrap_or("unknown").to_owned(),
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
    let cert_info = cfg.as_ref().and_then(|c| {
        state
            .dns_tls
            .as_ref()
            .and_then(|p| p.inspect_certificate(std::path::Path::new(&c.tls.domain_cert_dir)))
    });
    let preflight = state
        .dns_tls
        .as_ref()
        .map(|p| p.preflight_checks())
        .unwrap_or_default();
    let acme_installed = state.store.state_dir.join("acme/acme.sh").is_file();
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
            acme_installed,
            cert_info,
            preflight,
        },
    })
}

async fn handle_dns_provision(
    State(state): State<Arc<AdminAppState>>,
    headers: HeaderMap,
    Json(req): Json<DnsProvisionRequest>,
) -> Response {
    if let Err(err) = require_post_auth(&state, &headers) {
        return error_response(err);
    }
    let Some(dns_tls) = state.dns_tls.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "DNS/TLS provisioner is not enabled in this build",
        ));
    };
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

    let validated = match state.store.load_validated_inputs() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let job = {
        let mut jobs = state.jobs.lock().expect("jobs mutex");
        match jobs.start_with_steps(
            "dns_tls_provision",
            &[
                "verify_token",
                "sync_dns",
                "install_acme",
                "issue_cert",
                "install_cert",
                "verify_cert",
                "reload_nginx",
            ],
        ) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let bg_state = Arc::clone(&state);
    let bg_job_id = job_id.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = bg_state.shutdown.try_admit();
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
        let observer = |step: &str, status: JobStepStatus, detail: Option<&str>| {
            if let Ok(mut jobs) = bg_state.jobs.lock() {
                let _ = jobs.update_step(&bg_job_id, step, status, detail.map(str::to_owned));
            }
        };
        let provision_res = if let Some(token) = cf_token {
            dns_tls.provision_cloudflare_stepwise(
                &cfg.node.domain,
                &cfg.node.reality_domain,
                &cfg.node.ipv4,
                (!cfg.node.ipv6.is_empty()).then_some(cfg.node.ipv6.as_str()),
                cert_dir,
                &token,
                acme_email.as_deref(),
                &observer,
            )
        } else {
            dns_tls.provision_http01_stepwise(
                &cfg.node.domain,
                cert_dir,
                acme_email.as_deref(),
                &observer,
            )
        };
        let final_res: Result<serde_json::Value, DomainError> = provision_res.map(|msg| {
            observer("reload_nginx", JobStepStatus::Running, None);
            if cfg!(target_os = "linux")
                && let Some(systemd) = &bg_state.systemd
            {
                if let Ok(rel_id) =
                    nodectl_render::render_to_store(&bg_state.store, &bg_state.render_contributors)
                    && let Ok(rel_dir) = bg_state.store.release_path(&rel_id)
                    && let Ok(nginx_conf) = std::fs::read(rel_dir.join("nginx.conf"))
                {
                    let _ = nodectl_kernel::fs_atomic::atomic_write(
                        std::path::Path::new("/etc/nginx/nginx.conf"),
                        &nginx_conf,
                    );
                }
                let _ = systemd
                    .reload("nginx")
                    .or_else(|_| systemd.restart("nginx"));
                observer("reload_nginx", JobStepStatus::Done, Some("nginx reloaded"));
            } else {
                observer(
                    "reload_nginx",
                    JobStepStatus::Skipped,
                    Some("non-Linux host"),
                );
            }
            json!({
                "message": msg,
                "console_url": format!("https://{}/nc/", cfg.node.domain),
            })
        });
        let ok = final_res.is_ok();
        if let Ok(mut jobs) = bg_state.jobs.lock() {
            let _ = jobs.finish(&bg_job_id, final_res);
        }
        let _ = bg_state.audit.append("admin", "dns_provision", ok, None);
    });
    json_ok(TaskResponse { job: job_id })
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
        .route("/config/deploy-preview", post(handle_config_check))
        .route("/config/apply", post(handle_config_apply))
        .route("/config/revisions", get(handle_config_revisions))
        .route("/config/rollback", post(handle_config_rollback))
        .route("/catalogue/preview", post(handle_catalogue_preview))
        .route("/catalogue/copy-source", get(handle_catalogue_copy_source))
        .route("/catalogue/copy-preview", post(handle_copy_preview))
        .route("/outbounds/test", post(handle_outbounds_test))
        .route("/clients/{format}", get(handle_clients_export))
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
        .route("/services", get(handle_services))
        .route("/services/{unit}/logs", get(handle_service_logs))
        .route("/audit", get(handle_audit_get))
        .route(
            "/operations",
            get(handle_operations_get).post(handle_operations_post),
        )
        .route("/fleet", get(handle_fleet_get))
        .route("/fleet/grant", post(handle_fleet_grant))
        .route("/fleet/register", post(handle_fleet_register))
        .route("/fleet/remove", post(handle_fleet_remove))
        .route("/fleet/copy-preview", post(handle_copy_preview))
        .route("/backups/preview", post(handle_backups_preview))
        .route(
            "/credentials",
            get(handle_credentials_get).post(handle_credentials_post),
        )
        .route("/versions", get(handle_versions_get))
        .route("/nodes", get(handle_nodes_get))
        .route("/network", get(handle_network_get))
        .route("/dns", get(handle_dns_get).post(handle_dns_post))
        .route("/dns/verify", post(handle_dns_verify))
        .route("/dns/provision", post(handle_dns_provision))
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

    #[tokio::test]
    async fn every_openapi_route_is_mounted_in_admin_router() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let state = Arc::new(AdminAppState::new(
            store,
            OriginPolicy::SameHost { allow_http: true },
            true,
            Vec::new(),
            "dmit".into(),
            Vec::new(),
        ));
        let svc = TowerToHyperService::new(build_router(state));
        let doc = serde_json::to_value(AdminApiDoc::openapi()).unwrap();
        let paths = doc["paths"].as_object().unwrap();
        let mut unmounted = Vec::new();
        for (raw_path, ops) in paths {
            let concrete = raw_path
                .replace(
                    "{job}",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                )
                .replace("{id}", "00000000-0000-0000-0000-000000000000")
                .replace("{format}", "xray")
                .replace("{unit}", "nginx");
            for method in ops.as_object().unwrap().keys() {
                let m = method.to_ascii_uppercase();
                let req = hyper::Request::builder()
                    .method(m.as_str())
                    .uri(format!("http://127.0.0.1/nc/api{concrete}"))
                    .header(header::HOST, "127.0.0.1")
                    .header(header::ORIGIN, "http://127.0.0.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap();
                let resp = svc.call(req).await.unwrap();
                if resp.status() == StatusCode::NOT_FOUND
                    || resp.status() == StatusCode::METHOD_NOT_ALLOWED
                {
                    unmounted.push(format!("{m} {raw_path} -> {}", resp.status()));
                }
            }
        }
        assert!(
            unmounted.is_empty(),
            "OpenAPI routes not mounted in Axum router: {unmounted:?}"
        );
    }

    #[test]
    fn proxy_access_sanitizer_strips_hashes_salts_and_device_uuids() {
        let mut raw = json!({
            "accounts": [{
                "name": "alice",
                "password_hash": "secret-hash",
                "password_salt": "secret-salt",
                "devices": [{ "id": "dev1", "transit_uuid": "u1", "portal_uuid": "u2" }]
            }]
        });
        sanitize_proxy_access_json(&mut raw);
        let serialized = raw.to_string();
        assert!(!serialized.contains("password_hash"));
        assert!(!serialized.contains("password_salt"));
        assert!(!serialized.contains("transit_uuid"));
        assert!(!serialized.contains("portal_uuid"));
        assert!(serialized.contains("alice"));
    }
}
