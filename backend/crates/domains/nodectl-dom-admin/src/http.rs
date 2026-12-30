use crate::{AdminShellDomain, dto::ArchitectureDiagnosticsResponse};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nodectl_contracts::{
    JobStepStatus, NodePhase,
    api_dto::{
        ApiErrorResponse, AuditLogEntry, AuditLogsResponse, ChangePasswordRequest,
        GenericPayloadResponse, JobStatusResponse, LoginRequest, LoginResponse, OperationsListData,
        OperationsListResponse, OperationsRequest, OverviewResponse, PanelStatusResponse,
        ServiceInfo, ServiceLogsResponse, SessionResponse, SetupClaimRequest, TaskResponse,
        UnlockRequest, UnlockResponse, VersionsData, VersionsResponse,
    },
    spi::HealthCheck,
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime,
    auth::{
        SESSION_IDLE_TIMEOUT, SESSION_LIFETIME, STEP_UP_LIFETIME, generation, has_admin_account,
        now_secs, set_admin_account, verify_admin_password_only,
    },
    build_clear_session_cookie, build_session_cookie, error_response,
    extractors::{attach_cookie, extract_session_id, verify_origin},
    json_ok, security_headers,
};
use nodectl_kernel::{DomainError, ErrorCode};
use serde_json::json;
use std::sync::Arc;
use utoipa::OpenApi;

fn collect_services(http: &HttpRuntime) -> Vec<ServiceInfo> {
    let mut services = Vec::new();
    if let Some(systemd) = &http.systemd {
        for name in http.managed_units.managed_units() {
            if let Ok(st) = systemd.status(&name)
                && (st.load_state == "loaded"
                    || matches!(name.as_str(), "nginx" | "xray" | "nodectl-admin"))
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

#[utoipa::path(
    post,
    path = "/login",
    tag = "session",
    request_body = LoginRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorResponse), (status = 429, body = ApiErrorResponse))
)]
async fn handle_login(
    State(state): State<DomainState<AdminShellDomain>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    let Some(_in_flight) = state.http.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };
    if let Err(err) = verify_origin(&state.http, &headers) {
        return error_response(err);
    }
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let mut auth = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            auth.login_with_credentials(
                &http.store,
                req.username.as_deref(),
                req.password.as_deref(),
                req.token.as_deref(),
            )
        })
        .await;
    match res {
        Ok((sid, csrf)) => {
            // best-effort: login succeeded; audit append is telemetry.
            let _ = state.http.audit.append("admin", "login", true, None);
            let cookie = build_session_cookie(&sid, state.http.development);
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: SESSION_LIFETIME,
                idle_timeout: SESSION_IDLE_TIMEOUT,
            });
            attach_cookie(&mut resp, &cookie);
            resp
        }
        Err(err) => {
            // best-effort: record failed authentication attempt.
            let _ = state.http.audit.append("admin", "login", false, None);
            error_response(err)
        }
    }
}

#[utoipa::path(
    get,
    path = "/session",
    tag = "session",
    security(("session" = [])),
    responses((status = 200, body = SessionResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_session(
    auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let Ok(mut guard) = state.http.auth.lock() else {
        return error_response(DomainError::new(ErrorCode::Internal, "auth lock poisoned"));
    };
    match guard.validate_session(&state.http.store, &auth.session_id, None) {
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

#[utoipa::path(
    post,
    path = "/logout",
    tag = "session",
    security(("session" = []), ("csrf" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_logout(
    State(state): State<DomainState<AdminShellDomain>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_origin(&state.http, &headers) {
        return error_response(err);
    }
    if let Some(sid) = extract_session_id(&headers, state.http.development) {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let Ok(mut auth) = state.http.auth.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "auth lock poisoned"));
        };
        if let Err(err) = auth.validate_session(&state.http.store, &sid, Some(csrf)) {
            return error_response(err);
        }
        auth.logout(&sid);
    }
    let mut resp = json_ok(GenericPayloadResponse {
        data: json!({ "logged_out": true }),
    });
    let clear = build_clear_session_cookie(state.http.development);
    attach_cookie(&mut resp, &clear);
    resp
}

#[utoipa::path(
    post,
    path = "/unlock",
    tag = "session",
    security(("session" = []), ("csrf" = [])),
    request_body = UnlockRequest,
    responses((status = 200, body = UnlockResponse), (status = 401, body = ApiErrorResponse), (status = 429, body = ApiErrorResponse))
)]
async fn handle_unlock(
    auth: AuthedWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<UnlockRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let sid = auth.session_id.clone();
    let csrf = auth.csrf.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let mut guard = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            guard.issue_step_up_with_credentials(
                &http.store,
                &sid,
                &csrf,
                req.password.as_deref(),
                req.token.as_deref(),
            )
        })
        .await;
    match res {
        Ok(unlock) => json_ok(UnlockResponse {
            unlock,
            expires_in: STEP_UP_LIFETIME,
        }),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/setup/claim",
    tag = "setup",
    request_body = SetupClaimRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_setup_claim(
    State(state): State<DomainState<AdminShellDomain>>,
    headers: HeaderMap,
    Json(req): Json<SetupClaimRequest>,
) -> Response {
    let Some(_in_flight) = state.http.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };
    if let Err(err) = verify_origin(&state.http, &headers) {
        return error_response(err);
    }
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            if let Some(setup) = &http.setup
                && setup.node_phase() != NodePhase::Uninitialized
            {
                return Err(DomainError::new(
                    ErrorCode::Conflict,
                    "node is already initialized; sign in with administrator credentials",
                ));
            }
            let mut guard = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            guard.redeem_claim(&http.store, &req.claim)
        })
        .await;
    match res {
        Ok((sid, csrf)) => {
            // best-effort: claim consumed and session established.
            let _ = state.http.audit.append("admin", "setup_claim", true, None);
            let cookie = build_session_cookie(&sid, state.http.development);
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: SESSION_LIFETIME,
                idle_timeout: SESSION_IDLE_TIMEOUT,
            });
            attach_cookie(&mut resp, &cookie);
            resp
        }
        Err(err) => {
            // best-effort: log failed claim attempt.
            let _ = state.http.audit.append("admin", "setup_claim", false, None);
            error_response(err)
        }
    }
}

#[utoipa::path(
    get,
    path = "/overview",
    tag = "overview",
    security(("session" = [])),
    responses((status = 200, body = OverviewResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_overview(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let telemetry = http
                .meter
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "meter lock poisoned"))?
                .sample_typed();
            let deployed = http.store.pointer_raw("current").ok().flatten();
            let raw_cfg = http.store.load_raw_inputs().ok().map(|(c, _)| c);
            let preset = raw_cfg
                .as_ref()
                .and_then(|c| c.preset.clone())
                .unwrap_or_else(|| http.default_preset.clone());
            let services = collect_services(&http);
            let mut checks = vec![HealthCheck {
                component: "configuration".into(),
                ok: raw_cfg.is_some(),
                summary: raw_cfg
                    .as_ref()
                    .map(|c| c.node.domain.clone())
                    .unwrap_or_else(|| "not initialized".into()),
            }];
            if let Some(cfg) = &raw_cfg {
                let cert_ok = std::path::Path::new(&cfg.tls.domain_cert_dir)
                    .join("fullchain.pem")
                    .is_file();
                checks.push(HealthCheck {
                    component: "tls_certificate".into(),
                    ok: cert_ok,
                    summary: if cert_ok {
                        cfg.tls.domain_cert_dir.clone()
                    } else {
                        "pending issuance".into()
                    },
                });
                // Aggregate HealthContributor checks from ALL enabled domain modules!
                for contributor in &http.health_contributors {
                    if let Ok(mut list) = contributor.check(cfg) {
                        checks.append(&mut list);
                    }
                }
                // Surface active optional RuntimeAdapter binary verification status!
                for adapter in &http.runtime_adapters {
                    if adapter.is_active(cfg) {
                        let ok = adapter.verify_binary().is_ok();
                        checks.push(HealthCheck {
                            component: format!("adapter:{}", adapter.name()),
                            ok,
                            summary: if ok {
                                "verified pinned binary".into()
                            } else {
                                "adapter binary missing or digest mismatch".into()
                            },
                        });
                    }
                }
            }
            for svc in &services {
                if matches!(svc.name.as_str(), "nginx" | "xray" | "nodectl-admin") {
                    checks.push(HealthCheck {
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
            Ok(OverviewResponse {
                version: env!("CARGO_PKG_VERSION").into(),
                preset,
                deployed_release: deployed,
                healthy,
                telemetry,
                services,
                checks,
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
    path = "/panel",
    tag = "system",
    security(("session" = [])),
    responses((status = 200, body = PanelStatusResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_panel(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let configured = generation(&http.store).is_ok();
            let sub_enabled = http
                .store
                .load_raw_inputs()
                .ok()
                .is_some_and(|(c, _)| c.distributes());
            let browser_access = http
                .module_snapshots
                .iter()
                .any(|m| m.id == "dom.proxy_access");
            Ok(PanelStatusResponse {
                administrator_configured: configured,
                session_lifetime: SESSION_LIFETIME,
                session_idle_timeout: SESSION_IDLE_TIMEOUT,
                subscription_enabled: sub_enabled,
                subscription_access: json!({}),
                browser_access,
                browser_ttl: 86_400,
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
    path = "/panel/password",
    tag = "system",
    security(("session" = []), ("csrf" = [])),
    request_body = ChangePasswordRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_panel_password(
    _auth: AuthedWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<ChangePasswordRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            if has_admin_account(&http.store) {
                let current = req.current_password.as_deref().unwrap_or_default();
                if !verify_admin_password_only(&http.store, current) {
                    return Err(DomainError::new(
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
            set_admin_account(&http.store, username, &req.new_password)?;
            let mut guard = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            let session = guard.create_session_after_setup(&http.store)?;
            // best-effort: password already updated atomically on disk.
            let _ = http.audit.append("admin", "change_password", true, None);
            Ok(session)
        })
        .await;
    match res {
        Ok((sid, csrf)) => {
            let cookie = build_session_cookie(&sid, state.http.development);
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: SESSION_LIFETIME,
                idle_timeout: SESSION_IDLE_TIMEOUT,
            });
            attach_cookie(&mut resp, &cookie);
            resp
        }
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/services",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = Vec<ServiceInfo>), (status = 401, body = ApiErrorResponse))
)]
async fn handle_services(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || Ok(collect_services(&http)))
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/services/{unit}/logs",
    tag = "operations",
    security(("session" = [])),
    params(("unit" = String, Path, description = "Managed systemd unit name")),
    responses((status = 200, body = ServiceLogsResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_service_logs(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Path(unit): Path<String>,
) -> Response {
    if !state.http.managed_units.is_managed(&unit) {
        return error_response(DomainError::validation(format!(
            "unsupported systemd unit `{unit}`"
        )));
    }
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let Some(systemd) = &http.systemd else {
                return Ok(ServiceLogsResponse {
                    unit,
                    lines: Vec::new(),
                });
            };
            let lines = systemd.journal_tail(&unit, 120)?;
            Ok(ServiceLogsResponse { unit, lines })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/operations",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = OperationsListResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_operations_get(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let current = http.store.pointer_raw("current").ok().flatten();
            let previous = http.store.pointer_raw("previous").ok().flatten();
            let jobs = http
                .jobs
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "jobs lock poisoned"))?
                .recent(20)
                .iter()
                .map(JobStatusResponse::from)
                .collect();
            Ok(OperationsListResponse {
                data: OperationsListData {
                    current_release: current,
                    previous_release: previous,
                    supported_operations: vec![
                        "restart".into(),
                        "reload".into(),
                        "start".into(),
                        "stop".into(),
                        "render".into(),
                        "status".into(),
                    ],
                    jobs,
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
    path = "/operations",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = OperationsRequest,
    responses((status = 200, body = TaskResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_operations_post(
    _auth: AuthedWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<OperationsRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        match jobs.start_with_steps(&format!("op_{}", req.operation), &["execute"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let http_bg = Arc::clone(&http);
    let outcome = http
        .blocking
        .run(move || match req.operation.as_str() {
            "restart" | "start" | "stop" | "reload" => {
                let service = req.service.as_deref().unwrap_or("xray");
                if !http_bg.managed_units.is_managed(service) {
                    return Err(DomainError::validation(format!(
                        "service `{service}` is not in the managed systemd allowlist"
                    )));
                }
                if let Some(systemd) = &http_bg.systemd {
                    match req.operation.as_str() {
                        "start" => systemd.start(service)?,
                        "stop" => systemd.stop(service)?,
                        "reload" => systemd.reload(service)?,
                        _ => systemd.restart(service)?,
                    }
                    Ok(json!({ "service": service, "operation": req.operation, "ok": true }))
                } else {
                    Ok(json!({ "service": service, "operation": req.operation, "ok": false }))
                }
            }
            "render" => {
                let rel =
                    nodectl_render::render_to_store(&http_bg.store, &http_bg.render_contributors)?;
                Ok(json!({ "release": rel }))
            }
            "status" => Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "current_release": http_bg.store.pointer_raw("current").ok().flatten(),
            })),
            other => Err(DomainError::validation(format!(
                "unsupported operation `{other}`"
            ))),
        })
        .await;

    if let Ok(mut jobs) = http.jobs.lock() {
        match outcome {
            Ok(val) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&job_id, "execute", JobStepStatus::Done, None);
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Ok(val));
                // best-effort: append-only audit trail.
                let _ = http.audit.append("admin", "operation", true, None);
            }
            Err(err) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(
                    &job_id,
                    "execute",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Err(err));
                // best-effort: append-only audit trail.
                let _ = http.audit.append("admin", "operation", false, None);
            }
        }
    }
    json_ok(TaskResponse { job: job_id })
}

#[utoipa::path(
    get,
    path = "/jobs/{job}",
    tag = "operations",
    security(("session" = [])),
    params(("job" = String, Path, description = "64-hex job identifier")),
    responses((status = 200, body = JobStatusResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_job_status(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Path(job_id): Path<String>,
) -> Response {
    let Ok(jobs) = state.http.jobs.lock() else {
        return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
    };
    match jobs.get(&job_id) {
        Some(record) => json_ok(JobStatusResponse::from(record)),
        None => error_response(DomainError::new(ErrorCode::NotFound, "job not found")),
    }
}

#[utoipa::path(
    get,
    path = "/audit",
    tag = "system",
    security(("session" = [])),
    responses((status = 200, body = AuditLogsResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_audit_get(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let entries = audit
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
            Ok(AuditLogsResponse { entries })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/versions",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = VersionsResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_versions_get(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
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
            .collect();
            Ok(VersionsResponse {
                data: VersionsData {
                    nodectl: env!("CARGO_PKG_VERSION").into(),
                    current_release: store.pointer_raw("current").ok().flatten(),
                    previous_release: store.pointer_raw("previous").ok().flatten(),
                    components,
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
    path = "/openapi",
    tag = "system",
    security(("session" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_openapi(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let body = (*state.http.openapi_json).clone();
    let mut resp = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response();
    security_headers(resp.headers_mut());
    resp
}

#[utoipa::path(
    get,
    path = "/system/architecture",
    tag = "system",
    security(("session" = [])),
    responses((status = 200, body = ArchitectureDiagnosticsResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_architecture(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let (host_state, topo_order) = match &state.http.host_diagnostics {
        Some(diag) => (diag.state.clone(), diag.topo_order.clone()),
        None => ("ready".into(), Vec::new()),
    };
    json_ok(ArchitectureDiagnosticsResponse {
        version: env!("CARGO_PKG_VERSION").into(),
        host_state,
        topo_order,
        managed_systemd_units: state.http.managed_units.managed_units(),
        modules: state.http.module_snapshots.clone(),
    })
}

#[derive(OpenApi)]
#[openapi(
    paths(
        handle_login,
        handle_logout,
        handle_session,
        handle_unlock,
        handle_setup_claim,
        handle_overview,
        handle_panel,
        handle_panel_password,
        handle_services,
        handle_service_logs,
        handle_operations_get,
        handle_operations_post,
        handle_job_status,
        handle_audit_get,
        handle_versions_get,
        handle_openapi,
        handle_architecture,
    ),
    components(schemas(
        ArchitectureDiagnosticsResponse,
        LoginRequest,
        LoginResponse,
        SessionResponse,
        UnlockRequest,
        UnlockResponse,
        SetupClaimRequest,
        OverviewResponse,
        PanelStatusResponse,
        ChangePasswordRequest,
        ServiceInfo,
        ServiceLogsResponse,
        OperationsListData,
        OperationsListResponse,
        OperationsRequest,
        JobStatusResponse,
        TaskResponse,
        AuditLogEntry,
        AuditLogsResponse,
        VersionsData,
        VersionsResponse,
        GenericPayloadResponse,
    ))
)]
pub struct AdminShellApiDoc;

pub struct AdminShellHttpContributor {
    domain: Arc<AdminShellDomain>,
}

impl AdminShellHttpContributor {
    pub fn new(domain: Arc<AdminShellDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for AdminShellHttpContributor {
    fn id(&self) -> &'static str {
        "dom.admin"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/login", post(handle_login))
            .route("/logout", post(handle_logout))
            .route("/session", get(handle_session))
            .route("/unlock", post(handle_unlock))
            .route("/setup/claim", post(handle_setup_claim))
            .route("/overview", get(handle_overview))
            .route("/panel", get(handle_panel))
            .route("/panel/password", post(handle_panel_password))
            .route("/services", get(handle_services))
            .route("/services/{unit}/logs", get(handle_service_logs))
            .route(
                "/operations",
                get(handle_operations_get).post(handle_operations_post),
            )
            .route("/jobs/{job}", get(handle_job_status))
            .route("/audit", get(handle_audit_get))
            .route("/versions", get(handle_versions_get))
            .route("/openapi", get(handle_openapi))
            .route("/system/architecture", get(handle_architecture))
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        AdminShellApiDoc::openapi()
    }
}
