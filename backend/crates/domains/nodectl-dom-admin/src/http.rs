use crate::{
    AdminShellDomain,
    dto::{
        ArchitectureDiagnosticsResponse, DeviceTrafficCounterDto, DiagnosticActionRequest,
        DiagnosticBundleQuery, DiagnosticLogsQuery, DiagnosticLogsStreamQuery,
        DiagnosticRunRequest, HealthResponse, ReleaseSummaryDto, RevokeSessionRequest,
        RevokeSessionResponse, SelfUpdateLastResultResponse, SelfUpdateRequest,
        SelfUpdateResultDto, ServiceLogsQuery, SessionsListResponse, TelemetryHistoryQuery,
        TelemetryHistoryResponse, TelemetryHistorySample, TotpDisableResponse, TotpEnableRequest,
        TotpEnableResponse, TotpSetupResponse, TrafficCounterDto, TrafficStatsResetRequest,
        TrafficStatsResponse, UpdateCheckQuery, UpdateCheckResponse,
    },
    reconciler::{PolicyReconcileTracker, ReconcileDecision},
    telemetry::{TELEMETRY_INTERVAL_SECS, collect_telemetry_sample},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_core::Stream;
use nodectl_contracts::{
    AdminUnitSpec, JobStepStatus, NodePhase,
    api_dto::{
        ApiErrorResponse, AuditLogEntry, AuditLogsResponse, AuthPolicy, ChangePasswordRequest,
        GenericPayloadResponse, JobStatusResponse, LoginRequest, LoginResponse, OperationsListData,
        OperationsListResponse, OperationsRequest, OverviewResponse, PanelStatusResponse,
        ServiceInfo, ServiceLogsResponse, SessionInfo, SessionResponse, SetupClaimRequest,
        SudoMode, TaskResponse, UnlockRequest, UnlockResponse, VersionsData, VersionsResponse,
    },
    ports::{
        DiagnosticBundleReport, DiagnosticLogEvent, DiagnosticLogReport, DiagnosticProbeKind,
        DiagnosticProbeResult, DiagnosticSuiteReport, SafeAdminAction, SafeAdminActionResult,
        TrafficLedgerView,
    },
    spi::HealthCheck,
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DEFAULT_ADMIN_STATIC_ROOT, DomainHttpContributor, DomainState,
    HttpRuntime, StepUpWrite,
    auth::{
        SESSION_IDLE_TIMEOUT, account_username, begin_totp_setup, disable_totp, enable_totp,
        generation, has_admin_account, now_secs, set_admin_account, totp_status,
        verify_admin_password_only, verify_login_credentials_with_totp, verify_step_up_credentials,
    },
    build_clear_session_cookie, build_session_cookie_with_max_age, error_response,
    extractors::{attach_cookie, extract_session_id, verify_origin},
    install::publish_console_from_archive,
    json_ok, render_admin_service_unit_for_version, render_shared_nginx_conf, security_headers,
};
use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, private_dir},
};
use serde_json::json;
use std::{
    convert::Infallible,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc};
use utoipa::OpenApi;

fn actor_name(http: &HttpRuntime) -> String {
    account_username(&http.store).unwrap_or_else(|| "admin".into())
}

const MAX_DIAGNOSTIC_LOG_STREAMS: usize = 4;
const XRAY_STATS_INTERVAL_SECS: u64 = 15;

#[derive(Clone)]
struct DiagnosticSseLimiter(Arc<Semaphore>);

struct SseReceiverStream {
    rx: mpsc::Receiver<Result<Event, Infallible>>,
}

impl Stream for SseReceiverStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn parse_semver_u32(raw: &str) -> Option<(u32, u32, u32)> {
    let clean = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn persist_self_update_result(
    state_dir: &std::path::Path,
    result: &SelfUpdateResultDto,
) -> Result<(), DomainError> {
    private_dir(&state_dir.join("admin"))?;
    let bytes = serde_json::to_vec_pretty(result).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "encode self-update-result.json").with_source(e)
    })?;
    atomic_write(&state_dir.join("admin/self-update-result.json"), &bytes)
}

fn should_include_service(name: &str, load_state: &str, proxy_access_configured: bool) -> bool {
    load_state == "loaded"
        || matches!(name, "nginx" | "xray" | "nodectl-admin")
        || (name == "nodectl-proxy-access" && proxy_access_configured)
}

fn collect_services(http: &HttpRuntime) -> Vec<ServiceInfo> {
    let mut services = Vec::new();
    let raw_cfg = http.store.load_raw_inputs().ok().map(|(c, _)| c);
    let proxy_access_configured = raw_cfg.as_ref().is_some_and(|c| {
        c.auth_portal.is_some()
            || http.health_contributors.iter().any(|hc| {
                hc.check(c)
                    .ok()
                    .is_some_and(|list| list.iter().any(|item| item.component == "proxy-access"))
            })
    });
    if let Some(systemd) = &http.systemd {
        for name in http.managed_units.managed_units() {
            if let Ok(st) = systemd.status(&name)
                && should_include_service(&name, &st.load_state, proxy_access_configured)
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
    get,
    path = "/health",
    tag = "system",
    responses((status = 200, body = HealthResponse))
)]
async fn handle_health() -> Response {
    json_ok(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION").into(),
    })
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
    let remember_me = req.remember_me.unwrap_or(false);
    let ua_hint = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            {
                let mut auth = http
                    .auth
                    .lock()
                    .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
                auth.record_attempt()?;
            }
            verify_login_credentials_with_totp(
                &http.store,
                req.username.as_deref(),
                req.password.as_deref(),
                req.token.as_deref(),
                req.totp_code.as_deref(),
            )?;
            let mut auth = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            let (sid, csrf) =
                auth.create_session_with_options(&http.store, remember_me, None, ua_hint)?;
            let lifetime = auth.policy().lifetime_for(remember_me);
            let idle = auth.policy().idle_for(remember_me);
            Ok((sid, csrf, lifetime, idle))
        })
        .await;
    let actor = actor_name(&state.http);
    match res {
        Ok((sid, csrf, lifetime, idle)) => {
            // best-effort: login succeeded; audit append is telemetry.
            let _ = state.http.audit.append(&actor, "login", true, None);
            let cookie = build_session_cookie_with_max_age(&sid, state.http.development, lifetime);
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: lifetime,
                idle_timeout: idle,
            });
            attach_cookie(&mut resp, &cookie);
            resp
        }
        Err(err) => {
            // best-effort: record failed authentication attempt.
            let _ = state.http.audit.append(&actor, "login", false, None);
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
    let policy = guard.policy().clone();
    match guard.validate_session(&state.http.store, &auth.session_id, None) {
        Ok(session) => {
            let now = now_secs();
            let lifetime = policy.lifetime_for(session.remember_me);
            let idle = policy.idle_for(session.remember_me);
            let snapshot = session.clone();
            let remaining = guard.session_sudo_remaining_secs(&snapshot, now);
            let username = account_username(&state.http.store);
            json_ok(SessionResponse {
                csrf: snapshot.csrf,
                expires_in: lifetime.saturating_sub(now.saturating_sub(snapshot.born)),
                idle_timeout: idle,
                unlocked: remaining.is_some(),
                unlock_expires_in: remaining,
                username,
                remember_me: Some(snapshot.remember_me),
                sudo_mode: Some(policy.sudo_mode),
                sudo_ttl_secs: Some(policy.sudo_ttl_secs),
                totp_enabled: totp_status(&state.http.store).0,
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
        auth.logout_and_persist(&state.http.store, &sid);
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
            {
                let mut guard = http
                    .auth
                    .lock()
                    .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
                guard.prepare_step_up_attempt(&http.store, &sid, &csrf)?;
            }
            verify_step_up_credentials(&http.store, req.password.as_deref(), req.token.as_deref())?;
            let mut guard = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            let ttl = guard.policy().sudo_ttl_secs;
            let unlock = guard.complete_step_up(&http.store, &sid, &csrf)?;
            Ok((unlock, ttl))
        })
        .await;
    match res {
        Ok((unlock, ttl)) => json_ok(UnlockResponse {
            unlock,
            expires_in: ttl,
        }),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/lock",
    tag = "session",
    security(("session" = []), ("csrf" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_lock(
    auth: AuthedWrite,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let Ok(mut guard) = state.http.auth.lock() else {
        return error_response(DomainError::new(ErrorCode::Internal, "auth lock poisoned"));
    };
    if let Err(err) = guard.lock_session(&state.http.store, &auth.session_id, &auth.csrf) {
        return error_response(err);
    }
    let actor = actor_name(&state.http);
    // best-effort: record explicit sudo lock in audit log.
    let _ = state.http.audit.append(&actor, "lock", true, None);
    json_ok(GenericPayloadResponse {
        data: json!({ "locked": true }),
    })
}

#[utoipa::path(
    get,
    path = "/sessions",
    tag = "session",
    security(("session" = [])),
    responses((status = 200, body = SessionsListResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_sessions_get(
    auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let Ok(mut guard) = state.http.auth.lock() else {
        return error_response(DomainError::new(ErrorCode::Internal, "auth lock poisoned"));
    };
    match guard.list_sessions(&state.http.store, &auth.session_id) {
        Ok(sessions) => json_ok(SessionsListResponse { sessions }),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/sessions/revoke",
    tag = "session",
    security(("session" = []), ("csrf" = [])),
    request_body = RevokeSessionRequest,
    responses((status = 200, body = RevokeSessionResponse), (status = 400, body = ApiErrorResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_sessions_revoke(
    auth: AuthedWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<RevokeSessionRequest>,
) -> Response {
    let Ok(mut guard) = state.http.auth.lock() else {
        return error_response(DomainError::new(ErrorCode::Internal, "auth lock poisoned"));
    };
    match guard.revoke_sessions(
        &state.http.store,
        &auth.session_id,
        req.id_prefix.as_deref(),
        req.all_other,
    ) {
        Ok(revoked) => {
            let actor = actor_name(&state.http);
            // best-effort: record session revocation in audit log.
            let _ = state.http.audit.append(
                &actor,
                "revoke_sessions",
                true,
                Some(json!({ "revoked": revoked, "all_other": req.all_other })),
            );
            json_ok(RevokeSessionResponse { revoked })
        }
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
            let (sid, csrf) = guard.redeem_claim(&http.store, &req.claim)?;
            let lifetime = guard.policy().lifetime_for(false);
            let idle = guard.policy().idle_for(false);
            Ok((sid, csrf, lifetime, idle))
        })
        .await;
    let actor = actor_name(&state.http);
    match res {
        Ok((sid, csrf, lifetime, idle)) => {
            // best-effort: claim consumed and session established.
            let _ = state.http.audit.append(&actor, "setup_claim", true, None);
            let cookie = build_session_cookie_with_max_age(&sid, state.http.development, lifetime);
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: lifetime,
                idle_timeout: idle,
            });
            attach_cookie(&mut resp, &cookie);
            resp
        }
        Err(err) => {
            // best-effort: log failed claim attempt.
            let _ = state.http.audit.append(&actor, "setup_claim", false, None);
            error_response(err)
        }
    }
}

#[utoipa::path(
    get,
    path = "/overview/telemetry",
    tag = "overview",
    security(("session" = [])),
    params(("range" = Option<String>, Query, description = "10m | 24h | 7d")),
    responses((status = 200, body = TelemetryHistoryResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_overview_telemetry(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Query(query): Query<TelemetryHistoryQuery>,
) -> Response {
    let is_empty = state
        .domain
        .telemetry_history
        .lock()
        .map(|h| h.is_empty())
        .unwrap_or(true);
    if is_empty {
        let http = Arc::clone(&state.http);
        let hist = Arc::clone(&state.domain.telemetry_history);
        let _ = state
            .http
            .blocking
            .run(move || {
                let sample = collect_telemetry_sample(&http);
                if let Ok(mut guard) = hist.lock() {
                    guard.hydrate_from_store(&http.store.state_dir);
                    guard.push(sample);
                }
                Ok(())
            })
            .await;
    }
    let (interval_secs, samples) = state
        .domain
        .telemetry_history
        .lock()
        .map(|h| h.snapshot_range(query.range.as_deref()))
        .unwrap_or((TELEMETRY_INTERVAL_SECS, Vec::new()));
    json_ok(TelemetryHistoryResponse {
        interval_secs,
        samples,
    })
}

fn build_traffic_stats_response(ledger: &TrafficLedgerView) -> TrafficStatsResponse {
    let mut total_up_bytes = 0u64;
    let mut total_down_bytes = 0u64;
    let inbounds = ledger
        .inbounds
        .iter()
        .map(|(k, v)| {
            total_up_bytes = total_up_bytes.saturating_add(v.up_bytes);
            total_down_bytes = total_down_bytes.saturating_add(v.down_bytes);
            (
                k.clone(),
                TrafficCounterDto {
                    up_bytes: v.up_bytes,
                    down_bytes: v.down_bytes,
                    updated_at: v.updated_at,
                },
            )
        })
        .collect();
    let outbounds = ledger
        .outbounds
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                TrafficCounterDto {
                    up_bytes: v.up_bytes,
                    down_bytes: v.down_bytes,
                    updated_at: v.updated_at,
                },
            )
        })
        .collect();
    let mut online_devices = 0u32;
    let devices = ledger
        .devices
        .iter()
        .map(|(k, v)| {
            if v.online && !k.starts_with("node-default:") {
                online_devices = online_devices.saturating_add(1);
            }
            (
                k.clone(),
                DeviceTrafficCounterDto {
                    up_bytes: v.up_bytes,
                    down_bytes: v.down_bytes,
                    online: v.online,
                    last_active_at: v.last_active_at,
                },
            )
        })
        .collect();
    TrafficStatsResponse {
        inbounds,
        outbounds,
        devices,
        online_devices,
        total_up_bytes,
        total_down_bytes,
        reset_period: ledger.reset_period.clone(),
        last_reset_at: ledger.last_reset_at,
    }
}

#[utoipa::path(
    get,
    path = "/traffic/stats",
    tag = "overview",
    security(("session" = [])),
    responses((status = 200, body = TrafficStatsResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_traffic_stats_get(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let meter = state.http.traffic_meter.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let ledger = meter
                .as_ref()
                .map(|m| m.snapshot(now_secs()))
                .unwrap_or_default();
            Ok(build_traffic_stats_response(&ledger))
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/traffic/stats/reset",
    tag = "overview",
    security(("session" = []), ("csrf" = [])),
    request_body = TrafficStatsResetRequest,
    responses(
        (status = 200, body = TrafficStatsResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse)
    )
)]
async fn handle_traffic_stats_reset(
    _auth: AuthedWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<TrafficStatsResetRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let Some(meter) = http.traffic_meter.as_ref() else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "traffic metering port is not configured",
                ));
            };
            let ledger = meter.reset_stats(
                req.scope.as_deref(),
                req.reset_period.as_deref(),
                req.account_devices.as_deref(),
                now_secs(),
            )?;
            let actor = actor_name(&http);
            // best-effort: record traffic stats reset in audit log.
            let _ = http.audit.append(
                &actor,
                "traffic_stats_reset",
                true,
                Some(json!({
                    "scope": req.scope,
                    "reset_period": ledger.reset_period,
                })),
            );
            Ok(build_traffic_stats_response(&ledger))
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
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
            let mut config_check = HealthCheck::new(
                "configuration",
                raw_cfg.is_some(),
                raw_cfg
                    .as_ref()
                    .map(|c| c.node.domain.clone())
                    .unwrap_or_else(|| "not initialized".into()),
            )
            .with_check_id(if raw_cfg.is_some() {
                "config_loaded"
            } else {
                "config_uninitialized"
            });
            if let Some(cfg) = &raw_cfg {
                config_check = config_check.with_param("domain", cfg.node.domain.clone());
            }
            let mut checks = vec![config_check];
            if let Some(cfg) = &raw_cfg {
                let cert_ok = std::path::Path::new(&cfg.tls.domain_cert_dir)
                    .join("fullchain.pem")
                    .is_file();
                checks.push(
                    HealthCheck::new(
                        "tls_certificate",
                        cert_ok,
                        if cert_ok {
                            cfg.tls.domain_cert_dir.clone()
                        } else {
                            "pending issuance".into()
                        },
                    )
                    .with_check_id(if cert_ok {
                        "tls_cert_ready"
                    } else {
                        "tls_cert_pending"
                    })
                    .with_param("cert_dir", cfg.tls.domain_cert_dir.clone()),
                );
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
                        checks.push(
                            HealthCheck::new(
                                format!("adapter:{}", adapter.name()),
                                ok,
                                if ok {
                                    "verified pinned binary"
                                } else {
                                    "adapter binary missing or digest mismatch"
                                },
                            )
                            .with_check_id(if ok {
                                "adapter_verified"
                            } else {
                                "adapter_missing"
                            })
                            .with_param("adapter", adapter.name()),
                        );
                    }
                }
            }
            for svc in &services {
                if matches!(svc.name.as_str(), "nginx" | "xray" | "nodectl-admin") {
                    checks.push(
                        HealthCheck::new(
                            format!("service:{}", svc.name),
                            svc.active,
                            format!("{} ({})", svc.active_state, svc.sub_state),
                        )
                        .with_check_id("service_status")
                        .with_param("service", svc.name.clone())
                        .with_param("active_state", svc.active_state.clone())
                        .with_param("sub_state", svc.sub_state.clone()),
                    );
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
            let username = account_username(&http.store);
            let raw_cfg = http.store.load_raw_inputs().ok().map(|(c, _)| c);
            let sub_enabled = raw_cfg.as_ref().is_some_and(|c| c.distributes());
            let subscription_access = match &raw_cfg {
                Some(c) => {
                    let dist = c.distribution.as_ref();
                    json!({
                        "enabled": c.distributes(),
                        "endpoint": "/nodes/",
                        "default_format": dist.and_then(|d| d.default_format).unwrap_or_default(),
                        "update_interval_hours": dist.and_then(|d| d.update_interval_hours),
                        "public_base_url": c.public_subscription_base_url(),
                        "auth_portal_domain": c.auth_domain(),
                        "shared_console": c.shared_console,
                    })
                }
                None => json!({
                    "enabled": false,
                    "endpoint": "/nodes/",
                    "default_format": "auto",
                    "update_interval_hours": null,
                    "public_base_url": null,
                    "auth_portal_domain": null,
                    "shared_console": false,
                }),
            };
            let browser_access = http
                .module_snapshots
                .iter()
                .any(|m| m.id == "dom.proxy_access");
            let (auth_policy, active_sessions) = {
                let mut guard = http
                    .auth
                    .lock()
                    .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
                let policy = guard.policy().clone();
                let count = guard.active_session_count(&http.store);
                (policy, count)
            };
            let (totp_enabled, totp_recovery_remaining) = totp_status(&http.store);
            Ok(PanelStatusResponse {
                administrator_configured: configured,
                session_lifetime: auth_policy.session_lifetime_secs,
                session_idle_timeout: auth_policy.session_idle_secs,
                subscription_enabled: sub_enabled,
                subscription_access,
                browser_access,
                browser_ttl: 86_400,
                username,
                auth_policy,
                active_sessions,
                totp_enabled,
                totp_recovery_remaining,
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
    path = "/panel/auth-policy",
    tag = "system",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = AuthPolicy,
    responses(
        (status = 200, body = AuthPolicy),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_panel_auth_policy(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<AuthPolicy>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let mut guard = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            let saved = guard.set_policy(&http.store, req)?;
            let actor = actor_name(&http);
            // best-effort: record auth policy update in audit log.
            let _ = http.audit.append(
                &actor,
                "update_auth_policy",
                true,
                Some(json!({ "sudo_mode": saved.sudo_mode, "sudo_ttl_secs": saved.sudo_ttl_secs })),
            );
            Ok(saved)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/panel/totp/setup",
    tag = "system",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    responses(
        (status = 200, body = TotpSetupResponse),
        (status = 401, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_panel_totp_setup(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let issuer = http
                .store
                .load_raw_inputs()
                .ok()
                .map(|(c, _)| c.node.domain)
                .filter(|d| !d.trim().is_empty())
                .unwrap_or_else(|| "nodectl".to_owned());
            let (secret, otpauth_uri) = begin_totp_setup(&http.store, &issuer)?;
            let qr_svg = nodectl_render::render_qr_svg(&otpauth_uri)?;
            Ok(TotpSetupResponse {
                secret,
                otpauth_uri,
                qr_svg,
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
    path = "/panel/totp/enable",
    tag = "system",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = TotpEnableRequest,
    responses(
        (status = 200, body = TotpEnableResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_panel_totp_enable(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<TotpEnableRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let recovery_codes = enable_totp(&http.store, &req.code)?;
            let actor = actor_name(&http);
            // best-effort: record TOTP enablement in audit log.
            let _ = http.audit.append(&actor, "totp_enable", true, None);
            Ok(TotpEnableResponse {
                enabled: true,
                recovery_codes,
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
    path = "/panel/totp/disable",
    tag = "system",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    responses(
        (status = 200, body = TotpDisableResponse),
        (status = 401, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_panel_totp_disable(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            disable_totp(&http.store)?;
            let actor = actor_name(&http);
            // best-effort: record TOTP disablement in audit log.
            let _ = http.audit.append(&actor, "totp_disable", true, None);
            Ok(TotpDisableResponse { enabled: false })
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
            let existing_username = account_username(&http.store);
            let username = req
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(existing_username)
                .unwrap_or_else(|| "admin".to_owned());
            set_admin_account(&http.store, &username, &req.new_password)?;
            let mut guard = http
                .auth
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "auth lock poisoned"))?;
            let (sid, csrf) = guard.create_session_after_setup(&http.store)?;
            let lifetime = guard.policy().lifetime_for(false);
            let idle = guard.policy().idle_for(false);
            // best-effort: password already updated atomically on disk.
            let _ = http.audit.append(&username, "change_password", true, None);
            Ok((sid, csrf, lifetime, idle))
        })
        .await;
    match res {
        Ok((sid, csrf, lifetime, idle)) => {
            let cookie = build_session_cookie_with_max_age(&sid, state.http.development, lifetime);
            let mut resp = json_ok(LoginResponse {
                csrf,
                expires_in: lifetime,
                idle_timeout: idle,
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
    params(
        ("unit" = String, Path, description = "Managed systemd unit name"),
        ("lines" = Option<usize>, Query, description = "Number of journal lines to return (1-500, default 120)")
    ),
    responses((status = 200, body = ServiceLogsResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_service_logs(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Path(unit): Path<String>,
    Query(query): Query<ServiceLogsQuery>,
) -> Response {
    if !state.http.managed_units.is_managed(&unit) {
        return error_response(DomainError::validation(format!(
            "unsupported systemd unit `{unit}`"
        )));
    }
    let lines_count = query.lines.unwrap_or(120).clamp(1, 500);
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            if let Some(diag) = &http.host_diagnostics_port {
                let units = http.managed_units.managed_units();
                let report = diag.read_logs(
                    &format!("journal:{unit}"),
                    lines_count,
                    &http.store.config_dir,
                    &http.store.state_dir,
                    &units,
                )?;
                return Ok(ServiceLogsResponse {
                    unit,
                    lines: report.lines,
                });
            }
            let Some(systemd) = &http.systemd else {
                return Ok(ServiceLogsResponse {
                    unit,
                    lines: Vec::new(),
                });
            };
            let lines = systemd.journal_tail(&unit, lines_count)?;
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
    path = "/diagnostics/logs",
    tag = "operations",
    security(("session" = [])),
    params(
        ("source" = String, Query, description = "Allowlisted log source (e.g. journal:nginx, journal:cutover, journal:self-update, file:nginx-error)"),
        ("lines" = Option<usize>, Query, description = "Number of redacted log lines (1-500, default 150)")
    ),
    responses((status = 200, body = DiagnosticLogReport), (status = 400, body = ApiErrorResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_diagnostics_logs(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Query(query): Query<DiagnosticLogsQuery>,
) -> Response {
    let Some(diag) = state.http.host_diagnostics_port.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "host diagnostics port is unavailable",
        ));
    };
    let lines = query.lines.unwrap_or(150).clamp(1, 500);
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let units = http.managed_units.managed_units();
            diag.read_logs(
                query.source.trim(),
                lines,
                &http.store.config_dir,
                &http.store.state_dir,
                &units,
            )
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/diagnostics/logs/stream",
    tag = "operations",
    security(("session" = [])),
    params(
        ("source" = String, Query, description = "Allowlisted log source (e.g. journal:nginx, file:nginx-error)"),
        ("lines" = Option<usize>, Query, description = "Initial number of redacted log lines (1-200, default 50)"),
        ("once" = Option<bool>, Query, description = "Emit initial redacted batch and close immediately")
    ),
    responses(
        (status = 200, description = "Server-Sent Events stream of redacted log lines", body = DiagnosticLogEvent),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse)
    )
)]
async fn handle_diagnostics_logs_stream(
    auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Extension(sse_limiter): Extension<DiagnosticSseLimiter>,
    Query(query): Query<DiagnosticLogsStreamQuery>,
) -> Response {
    let Some(diag) = state.http.host_diagnostics_port.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "host diagnostics port is unavailable",
        ));
    };
    let Ok(sse_permit) = Arc::clone(&sse_limiter.0).try_acquire_owned() else {
        return error_response(DomainError::new(
            ErrorCode::Busy,
            "maximum concurrent diagnostic log streams reached",
        ));
    };
    let source = query.source.trim().to_owned();
    let lines = query.lines.unwrap_or(50).clamp(1, 200);
    let once = query.once.unwrap_or(false);
    let session_id = auth.session_id.clone();
    let http = Arc::clone(&state.http);

    // Validate the allowlisted source and read the initial redacted tail before establishing SSE.
    let initial = {
        let diag_init = Arc::clone(&diag);
        let http_init = Arc::clone(&http);
        let src_init = source.clone();
        http.blocking
            .run(move || {
                let units = http_init.managed_units.managed_units();
                diag_init.read_logs(
                    &src_init,
                    lines,
                    &http_init.store.config_dir,
                    &http_init.store.state_dir,
                    &units,
                )
            })
            .await
    };
    let initial_report = match initial {
        Ok(rep) => rep,
        Err(err) => return error_response(err),
    };

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(128);
    tokio::spawn(async move {
        let _sse_permit = sse_permit;
        let stream_deadline =
            tokio::time::Instant::now() + Duration::from_secs(SESSION_IDLE_TIMEOUT);
        let mut seq: u64 = 0;
        let mut last_tail = initial_report.lines.clone();
        let ts = now_secs();
        for line in initial_report.lines {
            seq += 1;
            let payload = DiagnosticLogEvent {
                source: source.clone(),
                line,
                seq,
                timestamp: ts,
            };
            let data = serde_json::to_string(&payload).unwrap_or_default();
            if tx
                .send(Ok(Event::default()
                    .event("log")
                    .id(seq.to_string())
                    .data(data)))
                .await
                .is_err()
            {
                return;
            }
        }
        if once {
            return;
        }
        let mut interval = tokio::time::interval(Duration::from_millis(1500));
        // Consume immediate first tick so we wait 1.5s before polling again.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = tx.closed() => break,
                _ = interval.tick() => {}
            }
            if tx.is_closed()
                || http.shutdown.is_quiescing()
                || tokio::time::Instant::now() >= stream_deadline
            {
                break;
            }
            let diag_poll = Arc::clone(&diag);
            let http_poll = Arc::clone(&http);
            let src_poll = source.clone();
            let sid_poll = session_id.clone();
            let polled = http
                .blocking
                .run(move || {
                    let session_valid = http_poll
                        .auth
                        .lock()
                        .map(|guard| guard.is_session_valid(&http_poll.store, &sid_poll))
                        .unwrap_or(false);
                    if !session_valid {
                        return Err(DomainError::new(
                            ErrorCode::Unauthorized,
                            "session expired or revoked",
                        ));
                    }
                    let units = http_poll.managed_units.managed_units();
                    diag_poll.read_logs(
                        &src_poll,
                        lines,
                        &http_poll.store.config_dir,
                        &http_poll.store.state_dir,
                        &units,
                    )
                })
                .await;
            let Ok(rep) = polled else {
                break;
            };
            if rep.lines == last_tail {
                continue;
            }
            // Find the suffix of new lines after the last overlap with `last_tail`.
            let new_start = last_tail
                .last()
                .and_then(|marker| rep.lines.iter().rposition(|l| l == marker))
                .map(|idx| idx + 1)
                .unwrap_or(0);
            let poll_ts = now_secs();
            for line in &rep.lines[new_start..] {
                seq += 1;
                let payload = DiagnosticLogEvent {
                    source: source.clone(),
                    line: line.clone(),
                    seq,
                    timestamp: poll_ts,
                };
                let data = serde_json::to_string(&payload).unwrap_or_default();
                if tx
                    .send(Ok(Event::default()
                        .event("log")
                        .id(seq.to_string())
                        .data(data)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            last_tail = rep.lines;
        }
    });

    let mut resp = Sse::new(SseReceiverStream { rx })
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response();
    security_headers(resp.headers_mut());
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    resp
}

async fn execute_diagnostic_probe(http: Arc<HttpRuntime>, probe: DiagnosticProbeKind) -> Response {
    let Some(diag) = http.host_diagnostics_port.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "host diagnostics port is unavailable",
        ));
    };
    let http_bg = Arc::clone(&http);
    let res = http
        .blocking
        .run(move || {
            let units = http_bg.managed_units.managed_units();
            let report = diag.run_probe(
                probe,
                &http_bg.store.config_dir,
                &http_bg.store.state_dir,
                &units,
            )?;
            let actor = actor_name(&http_bg);
            // best-effort: record diagnostic probe execution in audit log.
            let _ = http_bg.audit.append(
                &actor,
                "diagnostics_probe",
                report.ok,
                Some(json!({ "probe": probe.as_str() })),
            );
            Ok(report)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/diagnostics/run",
    tag = "operations",
    security(("session" = [])),
    request_body = DiagnosticRunRequest,
    responses(
        (status = 200, body = DiagnosticSuiteReport),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse)
    )
)]
async fn handle_diagnostics_run(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<DiagnosticRunRequest>,
) -> Response {
    execute_diagnostic_probe(Arc::clone(&state.http), req.probe).await
}

#[utoipa::path(
    post,
    path = "/diagnostics/probe",
    tag = "operations",
    security(("session" = [])),
    request_body = DiagnosticRunRequest,
    responses(
        (status = 200, body = DiagnosticSuiteReport),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse)
    )
)]
async fn handle_diagnostics_probe(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<DiagnosticRunRequest>,
) -> Response {
    execute_diagnostic_probe(Arc::clone(&state.http), req.probe).await
}

#[utoipa::path(
    post,
    path = "/diagnostics/actions",
    tag = "operations",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = DiagnosticActionRequest,
    responses(
        (status = 200, body = SafeAdminActionResult),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_diagnostics_actions(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<DiagnosticActionRequest>,
) -> Response {
    let Some(diag) = state.http.host_diagnostics_port.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "host diagnostics port is unavailable",
        ));
    };
    let http = Arc::clone(&state.http);
    let action = req.action;
    let res = state
        .http
        .blocking
        .run(move || {
            let result =
                diag.run_safe_action(action, &http.store.config_dir, &http.store.state_dir)?;
            let actor = actor_name(&http);
            // best-effort: record privileged safe admin action execution in audit log.
            let _ = http.audit.append(
                &actor,
                "diagnostics_action",
                result.ok,
                Some(json!({ "action": action.as_str(), "exit_code": result.exit_code })),
            );
            Ok(result)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/diagnostics/bundle",
    tag = "operations",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    params(("format" = Option<String>, Query, description = "Output format: json (default) or tar")),
    responses(
        (status = 200, body = DiagnosticBundleReport),
        (status = 401, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_diagnostics_bundle(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Query(query): Query<DiagnosticBundleQuery>,
) -> Response {
    let Some(diag) = state.http.host_diagnostics_port.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "host diagnostics port is unavailable",
        ));
    };
    let want_tar = query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("tar"));
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let units = http.managed_units.managed_units();
            let bundle =
                diag.build_bundle(&http.store.config_dir, &http.store.state_dir, &units)?;
            let actor = actor_name(&http);
            // best-effort: record diagnostic bundle export in audit trail.
            let _ = http.audit.append(
                &actor,
                "diagnostics_bundle",
                true,
                Some(json!({ "format": if want_tar { "tar" } else { "json" } })),
            );
            if want_tar {
                let tar_bytes = diag.build_bundle_tar(&bundle)?;
                Ok((bundle, Some(tar_bytes)))
            } else {
                Ok((bundle, None))
            }
        })
        .await;
    match res {
        Ok((_bundle, Some(tar_bytes))) => {
            let mut resp = (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/x-tar"),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static(
                            "attachment; filename=\"nodectl-diagnostics-bundle.tar\"",
                        ),
                    ),
                ],
                tar_bytes,
            )
                .into_response();
            security_headers(resp.headers_mut());
            resp
        }
        Ok((bundle, None)) => json_ok(bundle),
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
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = OperationsRequest,
    responses(
        (status = 200, body = TaskResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse)
    )
)]
async fn handle_operations_post(
    _auth: StepUpWrite,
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
        let actor = actor_name(&http);
        match outcome {
            Ok(val) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&job_id, "execute", JobStepStatus::Done, None);
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Ok(val));
                // best-effort: append-only audit trail.
                let _ = http.audit.append(&actor, "operation", true, None);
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
                let _ = http.audit.append(&actor, "operation", false, None);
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

fn parse_exec_flag(exec_line: &str, flag: &str) -> Option<String> {
    let tokens: Vec<&str> = exec_line.split_whitespace().collect();
    tokens
        .windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].to_owned())
}

fn run_self_update_pipeline(
    http: &Arc<HttpRuntime>,
    domain: &AdminShellDomain,
    job_id: &str,
    requested_target: Option<String>,
    force_downgrade_confirmed: bool,
) -> Result<serde_json::Value, DomainError> {
    let Some(updater) = &http.self_updater else {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "self-updater port is not configured on this host",
        ));
    };

    let target_tag = match requested_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if raw.starts_with('v') {
                raw.to_owned()
            } else {
                format!("v{raw}")
            }
        }
        None => {
            let check = updater.check_update(true)?;
            if !check.update_available {
                return Err(DomainError::validation(format!(
                    "already running latest version v{}",
                    check.current_version
                )));
            }
            check.latest_tag
        }
    };

    let current_ver = parse_semver_u32(env!("CARGO_PKG_VERSION")).unwrap_or((0, 0, 0));
    let target_ver = parse_semver_u32(&target_tag).ok_or_else(|| {
        DomainError::validation("release tag must be an exact stable semver (`vX.Y.Z`)")
    })?;
    let is_downgrade = target_ver < current_ver;
    if is_downgrade {
        let (floor, owner, reason) = domain.effective_downgrade_floor(&http.store.state_dir)?;
        if target_ver < floor && !force_downgrade_confirmed {
            let err = DomainError::new(
                ErrorCode::PolicyViolation,
                format!(
                    "target {target_tag} is below downgrade floor v{}.{}.{} ({owner}: {reason}); set force_downgrade_confirmed=true to override",
                    floor.0, floor.1, floor.2
                ),
            );
            // best-effort: persist structured rejection outcome for GET /versions/last-result.
            let _ = persist_self_update_result(
                &http.store.state_dir,
                &SelfUpdateResultDto {
                    outcome: "failed".into(),
                    ok: false,
                    rolled_back: false,
                    doctor_ok: false,
                    from_version: env!("CARGO_PKG_VERSION").into(),
                    to_version: target_tag.trim_start_matches('v').into(),
                    target_tag: target_tag.clone(),
                    finished_at: now_secs(),
                    reason: Some(err.detail.clone()),
                },
            );
            return Err(err);
        }
    }

    let job_ref = job_id.to_owned();
    let http_obs = Arc::clone(http);
    let observer = move |step: &str, status: JobStepStatus, detail: Option<&str>| {
        if let Ok(mut jobs) = http_obs.jobs.lock() {
            // best-effort: progress telemetry update for polling UI.
            let _ = jobs.update_step(&job_ref, step, status, detail.map(str::to_owned));
        }
    };

    let staged = match updater.verify_and_stage_release_with_options(
        &target_tag,
        is_downgrade,
        &http.store.config_dir,
        &http.store.state_dir,
        &observer,
    ) {
        Ok(b) => b,
        Err(err) => {
            // best-effort: persist failed self-update outcome for GET /versions/last-result.
            let _ = persist_self_update_result(
                &http.store.state_dir,
                &SelfUpdateResultDto {
                    outcome: "failed".into(),
                    ok: false,
                    rolled_back: false,
                    doctor_ok: false,
                    from_version: env!("CARGO_PKG_VERSION").into(),
                    to_version: target_tag.trim_start_matches('v').into(),
                    target_tag: target_tag.clone(),
                    finished_at: now_secs(),
                    reason: Some(err.detail.clone()),
                },
            );
            return Err(err);
        }
    };

    observer("stage_and_publish", JobStepStatus::Running, None);
    let static_root = std::path::PathBuf::from(DEFAULT_ADMIN_STATIC_ROOT);
    let switch_path = http.store.state_dir.join("admin/version-switch.json");
    let switch_payload = serde_json::to_vec_pretty(&json!({
        "from_version": env!("CARGO_PKG_VERSION"),
        "to_version": staged.target_version,
        "target_tag": staged.target_tag,
        "started_at": now_secs(),
    }))
    .map_err(|e| DomainError::new(ErrorCode::Internal, "encode version-switch").with_source(e))?;
    atomic_write(&switch_path, &switch_payload)?;

    let swap_res = (|| -> Result<nodectl_contracts::ports::BinarySwapReceipt, DomainError> {
        let receipt = updater.swap_binary_and_record_backup(&staged, &static_root)?;
        let plan = publish_console_from_archive(&staged.archive_path, &static_root, true)?;

        if cfg!(target_os = "linux") {
            let snapshot_dir = http.store.state_dir.join("admin/rollback-snapshots");
            let unit_path = std::path::Path::new("/etc/systemd/system/nodectl-admin.service");
            let existing = std::fs::read_to_string(unit_path).ok();
            let exec_line = existing
                .as_deref()
                .and_then(|raw| {
                    raw.lines()
                        .find(|l| l.trim_start().starts_with("ExecStart="))
                })
                .unwrap_or_default();
            let listen = parse_exec_flag(exec_line, "--listen")
                .unwrap_or_else(|| "127.0.0.1:9080".to_owned());
            let origin_arg =
                parse_exec_flag(exec_line, "--origin").unwrap_or_else(|| "same-host".to_owned());
            let tls_cert = parse_exec_flag(exec_line, "--tls-cert");
            let tls_key = parse_exec_flag(exec_line, "--tls-key");
            let notify_capable =
                parse_semver_u32(&staged.target_version).is_none_or(|v| v >= (0, 24, 0));

            if let Some(prov) = &http.provisioner {
                if let Some(prev_unit) = existing.as_deref() {
                    let _ = std::fs::create_dir_all(&snapshot_dir);
                    atomic_write(
                        &snapshot_dir.join("nodectl-admin.service"),
                        prev_unit.as_bytes(),
                    )?;
                }
                let healed_unit = render_admin_service_unit_for_version(
                    &AdminUnitSpec {
                        nodectl_binary: receipt.installed_binary.display().to_string(),
                        config_dir: http.store.config_dir.display().to_string(),
                        state_dir: http.store.state_dir.display().to_string(),
                        static_dir: plan.asset_prefix.clone(),
                        listen,
                        origin_arg,
                        tls_cert,
                        tls_key,
                    },
                    notify_capable,
                );
                if existing.as_deref() != Some(healed_unit.as_str()) {
                    prov.write_systemd_unit("nodectl-admin.service", &healed_unit)?;
                }

                if let Ok((cfg, _)) = http.store.load_raw_inputs()
                    && cfg.shared_console
                {
                    let shared_path =
                        std::path::Path::new("/etc/nodectl-admin/shared.d/console.conf");
                    if shared_path.is_file() {
                        if let Ok(prev_conf) = std::fs::read(shared_path) {
                            let _ = std::fs::create_dir_all(&snapshot_dir);
                            atomic_write(&snapshot_dir.join("console.conf"), &prev_conf)?;
                        }
                        let shared_conf = render_shared_nginx_conf(
                            &cfg.node.domain,
                            &plan.asset_prefix,
                            &plan.csp_script_hashes,
                        );
                        prov.install_host_file(shared_path, shared_conf.as_bytes(), 0o644)?;
                    }
                }
            }
        }
        Ok(receipt)
    })();

    let receipt = match swap_res {
        Ok(r) => {
            observer(
                "stage_and_publish",
                JobStepStatus::Done,
                Some(&format!(
                    "binary + static /nc/ staged for {}",
                    staged.target_tag
                )),
            );
            r
        }
        Err(err) => {
            observer(
                "stage_and_publish",
                JobStepStatus::Failed,
                Some(&err.detail),
            );
            // best-effort: clear version-switch marker when staging fails before restart.
            let _ = std::fs::remove_file(&switch_path);
            // best-effort: record staging failure for GET /versions/last-result.
            let _ = persist_self_update_result(
                &http.store.state_dir,
                &SelfUpdateResultDto {
                    outcome: "failed".into(),
                    ok: false,
                    rolled_back: false,
                    doctor_ok: false,
                    from_version: env!("CARGO_PKG_VERSION").into(),
                    to_version: staged.target_version.clone(),
                    target_tag: staged.target_tag.clone(),
                    finished_at: now_secs(),
                    reason: Some(err.detail.clone()),
                },
            );
            return Err(err);
        }
    };

    observer("schedule_restart", JobStepStatus::Running, None);
    // best-effort: record in-progress handoff before detached verifier writes terminal result.
    let _ = persist_self_update_result(
        &http.store.state_dir,
        &SelfUpdateResultDto {
            outcome: "in_progress".into(),
            ok: false,
            rolled_back: false,
            doctor_ok: false,
            from_version: env!("CARGO_PKG_VERSION").into(),
            to_version: staged.target_version.clone(),
            target_tag: staged.target_tag.clone(),
            finished_at: now_secs(),
            reason: Some("restart and post-update doctor verification scheduled".into()),
        },
    );
    if let Err(err) = updater.schedule_restart_with_rollback(
        &receipt,
        &http.store.config_dir,
        &http.store.state_dir,
        &staged.stage_dir,
        &static_root,
    ) {
        observer("schedule_restart", JobStepStatus::Failed, Some(&err.detail));
        // best-effort: clear version-switch marker if handoff scheduling failed.
        let _ = std::fs::remove_file(&switch_path);
        // best-effort: record handoff scheduling failure for GET /versions/last-result.
        let _ = persist_self_update_result(
            &http.store.state_dir,
            &SelfUpdateResultDto {
                outcome: "failed".into(),
                ok: false,
                rolled_back: false,
                doctor_ok: false,
                from_version: env!("CARGO_PKG_VERSION").into(),
                to_version: staged.target_version.clone(),
                target_tag: staged.target_tag.clone(),
                finished_at: now_secs(),
                reason: Some(err.detail.clone()),
            },
        );
        return Err(err);
    }
    observer(
        "schedule_restart",
        JobStepStatus::Done,
        Some("restarting nodectl-admin with automatic rollback guard"),
    );

    Ok(json!({
        "from_version": env!("CARGO_PKG_VERSION"),
        "to_version": staged.target_version,
        "target_tag": staged.target_tag,
        "restart_scheduled": true,
    }))
}

#[utoipa::path(
    get,
    path = "/versions/last-result",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = SelfUpdateLastResultResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_versions_last_result(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
) -> Response {
    let state_dir = state.http.store.state_dir.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let path = state_dir.join("admin/self-update-result.json");
            if !path.is_file() {
                return Ok(SelfUpdateLastResultResponse {
                    has_result: false,
                    result: None,
                });
            }
            let bytes = std::fs::read(&path)
                .map_err(|e| DomainError::io("read self-update-result.json", e))?;
            let parsed: SelfUpdateResultDto = serde_json::from_slice(&bytes).map_err(|e| {
                DomainError::new(
                    ErrorCode::ValidationFailed,
                    "corrupt self-update-result.json",
                )
                .with_source(e)
            })?;
            Ok(SelfUpdateLastResultResponse {
                has_result: true,
                result: Some(parsed),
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
    path = "/versions/check",
    tag = "operations",
    security(("session" = [])),
    params(("force" = Option<bool>, Query, description = "Bypass 10-minute release cache")),
    responses((status = 200, body = UpdateCheckResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_versions_check(
    _auth: AuthedRead,
    State(state): State<DomainState<AdminShellDomain>>,
    Query(query): Query<UpdateCheckQuery>,
) -> Response {
    let Some(updater) = state.http.self_updater.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "self-updater port is unavailable",
        ));
    };
    let res = state
        .http
        .blocking
        .run(move || {
            updater
                .check_update(query.force)
                .map(UpdateCheckResponse::from)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/versions/upgrade",
    tag = "operations",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = SelfUpdateRequest,
    responses(
        (status = 200, body = TaskResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse),
        (status = 409, body = ApiErrorResponse)
    )
)]
async fn handle_versions_upgrade(
    _auth: StepUpWrite,
    State(state): State<DomainState<AdminShellDomain>>,
    Json(req): Json<SelfUpdateRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        if jobs
            .recent(50)
            .iter()
            .any(|j| j.kind == "self_update" && j.finished.is_none())
        {
            return error_response(DomainError::new(
                ErrorCode::Busy,
                "a self-update job is already running",
            ));
        }
        match jobs.start_with_steps(
            "self_update",
            &[
                "preflight",
                "ensure_cosign",
                "verify_signature",
                "download_archive",
                "verify_binary",
                "stage_and_publish",
                "schedule_restart",
            ],
        ) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let bg_http = Arc::clone(&http);
    let bg_domain = Arc::clone(&state.domain);
    let bg_job = job_id.clone();
    if let Err(err) = http.blocking.spawn_background(move || {
        let outcome = run_self_update_pipeline(
            &bg_http,
            &bg_domain,
            &bg_job,
            req.target_version,
            req.force_downgrade_confirmed,
        );
        if let Ok(mut jobs) = bg_http.jobs.lock() {
            let actor = actor_name(&bg_http);
            match outcome {
                Ok(val) => {
                    // best-effort: persist terminal job outcome for polling UI.
                    let _ = jobs.finish(&bg_job, Ok(val));
                    // best-effort: append-only audit trail.
                    let _ = bg_http.audit.append(&actor, "self_update", true, None);
                }
                Err(err) => {
                    // best-effort: persist terminal job error for polling UI.
                    let _ = jobs.finish(&bg_job, Err(err));
                    // best-effort: append-only audit trail.
                    let _ = bg_http.audit.append(&actor, "self_update", false, None);
                }
            }
        }
    }) {
        if let Ok(mut jobs) = http.jobs.lock() {
            // best-effort: mark job failed when background pool rejects admission.
            let _ = jobs.finish(&job_id, Err(DomainError::new(err.code, err.detail.clone())));
        }
        return error_response(err);
    }
    json_ok(TaskResponse { job: job_id })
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
        handle_health,
        handle_login,
        handle_logout,
        handle_session,
        handle_unlock,
        handle_lock,
        handle_sessions_get,
        handle_sessions_revoke,
        handle_setup_claim,
        handle_overview,
        handle_overview_telemetry,
        handle_traffic_stats_get,
        handle_traffic_stats_reset,
        handle_panel,
        handle_panel_auth_policy,
        handle_panel_totp_setup,
        handle_panel_totp_enable,
        handle_panel_totp_disable,
        handle_panel_password,
        handle_services,
        handle_service_logs,
        handle_diagnostics_logs,
        handle_diagnostics_logs_stream,
        handle_diagnostics_run,
        handle_diagnostics_probe,
        handle_diagnostics_actions,
        handle_diagnostics_bundle,
        handle_operations_get,
        handle_operations_post,
        handle_job_status,
        handle_audit_get,
        handle_versions_get,
        handle_versions_check,
        handle_versions_last_result,
        handle_versions_upgrade,
        handle_openapi,
        handle_architecture,
    ),
    components(schemas(
        ArchitectureDiagnosticsResponse,
        AuthPolicy,
        SudoMode,
        HealthResponse,
        SessionInfo,
        SessionsListResponse,
        RevokeSessionRequest,
        RevokeSessionResponse,
        TelemetryHistorySample,
        TelemetryHistoryResponse,
        TrafficCounterDto,
        DeviceTrafficCounterDto,
        TrafficStatsResponse,
        TrafficStatsResetRequest,
        TotpSetupResponse,
        TotpEnableRequest,
        TotpEnableResponse,
        TotpDisableResponse,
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
        DiagnosticProbeKind,
        DiagnosticProbeResult,
        DiagnosticSuiteReport,
        DiagnosticLogReport,
        DiagnosticLogEvent,
        DiagnosticBundleReport,
        DiagnosticRunRequest,
        SafeAdminAction,
        SafeAdminActionResult,
        DiagnosticActionRequest,
        OperationsListData,
        OperationsListResponse,
        OperationsRequest,
        JobStatusResponse,
        TaskResponse,
        AuditLogEntry,
        AuditLogsResponse,
        VersionsData,
        VersionsResponse,
        ReleaseSummaryDto,
        UpdateCheckResponse,
        SelfUpdateRequest,
        SelfUpdateResultDto,
        SelfUpdateLastResultResponse,
        GenericPayloadResponse,
    ))
)]
pub struct AdminShellApiDoc;

pub struct AdminShellHttpContributor {
    domain: Arc<AdminShellDomain>,
    sse_limiter: DiagnosticSseLimiter,
}

impl AdminShellHttpContributor {
    pub fn new(domain: Arc<AdminShellDomain>) -> Self {
        Self {
            domain,
            sse_limiter: DiagnosticSseLimiter(Arc::new(Semaphore::new(MAX_DIAGNOSTIC_LOG_STREAMS))),
        }
    }
}

impl DomainHttpContributor for AdminShellHttpContributor {
    fn id(&self) -> &'static str {
        "dom.admin"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && self
                .domain
                .telemetry_started
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let weak_http = Arc::downgrade(&http);
            let hist = Arc::clone(&self.domain.telemetry_history);
            let started_flag = Arc::clone(&self.domain.telemetry_started);
            handle.spawn(async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(TELEMETRY_INTERVAL_SECS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    let Some(http_live) = weak_http.upgrade() else {
                        break;
                    };
                    if http_live.shutdown.is_quiescing() {
                        break;
                    }
                    let hist_bg = Arc::clone(&hist);
                    let http_bg = Arc::clone(&http_live);
                    let _ = http_live
                        .blocking
                        .run(move || {
                            let sample = collect_telemetry_sample(&http_bg);
                            if let Ok(mut guard) = hist_bg.lock() {
                                guard.hydrate_from_store(&http_bg.store.state_dir);
                                guard.push(sample);
                                guard.maybe_flush(&http_bg.store.state_dir);
                            }
                            Ok(())
                        })
                        .await;
                }
                started_flag.store(false, Ordering::SeqCst);
            });
        }

        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && self
                .domain
                .xray_stats_started
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let weak_http = Arc::downgrade(&http);
            let stats_flag = Arc::clone(&self.domain.xray_stats_started);
            handle.spawn(async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(XRAY_STATS_INTERVAL_SECS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let reconciler_tracker =
                    Arc::new(PolicyReconcileTracker::new(XRAY_STATS_INTERVAL_SECS));
                loop {
                    interval.tick().await;
                    let Some(http_live) = weak_http.upgrade() else {
                        break;
                    };
                    if http_live.shutdown.is_quiescing() {
                        break;
                    }
                    let meter = http_live.traffic_meter.clone();
                    let policy_reconciler = http_live.policy_reconciler.clone();
                    if meter.is_none() && policy_reconciler.is_none() {
                        continue;
                    }
                    let tracker = Arc::clone(&reconciler_tracker);
                    let reconciler_for_eval = policy_reconciler.clone();
                    let decision = http_live
                        .blocking
                        .run(move || {
                            if let Some(meter) = meter {
                                // best-effort: background Xray stats poll skips cleanly when Xray API is absent.
                                let _ = meter.collect_once();
                            }
                            let decision = reconciler_for_eval.as_ref().map(|reconciler| {
                                tracker.evaluate_tick(reconciler.as_ref(), now_secs())
                            });
                            Ok(decision)
                        })
                        .await;
                    if let Ok(Some(ReconcileDecision::Dispatch(permit))) = decision
                        && let Some(reconciler) = policy_reconciler
                    {
                        // best-effort: dispatch coalesced Xray re-render + reload onto the isolated
                        // background_jobs bulkhead so it never blocks the 15s stats poller loop.
                        let _ = http_live.blocking.spawn_background(move || {
                            let _ = permit.execute(reconciler.as_ref());
                        });
                    }
                }
                stats_flag.store(false, Ordering::SeqCst);
            });
        }

        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/health", get(handle_health))
            .route("/login", post(handle_login))
            .route("/logout", post(handle_logout))
            .route("/session", get(handle_session))
            .route("/unlock", post(handle_unlock))
            .route("/lock", post(handle_lock))
            .route("/sessions", get(handle_sessions_get))
            .route("/sessions/revoke", post(handle_sessions_revoke))
            .route("/setup/claim", post(handle_setup_claim))
            .route("/overview", get(handle_overview))
            .route("/overview/telemetry", get(handle_overview_telemetry))
            .route("/traffic/stats", get(handle_traffic_stats_get))
            .route("/traffic/stats/reset", post(handle_traffic_stats_reset))
            .route("/panel", get(handle_panel))
            .route("/panel/auth-policy", post(handle_panel_auth_policy))
            .route("/panel/totp/setup", post(handle_panel_totp_setup))
            .route("/panel/totp/enable", post(handle_panel_totp_enable))
            .route("/panel/totp/disable", post(handle_panel_totp_disable))
            .route("/panel/password", post(handle_panel_password))
            .route("/services", get(handle_services))
            .route("/services/{unit}/logs", get(handle_service_logs))
            .route("/diagnostics/logs", get(handle_diagnostics_logs))
            .route(
                "/diagnostics/logs/stream",
                get(handle_diagnostics_logs_stream).layer(Extension(self.sse_limiter.clone())),
            )
            .route("/diagnostics/run", post(handle_diagnostics_run))
            .route("/diagnostics/probe", post(handle_diagnostics_probe))
            .route("/diagnostics/actions", post(handle_diagnostics_actions))
            .route("/diagnostics/bundle", get(handle_diagnostics_bundle))
            .route(
                "/operations",
                get(handle_operations_get).post(handle_operations_post),
            )
            .route("/jobs/{job}", get(handle_job_status))
            .route("/audit", get(handle_audit_get))
            .route("/versions", get(handle_versions_get))
            .route("/versions/check", get(handle_versions_check))
            .route("/versions/last-result", get(handle_versions_last_result))
            .route("/versions/upgrade", post(handle_versions_upgrade))
            .route("/openapi", get(handle_openapi))
            .route("/system/architecture", get(handle_architecture))
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        AdminShellApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_services_includes_proxy_access_when_configured() {
        assert!(should_include_service("nginx", "not-found", false));
        assert!(should_include_service("xray", "not-found", false));
        assert!(should_include_service("nodectl-admin", "not-found", false));
        assert!(should_include_service("usque-warp", "loaded", false));
        assert!(!should_include_service("usque-warp", "not-found", false));
        assert!(!should_include_service(
            "nodectl-proxy-access",
            "not-found",
            false
        ));
        assert!(should_include_service(
            "nodectl-proxy-access",
            "not-found",
            true
        ));
        assert!(should_include_service(
            "nodectl-proxy-access",
            "loaded",
            false
        ));
    }
}
