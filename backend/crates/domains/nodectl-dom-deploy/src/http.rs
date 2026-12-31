use crate::{
    DeployDomain,
    dto::{
        BackupCreateRequest, BackupCreateResponse, BackupRestoreRequest, BackupSnapshotItem,
        BackupsListResponse, ConfigPresetDefaultsRequest, ConfigPresetDefaultsResponse,
        CredentialsRotateResponse,
    },
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, header},
    response::Response,
    routing::{get, post},
};
use nodectl_contracts::{
    Config, FieldDiff, JobStepStatus, Secrets, ValidatedConfig,
    api_dto::{
        ApiErrorResponse, BackupPreviewRequest, ConfigApplyRequest, ConfigCheckRequest,
        ConfigPreviewRequest, ConfigPreviewResponse, ConfigResponse, ConfigRevisionItem,
        ConfigRevisionsResponse, ConfigRollbackRequest, CredentialsInventoryItem,
        CredentialsInventoryResponse, CredentialsRequest, DnsProvisionRequest, DnsStatusData,
        DnsStatusResponse, DnsUpdateData, DnsUpdateRequest, DnsUpdateResponse, DnsVerifyRequest,
        DnsVerifyResponse, GenericPayloadResponse, NetworkData, NetworkPortsData, NetworkResponse,
        NodeInboundSummary, NodesData, NodesResponse, PresetsResponse, SetupInitRequest,
        SetupInitResponse, SetupStatusResponse, TaskResponse, XraySnapshotResponse,
    },
    build_config_catalog,
    catalogue::{
        BuiltinInboundKind, Listener, Protocol, adapt_legacy_v1_to_catalogue,
        builtin_slot_for_uuid, inbound_capabilities, seed_inbound_uuid,
    },
    edge::{EdgeCertRef, adapt_legacy_v1_to_edge},
    evaluate_mutation,
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, StagedPlan,
    StepUpWrite,
    auth::{has_admin_account, now_secs, set_admin_account, validate_password, validate_username},
    build_session_cookie, error_response,
    extractors::{attach_cookie, extract_session_id, verify_origin},
    json_ok,
};
use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, private_dir},
};
use nodectl_sys_store::BackupStore;
use nodectl_tx::{ApplyHooks, ReferenceClient, Transaction};
use serde_json::json;
use std::{path::PathBuf, sync::Arc};
use utoipa::OpenApi;
use uuid::Uuid;

/// RAII guard guaranteeing a started job in `JobRunner` is always finalized on drop,
/// preventing `JobRunner::is_busy()` leaks if `spawn_background` rejects admission or
/// the background task panics before finishing.
struct JobSlotGuard {
    http: Arc<HttpRuntime>,
    job_id: String,
    audit_action: &'static str,
    disarmed: bool,
}

impl JobSlotGuard {
    fn new(http: Arc<HttpRuntime>, job_id: String, audit_action: &'static str) -> Self {
        Self {
            http,
            job_id,
            audit_action,
            disarmed: false,
        }
    }

    fn finish(mut self, outcome: Result<serde_json::Value, DomainError>) {
        let ok = outcome.is_ok();
        if let Ok(mut jobs) = self.http.jobs.lock() {
            // best-effort: persist terminal job outcome for polling UI.
            let _ = jobs.finish(&self.job_id, outcome);
        }
        // best-effort: append-only audit trail after background job completion.
        let _ = self.http.audit.append("admin", self.audit_action, ok, None);
        self.disarmed = true;
    }
}

impl Drop for JobSlotGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(mut jobs) = self.http.jobs.lock() {
            // best-effort: release busy slot when spawn_background fails or task panics.
            let _ = jobs.finish(
                &self.job_id,
                Err(DomainError::new(
                    ErrorCode::Internal,
                    "background job terminated before completion",
                )),
            );
        }
        // best-effort: record abnormal job termination in audit trail.
        let _ = self
            .http
            .audit
            .append("admin", self.audit_action, false, None);
    }
}

fn default_reference_client() -> ReferenceClient {
    ReferenceClient {
        binary: PathBuf::from("nodectl"),
        sha256: "0".repeat(64),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        probe_url: "local".into(),
    }
}

fn build_apply_hooks(http: &HttpRuntime, cfg: &nodectl_contracts::Config) -> ApplyHooks {
    let shared_nginx_conf = cfg.shared_console.then(|| {
        let static_root = http.static_dir.clone().unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}/current",
                nodectl_http::DEFAULT_ADMIN_STATIC_ROOT
            ))
        });
        let hashes = nodectl_http::compute_static_dir_csp_hashes(&static_root);
        nodectl_http::render_shared_nginx_conf(
            &cfg.node.domain,
            &static_root.display().to_string(),
            &hashes,
        )
    });
    ApplyHooks {
        lifecycle: http.lifecycle_contributors.clone(),
        health: http.health_contributors.clone(),
        adapters: http.runtime_adapters.clone(),
        provisioner: http.provisioner.clone(),
        systemd: http.systemd.clone(),
        shared_nginx_conf,
        execute_host_units: cfg!(target_os = "linux") && !http.development,
    }
}

#[utoipa::path(
    get,
    path = "/presets",
    tag = "config",
    security(("session" = [])),
    responses((status = 200, body = PresetsResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_presets(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    json_ok(PresetsResponse {
        default_preset: state.http.default_preset.clone(),
        presets: state.http.presets.clone(),
    })
}

#[utoipa::path(
    get,
    path = "/setup/status",
    tag = "setup",
    responses((status = 200, body = SetupStatusResponse))
)]
async fn handle_setup_status(
    State(state): State<DomainState<DeployDomain>>,
    headers: HeaderMap,
) -> Response {
    let http = Arc::clone(&state.http);
    let domain = Arc::clone(&state.domain);
    let authenticated = extract_session_id(&headers, http.development).is_some_and(|sid| {
        http.auth
            .lock()
            .ok()
            .is_some_and(|mut a| a.validate_session(&http.store, &sid, None).is_ok())
    });

    let res = http
        .blocking
        .run(move || {
            use nodectl_contracts::ports::SetupPort;
            let mut status = domain.setup_status()?;
            if status.configured && !authenticated {
                status.current_domain = None;
                status.current_release = None;
                status.detected_ipv4.clear();
                status.detected_ipv6.clear();
            }
            Ok(status)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/setup/initialize",
    tag = "setup",
    security(("session" = []), ("csrf" = [])),
    request_body = SetupInitRequest,
    responses((status = 200, body = SetupInitResponse), (status = 400, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_setup_initialize(
    State(state): State<DomainState<DeployDomain>>,
    headers: HeaderMap,
    Json(req): Json<SetupInitRequest>,
) -> Response {
    let Some(_in_flight) = state.http.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };
    if let Err(err) = verify_origin(&state.http, &headers) {
        return error_response(err);
    }
    let http = Arc::clone(&state.http);
    let domain = Arc::clone(&state.domain);

    let already_configured = http
        .blocking
        .run({
            let p = http.store.config_dir.join("node.toml");
            move || Ok(p.is_file())
        })
        .await
        .unwrap_or(false);
    if already_configured {
        return error_response(DomainError::new(
            ErrorCode::Conflict,
            "node is already configured",
        ));
    }

    let session_authenticated = extract_session_id(&headers, http.development).is_some_and(|sid| {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        http.auth
            .lock()
            .ok()
            .is_some_and(|mut a| a.validate_session(&http.store, &sid, Some(csrf)).is_ok())
    });

    let has_acct = http
        .blocking
        .run({
            let st = http.store.clone();
            move || Ok(has_admin_account(&st))
        })
        .await
        .unwrap_or(false);
    if !session_authenticated && has_acct {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "administrator login required",
        ));
    }

    if !req.execute {
        let res = http
            .blocking
            .run(move || {
                use nodectl_contracts::ports::SetupPort;
                domain.initialize_minimal(&req)
            })
            .await;
        return match res {
            Ok(payload) => json_ok(payload),
            Err(err) => error_response(err),
        };
    }

    let account_creds = match (
        req.admin_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        req.admin_password.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => {
            if let Err(err) = validate_username(u).and_then(|_| validate_password(p)) {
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

    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        match jobs.start_with_steps(
            "setup_initialize",
            &[
                "config",
                "dependencies",
                "dns_tls",
                "render_verify",
                "cutover",
            ],
        ) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();

    let http_bg = Arc::clone(&http);
    let jid_bg = job_id.clone();
    let res =
        http.blocking
            .run(move || {
                use nodectl_contracts::ports::SetupPort;
                let observer = |step: &str, status: JobStepStatus, detail: Option<&str>| {
                    if let Ok(mut jobs) = http_bg.jobs.lock() {
                        // best-effort: progress telemetry update for polling UI.
                        let _ = jobs.update_step(&jid_bg, step, status, detail.map(str::to_owned));
                    }
                };
                let mut setup_res = domain.execute_setup_stepwise(&req, &observer)?;
                setup_res.job_id = Some(jid_bg.clone());
                let mut set_cookie_header: Option<String> = None;
                if let Some((u, p)) = account_creds {
                    set_admin_account(&http_bg.store, &u, &p)?;
                    let session_res = {
                        let mut auth = http_bg.auth.lock().map_err(|_| {
                            DomainError::new(ErrorCode::Internal, "auth lock poisoned")
                        })?;
                        auth.create_session_after_setup(&http_bg.store)
                    };
                    if let Ok((sid, csrf)) = session_res {
                        setup_res.csrf = Some(csrf);
                        set_cookie_header = Some(build_session_cookie(&sid, http_bg.development));
                    }
                }
                if let Ok(mut jobs) = http_bg.jobs.lock() {
                    // best-effort: persist terminal job outcome for polling UI.
                    let _ = jobs.finish(
                        &jid_bg,
                        Ok(json!({
                            "release_id": setup_res.release_id,
                            "domain": setup_res.config.node.domain,
                            "console_url": setup_res.console_url,
                            "cutover_required": setup_res.cutover_required,
                        })),
                    );
                }
                // best-effort: append-only audit trail after setup commit.
                let _ = http_bg
                    .audit
                    .append("admin", "setup_initialize", true, None);
                Ok((setup_res, set_cookie_header))
            })
            .await;

    match res {
        Ok((payload, cookie)) => {
            let mut resp = json_ok(payload);
            if let Some(c) = cookie {
                attach_cookie(&mut resp, &c);
            }
            resp
        }
        Err(err) => {
            if let Ok(mut jobs) = http.jobs.lock() {
                // best-effort: persist terminal job error for polling UI.
                let _ = jobs.finish(&job_id, Err(DomainError::new(err.code, err.detail.clone())));
            }
            // best-effort: append-only audit trail.
            let _ = http.audit.append("admin", "setup_initialize", false, None);
            error_response(err)
        }
    }
}

#[utoipa::path(
    get,
    path = "/config",
    tag = "config",
    security(("session" = [])),
    responses((status = 200, body = ConfigResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_config_get(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (config, _) = http.store.load_raw_inputs()?;
            let revision = http.store.fingerprint()?;
            let preset = config
                .preset
                .clone()
                .unwrap_or_else(|| http.default_preset.clone());
            let policy = config.effective_policy();
            let catalog = build_config_catalog(&policy);
            Ok(ConfigResponse {
                revision,
                preset,
                policy,
                config,
                capabilities: inbound_capabilities(),
                catalog,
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
    path = "/config/preview",
    tag = "config",
    security(("session" = []), ("csrf" = [])),
    request_body = ConfigPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 400, body = ApiErrorResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_config_preview(
    auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<ConfigPreviewRequest>,
) -> Response {
    let unlocked = match auth.verify_step_up(&state.http, req.unlock.as_deref()) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (old_cfg, secrets) = http.store.load_raw_inputs()?;
            // Always evaluate mutation policy against persisted baseline `old_cfg`, NEVER caller-supplied `req.config`.
            let policy = old_cfg.effective_policy();
            let changes = evaluate_mutation(&old_cfg, &req.config, &policy, unlocked)?;
            nodectl_contracts::config::validate_preview(&req.config, &secrets)?;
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
            let revision = http.store.fingerprint()?;
            let plan_id = Uuid::new_v4().simple().to_string();
            http.plans
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "plans lock poisoned"))?
                .insert(StagedPlan {
                    id: plan_id.clone(),
                    created: 0,
                    revision: revision.clone(),
                    config: req.config,
                    secrets,
                    changes: changes.clone(),
                    checked_release: None,
                });
            Ok(ConfigPreviewResponse {
                plan: plan_id,
                revision,
                changes,
                diff,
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
    path = "/config/check",
    tag = "config",
    security(("session" = []), ("csrf" = [])),
    request_body = ConfigCheckRequest,
    responses((status = 200, body = TaskResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_config_check(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<ConfigCheckRequest>,
) -> Response {
    run_check_plan(&state.http, req.plan).await
}

#[utoipa::path(
    post,
    path = "/config/deploy-preview",
    tag = "config",
    security(("session" = []), ("csrf" = [])),
    request_body = ConfigCheckRequest,
    responses((status = 200, body = TaskResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_config_deploy_preview(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<ConfigCheckRequest>,
) -> Response {
    run_check_plan(&state.http, req.plan).await
}

async fn run_check_plan(http: &Arc<HttpRuntime>, plan_id: String) -> Response {
    let plan = {
        let Ok(mut plans) = http.plans.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "plans lock poisoned"));
        };
        match plans.get(&plan_id) {
            Ok(p) => p.clone(),
            Err(err) => return error_response(err),
        }
    };
    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        match jobs.start_with_steps("config_check", &["validate", "render", "preflight"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let http_bg = Arc::clone(http);
    let jid_bg = job_id.clone();
    let pid_bg = plan_id.clone();

    let res = http
        .blocking
        .run(move || {
            let validated = ValidatedConfig::try_new(plan.config, plan.secrets)?;
            let files = nodectl_render::render_files(
                &validated,
                &http_bg.render_contributors,
                nodectl_render::TEMPLATE_VERSION,
            )?;
            let rel_id = http_bg.store.commit_rendered_release(
                &validated,
                nodectl_render::TEMPLATE_VERSION,
                env!("CARGO_PKG_VERSION"),
                files,
            )?;
            let prev_id = http_bg.store.pointer_raw("current").ok().flatten();
            let _checked = Transaction::prepare(rel_id.clone(), prev_id, validated)
                .preflight_and_check_with_adapters(
                    &http_bg.store,
                    default_reference_client(),
                    &http_bg.lifecycle_contributors,
                    &http_bg.runtime_adapters,
                    http_bg.provisioner.as_deref(),
                )?;
            Ok(rel_id)
        })
        .await;

    if let Ok(mut jobs) = http.jobs.lock() {
        match res {
            Ok(rel_id) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&jid_bg, "validate", JobStepStatus::Done, None);
                // best-effort: progress telemetry update for polling UI.
                let _ =
                    jobs.update_step(&jid_bg, "render", JobStepStatus::Done, Some(rel_id.clone()));
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&jid_bg, "preflight", JobStepStatus::Done, None);
                if let Ok(mut plans) = http.plans.lock()
                    && let Ok(p) = plans.get_mut(&pid_bg)
                {
                    p.checked_release = Some(rel_id.clone());
                }
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&jid_bg, Ok(json!({ "release": rel_id })));
            }
            Err(err) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(
                    &jid_bg,
                    "preflight",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&jid_bg, Err(err));
            }
        }
    }
    json_ok(TaskResponse { job: job_id })
}

#[utoipa::path(
    post,
    path = "/config/apply",
    tag = "config",
    security(("session" = []), ("csrf" = [])),
    request_body = ConfigApplyRequest,
    responses((status = 200, body = TaskResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_config_apply(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<ConfigApplyRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let plan = {
        let Ok(mut plans) = http.plans.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "plans lock poisoned"));
        };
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
    match spawn_config_apply_job(http, Arc::clone(&state.domain), plan) {
        Ok(job_id) => json_ok(TaskResponse { job: job_id }),
        Err(err) => error_response(err),
    }
}

fn spawn_config_apply_job(
    http: Arc<HttpRuntime>,
    domain_bg: Arc<DeployDomain>,
    plan: StagedPlan,
) -> Result<String, DomainError> {
    let job = {
        let mut jobs = http
            .jobs
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::Internal, "jobs lock poisoned"))?;
        jobs.start_with_steps(
            "config_apply",
            &[
                "lock_verify",
                "backup_render",
                "transaction_apply",
                "commit",
            ],
        )?
    };
    let job_id = job.id.clone();
    let http_bg = Arc::clone(&http);
    let jid_bg = job_id.clone();
    let job_guard = JobSlotGuard::new(Arc::clone(&http), job_id.clone(), "config_apply");

    http.blocking.spawn_background(move || {
        let _guard = job_guard;
        let mark_step = |step: &str, status: JobStepStatus, detail: Option<String>| {
            if let Ok(mut jobs) = http_bg.jobs.lock() {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&jid_bg, step, status, detail);
            }
        };

        let outcome: Result<serde_json::Value, DomainError> = (|| {
            mark_step("lock_verify", JobStepStatus::Running, None);
            let _lock = http_bg.store.lock()?;
            if let Ok(current_rev) = http_bg.store.fingerprint()
                && !plan.revision.is_empty()
                && current_rev != plan.revision
            {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "configuration changed since preview; re-preview before applying",
                ));
            }
            let mut secrets = plan.secrets;
            if plan.config.encrypted() && secrets.vless.is_none() {
                domain_bg.ensure_vless_keys_if_needed(&plan.config, &mut secrets)?;
            }
            let validated = ValidatedConfig::try_new(plan.config, secrets)?;
            mark_step("lock_verify", JobStepStatus::Done, None);

            mark_step("backup_render", JobStepStatus::Running, None);
            let files = nodectl_render::render_files(
                &validated,
                &http_bg.render_contributors,
                nodectl_render::TEMPLATE_VERSION,
            )?;
            let rel_id = http_bg.store.commit_rendered_release(
                &validated,
                nodectl_render::TEMPLATE_VERSION,
                env!("CARGO_PKG_VERSION"),
                files,
            )?;
            mark_step("backup_render", JobStepStatus::Done, Some(rel_id.clone()));

            mark_step("transaction_apply", JobStepStatus::Running, None);
            let prev_id = http_bg.store.pointer_raw("current").ok().flatten();
            let hooks = build_apply_hooks(&http_bg, validated.config());

            // Real typestate Transaction: Prepared -> Checked -> Applied -> Committed with RAII RollbackLedger!
            let checked = Transaction::prepare(rel_id.clone(), prev_id, validated)
                .preflight_and_check_with_adapters(
                    &http_bg.store,
                    default_reference_client(),
                    &hooks.lifecycle,
                    &hooks.adapters,
                    hooks.provisioner.as_deref(),
                )?;
            let applied = checked.apply_full(&http_bg.store, None, &hooks, "config_apply")?;
            mark_step("transaction_apply", JobStepStatus::Done, None);

            mark_step("commit", JobStepStatus::Running, None);
            let committed = applied.commit(&http_bg.store)?;
            mark_step("commit", JobStepStatus::Done, None);
            Ok(json!({
                "release": committed.release_id(),
                "backup_id": committed.backup_id(),
                "activated_units": committed.activated_units(),
                "checks": committed.checks(),
            }))
        })();

        if let Err(ref err) = outcome {
            mark_step(
                "transaction_apply",
                JobStepStatus::Failed,
                Some(err.detail.clone()),
            );
        }
        _guard.finish(outcome);
    })?;
    Ok(job_id)
}

#[utoipa::path(
    post,
    path = "/config/preset-defaults",
    tag = "config",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = ConfigPresetDefaultsRequest,
    responses(
        (status = 200, body = ConfigPresetDefaultsResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse),
        (status = 404, body = ApiErrorResponse),
        (status = 409, body = ApiErrorResponse)
    )
)]
async fn handle_config_preset_defaults(
    _auth: StepUpWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<ConfigPresetDefaultsRequest>,
) -> Response {
    execute_preset_defaults(state, req).await
}

async fn execute_preset_defaults(
    state: DomainState<DeployDomain>,
    req: ConfigPresetDefaultsRequest,
) -> Response {
    let preset_id = req.preset.trim().to_owned();
    if preset_id.is_empty() {
        return error_response(DomainError::validation("preset id must not be empty"));
    }
    if req.apply && req.confirm.as_deref() != Some(preset_id.as_str()) {
        return error_response(DomainError::validation(
            "apply confirmation must match target preset id",
        ));
    }

    let http = Arc::clone(&state.http);
    let domain = Arc::clone(&state.domain);
    let preset_for_stage = preset_id.clone();
    let apply = req.apply;
    let expected_revision = req
        .expected_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let staged_res = state
        .http
        .blocking
        .run(move || {
            let revision = http.store.fingerprint()?;
            if apply
                && let Some(expected) = expected_revision.as_deref()
                && expected != revision
            {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "configuration changed since preview; re-preview before applying",
                ));
            }
            let (old_cfg, secrets) = http.store.load_raw_inputs()?;
            let merged = domain.merge_preset_defaults(&old_cfg, &preset_for_stage)?;
            let policy = old_cfg.effective_policy();
            let changes = evaluate_mutation(&old_cfg, &merged, &policy, true)?;
            nodectl_contracts::config::validate_preview(&merged, &secrets)?;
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
            let plan_id = Uuid::new_v4().simple().to_string();
            let staged = StagedPlan {
                id: plan_id.clone(),
                created: 0,
                revision: revision.clone(),
                config: merged,
                secrets,
                changes: changes.clone(),
                checked_release: None,
            };
            http.plans
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "plans lock poisoned"))?
                .insert(staged.clone());
            Ok((staged, diff))
        })
        .await;

    let (staged, diff) = match staged_res {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };

    let job = if req.apply {
        match spawn_config_apply_job(
            Arc::clone(&state.http),
            Arc::clone(&state.domain),
            staged.clone(),
        ) {
            Ok(job_id) => Some(job_id),
            Err(err) => return error_response(err),
        }
    } else {
        None
    };

    json_ok(ConfigPresetDefaultsResponse {
        preset: preset_id,
        plan: staged.id,
        revision: staged.revision,
        changes: staged.changes,
        diff,
        job,
    })
}

#[utoipa::path(
    get,
    path = "/config/revisions",
    tag = "config",
    security(("session" = [])),
    responses((status = 200, body = ConfigRevisionsResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_config_revisions(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let current = store.pointer_raw("current").ok().flatten();
            let previous = store.pointer_raw("previous").ok().flatten();
            let mut ids = Vec::new();
            let releases_dir = store.state_dir.join("releases");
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
            Ok(ConfigRevisionsResponse { revisions })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/config/rollback",
    tag = "config",
    security(("session" = []), ("csrf" = [])),
    request_body = ConfigRollbackRequest,
    responses((status = 200, body = TaskResponse), (status = 400, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_config_rollback(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<ConfigRollbackRequest>,
) -> Response {
    if req.release.trim().is_empty() || req.confirm != req.release {
        return error_response(DomainError::validation(
            "rollback confirmation must match target release id",
        ));
    }
    let http = Arc::clone(&state.http);
    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        match jobs.start_with_steps("config_rollback", &["verify_target", "transaction_apply"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let http_bg = Arc::clone(&http);
    let target_release = req.release.clone();

    let outcome = http
        .blocking
        .run(move || {
            let _lock = http_bg.store.lock()?;
            let rel_dir = http_bg.store.release_path(&target_release)?;
            if !rel_dir.is_dir() {
                return Err(DomainError::new(
                    ErrorCode::NotFound,
                    format!("release `{target_release}` not found"),
                ));
            }
            let prev = http_bg.store.pointer_raw("current").ok().flatten();
            let (_, cfg, secrets) = http_bg.store.read_manifest(&target_release)?;
            let validated = ValidatedConfig::try_new(cfg, secrets)?;
            let hooks = build_apply_hooks(&http_bg, validated.config());
            let checked = Transaction::prepare(target_release.clone(), prev, validated)
                .preflight_and_check_with_adapters(
                    &http_bg.store,
                    default_reference_client(),
                    &hooks.lifecycle,
                    &hooks.adapters,
                    hooks.provisioner.as_deref(),
                )?;
            let applied = checked.apply_full(&http_bg.store, None, &hooks, "config_rollback")?;
            let committed = applied.commit(&http_bg.store)?;
            Ok(json!({
                "release": committed.release_id(),
                "backup_id": committed.backup_id(),
            }))
        })
        .await;

    if let Ok(mut jobs) = http.jobs.lock() {
        match outcome {
            Ok(val) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&job_id, "verify_target", JobStepStatus::Done, None);
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&job_id, "transaction_apply", JobStepStatus::Done, None);
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Ok(val));
                // best-effort: append-only audit trail.
                let _ = http.audit.append(
                    "admin",
                    "config_rollback",
                    true,
                    Some(json!({ "release": req.release })),
                );
            }
            Err(err) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(
                    &job_id,
                    "transaction_apply",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Err(err));
                // best-effort: append-only audit trail.
                let _ = http.audit.append(
                    "admin",
                    "config_rollback",
                    false,
                    Some(json!({ "release": req.release })),
                );
            }
        }
    }
    json_ok(TaskResponse { job: job_id })
}

#[utoipa::path(
    get,
    path = "/backups",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = BackupsListResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_backups_list(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let backups = BackupStore::new(store.state_dir.join("admin"));
            let snapshots = backups
                .list()?
                .into_iter()
                .map(|(id, created, reason)| BackupSnapshotItem {
                    id,
                    created,
                    reason,
                })
                .collect();
            Ok(BackupsListResponse {
                snapshots,
                current_release: store.pointer_raw("current").ok().flatten(),
                previous_release: store.pointer_raw("previous").ok().flatten(),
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
    path = "/backups",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = BackupCreateRequest,
    responses((status = 200, body = BackupCreateResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_backups_create(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<BackupCreateRequest>,
) -> Response {
    let store = state.http.store.clone();
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let node_toml = std::fs::read_to_string(store.config_dir.join("node.toml"))
                .map_err(|e| DomainError::io("read node.toml for backup", e))?;
            let secrets_json = std::fs::read_to_string(store.config_dir.join("secrets.json"))
                .map_err(|e| DomainError::io("read secrets.json for backup", e))?;
            let reason = req
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("manual");
            let snap = BackupStore::new(store.state_dir.join("admin")).create(
                reason,
                node_toml,
                secrets_json,
            )?;
            // best-effort: snapshot already atomically written to BackupStore.
            let _ = audit.append(
                "admin",
                "backup_create",
                true,
                Some(json!({ "id": snap.id })),
            );
            Ok(BackupCreateResponse {
                snapshot: BackupSnapshotItem {
                    id: snap.id,
                    created: snap.created,
                    reason: snap.reason,
                },
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

fn protocol_slug(protocol: Protocol) -> String {
    serde_json::to_value(protocol)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{protocol:?}").to_ascii_lowercase())
}

fn rotate_credentials_in_secrets(secrets: &mut Secrets, fields: &[String]) -> Vec<String> {
    let mut rotated = Vec::new();
    for field in fields {
        if rotated.iter().any(|r| r == field) {
            continue;
        }
        match field.as_str() {
            "xhttp_uuid" => {
                let v = Uuid::new_v4().to_string();
                secrets.xhttp_uuid = v.clone();
                secrets
                    .inbounds
                    .entry(seed_inbound_uuid("xhttp"))
                    .or_default()
                    .client_uuid = Some(v);
                rotated.push("xhttp_uuid".to_owned());
            }
            "ws_uuid" => {
                let v = Uuid::new_v4().to_string();
                secrets.ws_uuid = v.clone();
                secrets
                    .inbounds
                    .entry(seed_inbound_uuid("ws"))
                    .or_default()
                    .client_uuid = Some(v);
                rotated.push("ws_uuid".to_owned());
            }
            "reality_uuid" => {
                let v = Uuid::new_v4().to_string();
                secrets.reality_uuid = v.clone();
                secrets
                    .inbounds
                    .entry(seed_inbound_uuid("reality"))
                    .or_default()
                    .client_uuid = Some(v);
                rotated.push("reality_uuid".to_owned());
            }
            "reality_short_id" => {
                let v = Uuid::new_v4().simple().to_string()[..16].to_owned();
                secrets.reality_short_id = v.clone();
                secrets
                    .inbounds
                    .entry(seed_inbound_uuid("reality"))
                    .or_default()
                    .reality_short_id = Some(v);
                rotated.push("reality_short_id".to_owned());
            }
            _ => {}
        }
    }
    rotated
}

fn build_nodes_inbounds(c: &Config) -> Vec<NodeInboundSummary> {
    let catalogue = adapt_legacy_v1_to_catalogue(c);
    catalogue
        .inbounds
        .iter()
        .filter(|(_, ib)| ib.enabled)
        .map(|(id, ib)| {
            let tag = ib
                .tag
                .clone()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| {
                    if !ib.remark.trim().is_empty() {
                        ib.remark.clone()
                    } else {
                        id.to_string()
                    }
                });
            let shared_https = ib.listener == Some(Listener::SharedHttps)
                || ib
                    .checked_stack()
                    .is_some_and(|s| s.listener == Listener::SharedHttps);
            let port = if ib.port == 0 && shared_https {
                c.ports.https
            } else {
                ib.port
            };
            let weight = match builtin_slot_for_uuid(*id) {
                Some(BuiltinInboundKind::Xhttp) => c.clients.xhttp_weight,
                Some(BuiltinInboundKind::Ws) => c.clients.ws_weight,
                Some(BuiltinInboundKind::Reality) => c.clients.reality_weight,
                None => 1,
            };
            NodeInboundSummary {
                tag,
                protocol: protocol_slug(ib.protocol),
                port,
                weight,
            }
        })
        .collect()
}

fn collect_dns_san_domains(
    cfg: Option<&Config>,
    primary_override: Option<&str>,
    reality_override: Option<&str>,
) -> Vec<String> {
    let mut domains = Vec::new();
    let mut push_host = |raw: &str| {
        let host = raw.trim().to_ascii_lowercase();
        if !host.is_empty() && host != "_" && !domains.iter().any(|existing| existing == &host) {
            domains.push(host);
        }
    };

    if let Some(d) = primary_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.map(|c| c.node.domain.as_str()))
    {
        push_host(d);
    }
    if let Some(r) = reality_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.map(|c| c.node.reality_domain.as_str()))
    {
        push_host(r);
    }

    if let Some(c) = cfg {
        for alias in &c.node.aliases {
            push_host(alias);
        }
        let edge = adapt_legacy_v1_to_edge(c);
        for site in &edge.sites {
            if site.enabled && site.certificate_ref == EdgeCertRef::Domain {
                for host in &site.hostnames {
                    push_host(host);
                }
            }
        }
    }

    domains
}

fn collect_fallback_value_diffs(
    before: &serde_json::Value,
    after: &serde_json::Value,
    prefix: &str,
    out: &mut Vec<FieldDiff>,
) {
    if before == after {
        return;
    }
    if let (Some(a), Some(b)) = (before.as_object(), after.as_object()) {
        let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let path = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            let va = a.get(key).unwrap_or(&serde_json::Value::Null);
            let vb = b.get(key).unwrap_or(&serde_json::Value::Null);
            collect_fallback_value_diffs(va, vb, &path, out);
        }
        return;
    }
    out.push(FieldDiff {
        field: prefix.to_owned(),
        before: before.clone(),
        after: after.clone(),
        protected: true,
    });
}

fn render_unified_diff(old_label: &str, new_label: &str, old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let n = old_lines.len();
    let m = new_lines.len();

    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_lines[i] == new_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    #[derive(Clone, Copy)]
    enum Edit<'a> {
        Equal(&'a str),
        Remove(&'a str),
        Add(&'a str),
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push(Edit::Equal(old_lines[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(Edit::Remove(old_lines[i]));
            i += 1;
        } else {
            ops.push(Edit::Add(new_lines[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(Edit::Remove(old_lines[i]));
        i += 1;
    }
    while j < m {
        ops.push(Edit::Add(new_lines[j]));
        j += 1;
    }

    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, Edit::Equal(_))).then_some(idx))
        .collect();
    if changed_indices.is_empty() {
        return String::new();
    }

    const CONTEXT: usize = 3;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed_indices {
        let start = idx.saturating_sub(CONTEXT);
        let end = (idx + CONTEXT + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    for (start, end) in ranges {
        let mut old_start = 1usize;
        let mut new_start = 1usize;
        for op in &ops[..start] {
            match op {
                Edit::Equal(_) => {
                    old_start += 1;
                    new_start += 1;
                }
                Edit::Remove(_) => old_start += 1,
                Edit::Add(_) => new_start += 1,
            }
        }
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[start..end] {
            match op {
                Edit::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                Edit::Remove(_) => old_count += 1,
                Edit::Add(_) => new_count += 1,
            }
        }
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            match op {
                Edit::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                Edit::Remove(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                Edit::Add(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

fn compute_backup_preview_diff(
    snapshot_id: &str,
    current_cfg: &Config,
    target_toml: &str,
) -> Result<(Vec<FieldDiff>, String), DomainError> {
    let target_cfg: Config = toml::from_str(target_toml)
        .map_err(|e| DomainError::validation("corrupt backup node.toml").with_source(e))?;
    let policy = current_cfg.effective_policy();
    let changes = match evaluate_mutation(current_cfg, &target_cfg, &policy, true) {
        Ok(diffs) => diffs,
        Err(_) => {
            let before = serde_json::to_value(current_cfg).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "serialize current config").with_source(e)
            })?;
            let after = serde_json::to_value(&target_cfg).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "serialize snapshot config").with_source(e)
            })?;
            let mut diffs = Vec::new();
            collect_fallback_value_diffs(&before, &after, "", &mut diffs);
            diffs
        }
    };

    let current_pretty = toml::to_string_pretty(current_cfg).unwrap_or_default();
    let target_pretty =
        toml::to_string_pretty(&target_cfg).unwrap_or_else(|_| target_toml.to_owned());
    let diff = if changes.is_empty() && current_pretty == target_pretty {
        String::new()
    } else {
        render_unified_diff(
            "current/node.toml",
            &format!("snapshot/{snapshot_id}/node.toml"),
            &current_pretty,
            &target_pretty,
        )
    };
    Ok((changes, diff))
}

#[utoipa::path(
    post,
    path = "/backups/preview",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = BackupPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_backups_preview(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<BackupPreviewRequest>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let backups = BackupStore::new(store.state_dir.join("admin"));
            let target_toml = if let Ok(snap) = backups.read(&req.snapshot) {
                snap.node_toml
            } else if let Ok(rel_dir) = store.release_path(&req.snapshot) {
                std::fs::read_to_string(rel_dir.join("source/node.toml"))
                    .map_err(|e| DomainError::io("read release source node.toml", e))?
            } else {
                return Err(DomainError::new(
                    ErrorCode::NotFound,
                    format!("snapshot `{}` not found", req.snapshot),
                ));
            };
            let (current_cfg, _) = store.load_raw_inputs()?;
            let (changes, diff) =
                compute_backup_preview_diff(&req.snapshot, &current_cfg, &target_toml)?;
            let revision = store.fingerprint().unwrap_or_default();
            Ok(ConfigPreviewResponse {
                plan: req.snapshot,
                revision,
                changes,
                diff,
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
    path = "/backups/restore",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = BackupRestoreRequest,
    responses((status = 200, body = TaskResponse), (status = 403, body = ApiErrorResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_backups_restore(
    _auth: StepUpWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<BackupRestoreRequest>,
) -> Response {
    if req.confirm != req.snapshot {
        return error_response(DomainError::validation(
            "restore confirmation must match snapshot id",
        ));
    }
    let http = Arc::clone(&state.http);
    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        match jobs.start_with_steps("backup_restore", &["load_snapshot", "transaction_apply"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();
    let http_bg = Arc::clone(&http);
    let snap_id = req.snapshot.clone();

    let outcome = http
        .blocking
        .run(move || {
            let _lock = http_bg.store.lock()?;
            let snap = BackupStore::new(http_bg.store.state_dir.join("admin")).read(&snap_id)?;
            let cfg: nodectl_contracts::Config = toml::from_str(&snap.node_toml)
                .map_err(|e| DomainError::validation("corrupt backup node.toml").with_source(e))?;
            let secrets: nodectl_contracts::Secrets = serde_json::from_str(&snap.secrets_json)
                .map_err(|e| {
                    DomainError::validation("corrupt backup secrets.json").with_source(e)
                })?;
            let validated = ValidatedConfig::try_new(cfg, secrets)?;
            let files = nodectl_render::render_files(
                &validated,
                &http_bg.render_contributors,
                nodectl_render::TEMPLATE_VERSION,
            )?;
            let rel_id = http_bg.store.commit_rendered_release(
                &validated,
                nodectl_render::TEMPLATE_VERSION,
                env!("CARGO_PKG_VERSION"),
                files,
            )?;
            let prev = http_bg.store.pointer_raw("current").ok().flatten();
            let hooks = build_apply_hooks(&http_bg, validated.config());
            let checked = Transaction::prepare(rel_id, prev, validated)
                .preflight_and_check_with_adapters(
                    &http_bg.store,
                    default_reference_client(),
                    &hooks.lifecycle,
                    &hooks.adapters,
                    hooks.provisioner.as_deref(),
                )?;
            let applied = checked.apply_full(&http_bg.store, None, &hooks, "backup_restore")?;
            let committed = applied.commit(&http_bg.store)?;
            Ok(json!({
                "snapshot": snap_id,
                "release": committed.release_id(),
            }))
        })
        .await;

    if let Ok(mut jobs) = http.jobs.lock() {
        match outcome {
            Ok(val) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&job_id, "load_snapshot", JobStepStatus::Done, None);
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&job_id, "transaction_apply", JobStepStatus::Done, None);
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Ok(val));
                // best-effort: append-only audit trail.
                let _ = http.audit.append("admin", "backup_restore", true, None);
            }
            Err(err) => {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(
                    &job_id,
                    "transaction_apply",
                    JobStepStatus::Failed,
                    Some(err.detail.clone()),
                );
                // best-effort: persist terminal job outcome for polling UI.
                let _ = jobs.finish(&job_id, Err(err));
                // best-effort: append-only audit trail.
                let _ = http.audit.append("admin", "backup_restore", false, None);
            }
        }
    }
    json_ok(TaskResponse { job: job_id })
}

#[utoipa::path(
    get,
    path = "/credentials",
    tag = "system",
    security(("session" = [])),
    responses((status = 200, body = CredentialsInventoryResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_credentials_get(
    auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let unlocked = state
        .http
        .auth
        .lock()
        .ok()
        .and_then(|mut a| {
            a.validate_session(&state.http.store, &auth.session_id, None)
                .ok()
                .map(|s| {
                    s.unlock_ticket
                        .as_ref()
                        .is_some_and(|(_, exp)| *exp > now_secs())
                })
        })
        .unwrap_or(false);
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let raw = store.load_raw_inputs().ok();
            let cfg = raw.as_ref().map(|(c, _)| c);
            let secrets = raw.as_ref().map(|(_, s)| s);
            let cred_dir = store.config_dir.join("credentials");

            let resolve_slot_uuid = |slot: &str, legacy: &str| -> String {
                secrets
                    .and_then(|s| s.inbounds.get(&seed_inbound_uuid(slot)))
                    .and_then(|ib| ib.client_uuid.as_deref())
                    .filter(|v| !v.is_empty())
                    .unwrap_or(legacy)
                    .to_owned()
            };
            let resolve_reality_short_id = |legacy: &str| -> String {
                secrets
                    .and_then(|s| s.inbounds.get(&seed_inbound_uuid("reality")))
                    .and_then(|ib| ib.reality_short_id.as_deref())
                    .filter(|v| !v.is_empty())
                    .unwrap_or(legacy)
                    .to_owned()
            };

            let xhttp_val = secrets.map(|s| resolve_slot_uuid("xhttp", &s.xhttp_uuid));
            let ws_val = secrets.map(|s| resolve_slot_uuid("ws", &s.ws_uuid));
            let reality_val = secrets.map(|s| resolve_slot_uuid("reality", &s.reality_uuid));
            let short_id_val = secrets.map(|s| resolve_reality_short_id(&s.reality_short_id));

            let mut items = vec![
                CredentialsInventoryItem {
                    key: "xhttp_uuid".into(),
                    kind: "vless_uuid".into(),
                    configured: xhttp_val.as_deref().is_some_and(|v| !v.is_empty()),
                    rotatable: true,
                    value: unlocked.then_some(xhttp_val).flatten(),
                },
                CredentialsInventoryItem {
                    key: "ws_uuid".into(),
                    kind: "vless_uuid".into(),
                    configured: ws_val.as_deref().is_some_and(|v| !v.is_empty()),
                    rotatable: true,
                    value: unlocked.then_some(ws_val).flatten(),
                },
                CredentialsInventoryItem {
                    key: "reality_uuid".into(),
                    kind: "vless_uuid".into(),
                    configured: reality_val.as_deref().is_some_and(|v| !v.is_empty()),
                    rotatable: true,
                    value: unlocked.then_some(reality_val).flatten(),
                },
                CredentialsInventoryItem {
                    key: "reality_short_id".into(),
                    kind: "reality_short_id".into(),
                    configured: short_id_val.as_deref().is_some_and(|v| !v.is_empty()),
                    rotatable: true,
                    value: unlocked.then_some(short_id_val).flatten(),
                },
                CredentialsInventoryItem {
                    key: "cloudflare_token".into(),
                    kind: "api_token".into(),
                    configured: cred_dir.join("cloudflare-token").is_file(),
                    rotatable: false,
                    value: None,
                },
            ];

            // Expose redacted presence metadata for custom/materialized non-builtin inbounds.
            // Never return plaintext private keys or UUIDs for custom inbound entries.
            if let (Some(c), Some(s)) = (cfg, secrets) {
                let catalogue = adapt_legacy_v1_to_catalogue(c);
                for (id, ib) in &catalogue.inbounds {
                    if builtin_slot_for_uuid(*id).is_some() {
                        continue;
                    }
                    let has_explicit_secret = s.inbounds.get(id).is_some_and(|ib_s| {
                        ib_s.client_uuid.as_deref().is_some_and(|v| !v.is_empty())
                            || ib_s.password.as_deref().is_some_and(|v| !v.is_empty())
                            || ib_s
                                .reality_private_key
                                .as_deref()
                                .is_some_and(|v| !v.is_empty())
                            || ib_s
                                .reality_short_id
                                .as_deref()
                                .is_some_and(|v| !v.is_empty())
                            || ib_s
                                .wg_private_key
                                .as_deref()
                                .is_some_and(|v| !v.is_empty())
                    });
                    let key = if ib.remark.trim().is_empty() {
                        format!("inbound:{id}")
                    } else {
                        format!("inbound:{id} ({})", ib.remark.trim())
                    };
                    items.push(CredentialsInventoryItem {
                        key,
                        kind: format!("inbound_{}", protocol_slug(ib.protocol)),
                        configured: has_explicit_secret,
                        rotatable: false,
                        value: None,
                    });
                }
            }

            Ok(CredentialsInventoryResponse { items })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/credentials",
    tag = "system",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    request_body = CredentialsRequest,
    responses((status = 200, body = CredentialsRotateResponse), (status = 400, body = ApiErrorResponse), (status = 403, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_credentials_post(
    _auth: StepUpWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<CredentialsRequest>,
) -> Response {
    if req.action != "rotate" {
        return error_response(DomainError::validation(format!(
            "unsupported credentials action `{}`",
            req.action
        )));
    }
    let store = state.http.store.clone();
    let fields = req.fields.clone();
    let staged_res = state
        .http
        .blocking
        .run(move || {
            let (cfg, mut secrets) = store.load_raw_inputs()?;
            let revision = store.fingerprint()?;
            let rotated = rotate_credentials_in_secrets(&mut secrets, &fields);
            if rotated.is_empty() {
                return Ok((rotated, None));
            }
            // Validate upfront so invalid state fails synchronously before spawning a job.
            let _validated = ValidatedConfig::try_new(cfg.clone(), secrets.clone())?;
            let plan = StagedPlan {
                id: Uuid::new_v4().simple().to_string(),
                created: 0,
                revision,
                config: cfg,
                secrets,
                changes: Vec::new(),
                checked_release: None,
            };
            Ok((rotated, Some(plan)))
        })
        .await;

    let (rotated, plan) = match staged_res {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };

    let job = if let Some(staged) = plan {
        match spawn_config_apply_job(Arc::clone(&state.http), Arc::clone(&state.domain), staged) {
            Ok(job_id) => Some(job_id),
            Err(err) => return error_response(err),
        }
    } else {
        None
    };

    // best-effort: record credential rotation request and spawned apply job id.
    let _ = state.http.audit.append(
        "admin",
        "credentials_rotate",
        true,
        Some(json!({ "fields": rotated, "job": job })),
    );

    json_ok(CredentialsRotateResponse { rotated, job })
}

const REDACTED_PLACEHOLDER: &str = "***REDACTED***";

fn redact_xray_value(value: &mut serde_json::Value, in_clients: bool) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(
                    k.as_str(),
                    "decryption"
                        | "privateKey"
                        | "shortIds"
                        | "password"
                        | "secret"
                        | "private_key"
                ) || (in_clients && k == "id")
                {
                    *v = serde_json::Value::String(REDACTED_PLACEHOLDER.to_owned());
                } else if matches!(k.as_str(), "clients" | "settings") {
                    redact_xray_value(v, true);
                } else {
                    redact_xray_value(v, false);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_xray_value(item, in_clients);
            }
        }
        _ => {}
    }
}

#[utoipa::path(
    get,
    path = "/xray",
    tag = "system",
    security(("session" = [])),
    responses((status = 200, body = XraySnapshotResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_xray(auth: AuthedRead, State(state): State<DomainState<DeployDomain>>) -> Response {
    let http = Arc::clone(&state.http);
    let sid = auth.session_id.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let validated = http.store.load_validated_inputs()?;
            let release = http
                .store
                .pointer_raw("current")
                .ok()
                .flatten()
                .unwrap_or_else(|| "staged".into());
            let mut configuration = nodectl_render::render_xray(
                &validated,
                &http.render_contributors,
                nodectl_render::TEMPLATE_VERSION,
            )?;
            let unlocked = http
                .auth
                .lock()
                .ok()
                .is_some_and(|a| a.is_session_sudo_active(&http.store, &sid));
            let redacted = !unlocked;
            if redacted {
                redact_xray_value(&mut configuration, false);
            }
            let browser_access = http
                .module_snapshots
                .iter()
                .any(|m| m.id == "dom.proxy_access");
            Ok(XraySnapshotResponse {
                release,
                configuration,
                encrypted: validated.config().encrypted(),
                browser_access,
                managed_routing: validated.config().management.is_some(),
                redacted,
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
    path = "/nodes",
    tag = "traffic",
    security(("session" = [])),
    responses((status = 200, body = NodesResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_nodes_get(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let validated = store.load_validated_inputs()?;
            let c = validated.config();
            Ok(NodesResponse {
                data: NodesData {
                    domain: c.node.domain.clone(),
                    reality_domain: c.node.reality_domain.clone(),
                    ipv4: c.node.ipv4.clone(),
                    ipv6: c.node.ipv6.clone(),
                    inbounds: build_nodes_inbounds(c),
                    export_formats: vec!["mihomo-weighted".into(), "mihomo".into(), "xray".into()],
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
    path = "/network",
    tag = "traffic",
    security(("session" = [])),
    responses((status = 200, body = NetworkResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_network_get(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let cfg = store.load_raw_inputs().ok().map(|(c, _)| c);
            Ok(NetworkResponse {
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
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/dns",
    tag = "traffic",
    security(("session" = [])),
    responses((status = 200, body = DnsStatusResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_dns_get(
    _auth: AuthedRead,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let cfg = http.store.load_raw_inputs().ok().map(|(c, _)| c);
            let cred_dir = http.store.config_dir.join("credentials");
            let cert_exists = cfg.as_ref().is_some_and(|c| {
                std::path::Path::new(&c.tls.domain_cert_dir)
                    .join("fullchain.pem")
                    .is_file()
            });
            let cert_info = cfg.as_ref().and_then(|c| {
                http.dns_tls.as_ref().and_then(|p| {
                    p.inspect_certificate(std::path::Path::new(&c.tls.domain_cert_dir))
                })
            });
            let preflight = http
                .dns_tls
                .as_ref()
                .map(|p| p.preflight_checks())
                .unwrap_or_default();
            let acme_installed = http.store.state_dir.join("acme/acme.sh").is_file();
            Ok(DnsStatusResponse {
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
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/dns",
    tag = "traffic",
    security(("session" = []), ("csrf" = [])),
    request_body = DnsUpdateRequest,
    responses((status = 200, body = DnsUpdateResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_dns_post(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<DnsUpdateRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let cred_dir = http.store.config_dir.join("credentials");
            if let Some(tok) = req
                .cloudflare_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if tok.chars().any(char::is_control) {
                    return Err(DomainError::validation("invalid Cloudflare API token"));
                }
                private_dir(&cred_dir)?;
                atomic_write(&cred_dir.join("cloudflare-token"), tok.as_bytes())?;
            }
            if let Some(email) = req
                .acme_email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                private_dir(&cred_dir)?;
                atomic_write(&cred_dir.join("acme-email"), email.as_bytes())?;
            }

            let mut provisioned: Option<String> = None;
            if req.provision {
                let dns_tls = http.dns_tls.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::DependencyMissing,
                        "DNS/TLS provisioner is not enabled in this build",
                    )
                })?;
                let validated = http.store.load_validated_inputs()?;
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
                let msg = if let Some(token) = cf_token {
                    dns_tls.provision_cloudflare(
                        &cfg.node.domain,
                        &cfg.node.reality_domain,
                        &cfg.node.ipv4,
                        (!cfg.node.ipv6.is_empty()).then_some(cfg.node.ipv6.as_str()),
                        cert_dir,
                        &token,
                        acme_email.as_deref(),
                    )?
                } else {
                    dns_tls.provision_http01(&cfg.node.domain, cert_dir, acme_email.as_deref())?
                };
                provisioned = Some(msg);
            }
            // best-effort: DNS credentials already saved on disk.
            let _ = http.audit.append("admin", "dns_update", true, None);
            Ok(DnsUpdateResponse {
                data: DnsUpdateData {
                    saved: true,
                    provisioned,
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
    path = "/dns/verify",
    tag = "traffic",
    security(("session" = []), ("csrf" = [])),
    request_body = DnsVerifyRequest,
    responses((status = 200, body = DnsVerifyResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_dns_verify(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<DnsVerifyRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let dns_tls = http.dns_tls.as_ref().ok_or_else(|| {
                DomainError::new(
                    ErrorCode::DependencyMissing,
                    "DNS/TLS provisioner is not enabled in this build",
                )
            })?;
            let cred_dir = http.store.config_dir.join("credentials");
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
                })
                .ok_or_else(|| {
                    DomainError::validation("no Cloudflare API token provided or saved on host")
                })?;

            let cfg = http.store.load_raw_inputs().ok().map(|(c, _)| c);
            let domains = collect_dns_san_domains(
                cfg.as_ref(),
                req.domain.as_deref(),
                req.reality_domain.as_deref(),
            );
            dns_tls.verify_cloudflare_token(&token, &domains)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/dns/provision",
    tag = "traffic",
    security(("session" = []), ("csrf" = [])),
    request_body = DnsProvisionRequest,
    responses((status = 200, body = TaskResponse), (status = 400, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse))
)]
async fn handle_dns_provision(
    _auth: AuthedWrite,
    State(state): State<DomainState<DeployDomain>>,
    Json(req): Json<DnsProvisionRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let Some(dns_tls) = http.dns_tls.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "DNS/TLS provisioner is not enabled in this build",
        ));
    };

    let prep = http
        .blocking
        .run({
            let store = http.store.clone();
            move || {
                let cred_dir = store.config_dir.join("credentials");
                if let Some(tok) = req
                    .cloudflare_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if tok.chars().any(char::is_control) {
                        return Err(DomainError::validation("invalid Cloudflare API token"));
                    }
                    private_dir(&cred_dir)?;
                    atomic_write(&cred_dir.join("cloudflare-token"), tok.as_bytes())?;
                }
                if let Some(email) = req
                    .acme_email
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    private_dir(&cred_dir)?;
                    atomic_write(&cred_dir.join("acme-email"), email.as_bytes())?;
                }
                let validated = store.load_validated_inputs()?;
                Ok((cred_dir, validated))
            }
        })
        .await;

    let (cred_dir, validated) = match prep {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };

    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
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
    let bg_http = Arc::clone(&http);
    let bg_job_id = job_id.clone();
    let job_guard = JobSlotGuard::new(Arc::clone(&http), job_id.clone(), "dns_provision");

    if let Err(err) = http.blocking.spawn_background(move || {
        let guard = job_guard;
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
            if let Ok(mut jobs) = bg_http.jobs.lock() {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&bg_job_id, step, status, detail.map(str::to_owned));
            }
        };
        let san_domains = collect_dns_san_domains(Some(cfg), None, None);
        let provision_res = if let Some(token) = cf_token {
            // Verify all SAN hostnames (including cfg.node.aliases and custom EdgeSite domains)
            // against the Cloudflare token before invoking stepwise provisioning.
            let extra_san_check = if san_domains.len() > 2 {
                observer("verify_token", JobStepStatus::Running, None);
                match dns_tls.verify_cloudflare_token(&token, &san_domains) {
                    Ok(check) if check.valid => Ok(()),
                    Ok(check) => {
                        let reason = check
                            .domains
                            .iter()
                            .find(|d| !d.accessible)
                            .and_then(|d| d.detail.clone())
                            .or(check.detail)
                            .unwrap_or_else(|| {
                                format!("Cloudflare token status: {}", check.token_status)
                            });
                        let code = if check.token_status == "invalid" {
                            ErrorCode::Unauthorized
                        } else {
                            ErrorCode::Forbidden
                        };
                        observer("verify_token", JobStepStatus::Failed, Some(&reason));
                        Err(DomainError::new(code, reason))
                    }
                    Err(err) => {
                        observer("verify_token", JobStepStatus::Failed, Some(&err.detail));
                        Err(err)
                    }
                }
            } else {
                Ok(())
            };
            extra_san_check.and_then(|()| {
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
            })
        } else {
            dns_tls.provision_http01_stepwise(
                &cfg.node.domain,
                cert_dir,
                acme_email.as_deref(),
                &observer,
            )
        };
        let final_res: Result<serde_json::Value, DomainError> = provision_res.and_then(|msg| {
            observer("reload_nginx", JobStepStatus::Running, None);
            let mut cutover_scheduled = false;
            if cfg!(target_os = "linux")
                && let (Some(prov), Some(systemd)) = (&bg_http.provisioner, &bg_http.systemd)
            {
                match DeployDomain::activate_production_host(
                    &bg_http.store,
                    &bg_http.render_contributors,
                    prov.as_ref(),
                    systemd.as_ref(),
                    bg_http.static_dir.as_deref(),
                    true,
                ) {
                    Ok((rel_id, scheduled)) => {
                        cutover_scheduled = scheduled;
                        let detail = if scheduled {
                            format!(
                                "release {rel_id} active; switching port 443 to nginx (open https://{}/nc/)",
                                cfg.node.domain
                            )
                        } else {
                            format!("release {rel_id} active; nginx + xray reloaded")
                        };
                        observer("reload_nginx", JobStepStatus::Done, Some(&detail));
                    }
                    Err(err) => {
                        observer("reload_nginx", JobStepStatus::Failed, Some(&err.detail));
                        return Err(err);
                    }
                }
            } else {
                observer(
                    "reload_nginx",
                    JobStepStatus::Skipped,
                    Some("non-Linux host"),
                );
            }
            Ok(json!({
                "message": msg,
                "san_domains": san_domains,
                "cutover_scheduled": cutover_scheduled,
                "console_url": format!("https://{}/nc/", cfg.node.domain),
            }))
        });
        guard.finish(final_res);
    }) {
        return error_response(err);
    }

    let _unused: Option<HeaderValue> = None;
    let _unused_hdr = header::CONTENT_TYPE;
    json_ok(TaskResponse { job: job_id })
}

#[utoipa::path(
    post,
    path = "/recovery",
    tag = "operations",
    security(("session" = []), ("csrf" = []), ("step_up" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 401, body = ApiErrorResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_recovery(
    _auth: StepUpWrite,
    State(state): State<DomainState<DeployDomain>>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    match state.http.blocking.run(move || domain.recover()).await {
        Ok(report) => json_ok(json!({ "ok": true, "data": report })),
        Err(err) => error_response(err),
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        handle_presets,
        handle_setup_status,
        handle_setup_initialize,
        handle_config_get,
        handle_config_preview,
        handle_config_check,
        handle_config_deploy_preview,
        handle_config_apply,
        handle_config_preset_defaults,
        handle_config_revisions,
        handle_config_rollback,
        handle_recovery,
        handle_backups_list,
        handle_backups_create,
        handle_backups_preview,
        handle_backups_restore,
        handle_credentials_get,
        handle_credentials_post,
        handle_xray,
        handle_nodes_get,
        handle_network_get,
        handle_dns_get,
        handle_dns_post,
        handle_dns_verify,
        handle_dns_provision,
    ),
    components(schemas(
        BackupSnapshotItem,
        BackupsListResponse,
        BackupCreateRequest,
        BackupCreateResponse,
        BackupRestoreRequest,
        BackupPreviewRequest,
        ConfigPresetDefaultsRequest,
        ConfigPresetDefaultsResponse,
        PresetsResponse,
        SetupStatusResponse,
        SetupInitRequest,
        SetupInitResponse,
        ConfigResponse,
        ConfigPreviewRequest,
        ConfigPreviewResponse,
        ConfigCheckRequest,
        ConfigApplyRequest,
        ConfigRevisionItem,
        ConfigRevisionsResponse,
        ConfigRollbackRequest,
        CredentialsInventoryItem,
        CredentialsInventoryResponse,
        CredentialsRequest,
        CredentialsRotateResponse,
        XraySnapshotResponse,
        NodeInboundSummary,
        NodesData,
        NodesResponse,
        NetworkPortsData,
        NetworkData,
        NetworkResponse,
        DnsStatusData,
        DnsStatusResponse,
        DnsUpdateRequest,
        DnsUpdateData,
        DnsUpdateResponse,
        DnsVerifyRequest,
        DnsVerifyResponse,
        DnsProvisionRequest,
        TaskResponse,
        GenericPayloadResponse,
    ))
)]
pub struct DeployApiDoc;

pub struct DeployHttpContributor {
    domain: Arc<DeployDomain>,
}

impl DeployHttpContributor {
    pub fn new(domain: Arc<DeployDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for DeployHttpContributor {
    fn id(&self) -> &'static str {
        "dom.deploy"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/presets", get(handle_presets))
            .route("/setup/status", get(handle_setup_status))
            .route("/setup/initialize", post(handle_setup_initialize))
            .route("/config", get(handle_config_get))
            .route("/config/preview", post(handle_config_preview))
            .route("/config/check", post(handle_config_check))
            .route("/config/deploy-preview", post(handle_config_deploy_preview))
            .route("/config/apply", post(handle_config_apply))
            .route(
                "/config/preset-defaults",
                post(handle_config_preset_defaults),
            )
            .route("/config/revisions", get(handle_config_revisions))
            .route("/config/rollback", post(handle_config_rollback))
            .route("/recovery", post(handle_recovery))
            .route(
                "/backups",
                get(handle_backups_list).post(handle_backups_create),
            )
            .route("/backups/preview", post(handle_backups_preview))
            .route("/backups/restore", post(handle_backups_restore))
            .route(
                "/credentials",
                get(handle_credentials_get).post(handle_credentials_post),
            )
            .route("/xray", get(handle_xray))
            .route("/nodes", get(handle_nodes_get))
            .route("/network", get(handle_network_get))
            .route("/dns", get(handle_dns_get).post(handle_dns_post))
            .route("/dns/verify", post(handle_dns_verify))
            .route("/dns/provision", post(handle_dns_provision))
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        DeployApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::OriginPolicy;
    use nodectl_http::StaticManagedUnits;
    use nodectl_sys_store::ReleaseStore;

    #[test]
    fn job_slot_guard_releases_busy_slot_when_spawn_background_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let http = Arc::new(HttpRuntime::new(
            store,
            OriginPolicy::parse("http://127.0.0.1:3100", true),
            true,
            Vec::new(),
            "generic".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(StaticManagedUnits::new(Vec::<String>::new())),
        ));

        let job_id = {
            let mut jobs = http.jobs.lock().unwrap();
            jobs.start_with_steps("dns_tls_provision", &["verify_token"])
                .unwrap()
                .id
        };
        assert!(http.jobs.lock().unwrap().is_busy());

        // Begin quiesce so `BlockingPool::spawn_background` rejects admission with `Busy`.
        http.shutdown.begin_quiesce();
        let guard = JobSlotGuard::new(Arc::clone(&http), job_id.clone(), "dns_provision");
        let spawn_err = http
            .blocking
            .spawn_background(move || {
                let _g = guard;
            })
            .unwrap_err();
        assert_eq!(spawn_err.code, ErrorCode::Busy);

        // RAII drop of closure + guard must have finalized the job so `is_busy()` never leaks.
        let jobs = http.jobs.lock().unwrap();
        assert!(
            !jobs.is_busy(),
            "JobRunner::is_busy() must not leak after spawn failure"
        );
        let rec = jobs.get(&job_id).unwrap();
        assert!(rec.finished.is_some());
        assert_eq!(rec.ok, Some(false));
    }

    #[tokio::test]
    async fn preset_defaults_apply_rejects_stale_revision_with_409_when_node_toml_mutated() {
        use axum::{body::to_bytes, http::StatusCode};
        use nodectl_contracts::{
            Config, PresetDescriptor, PresetProvider, PresetSeed, SafetyPolicy, Secrets,
            config::{
                Clients, Node, Ports, Reality, Runtime, Tls, Transport, Warp, Website, Ws, Xhttp,
            },
            spi::WizardDefaults,
        };
        use std::collections::BTreeMap;

        fn build_sample_cfg(
            domain: &str,
            xhttp_weight: u32,
            ws_weight: u32,
            reality_weight: u32,
        ) -> Config {
            let mut fingerprint_weights = BTreeMap::new();
            fingerprint_weights.insert("chrome".into(), 5);
            fingerprint_weights.insert("firefox".into(), 3);
            fingerprint_weights.insert("ios".into(), 2);
            fingerprint_weights.insert("qq".into(), 1);
            Config {
                schema_version: 1,
                node: Node {
                    domain: domain.into(),
                    aliases: Vec::new(),
                    reality_domain: format!("files.{domain}"),
                    ipv4: "203.0.113.10".into(),
                    ipv6: String::new(),
                },
                ports: Ports {
                    http: 80,
                    https: 443,
                    reality: 8443,
                },
                transport: Transport {
                    xhttp: Xhttp {
                        path: "/assets/modules/01/stream/".into(),
                        mode: "stream-one".into(),
                        socket: "/tmp/xhttp.sock".into(),
                    },
                    ws: Ws {
                        path: "/api/events/02/channel".into(),
                        socket: "/tmp/ws.sock".into(),
                    },
                    reality: Reality {
                        path: "/assets/modules/03/stream/".into(),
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
                    reserved_paths: vec!["/.well-known/".into()],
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
                    xhttp_weight,
                    ws_weight,
                    reality_weight,
                    fingerprint_weights,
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
                management: None,
                auth_portal: None,
                shared_console: true,
                preset: Some("test-preset".into()),
                policy: Some(SafetyPolicy::standard()),
                edge: None,
                xray: None,
            }
        }

        struct DummyPreset;
        impl PresetProvider for DummyPreset {
            fn descriptor(&self) -> PresetDescriptor {
                PresetDescriptor {
                    id: "test-preset".into(),
                    display_name: "Test Preset".into(),
                    summary: "test".into(),
                    default_active: true,
                    policy: self.default_safety_policy(),
                    wizard_defaults: self.wizard_defaults(),
                }
            }
            fn wizard_defaults(&self) -> WizardDefaults {
                WizardDefaults {
                    primary_prefix: "speedtest".into(),
                    reality_prefix: "files".into(),
                    http_port: 80,
                    https_port: 443,
                    reality_port: 8443,
                    xhttp_weight: 70,
                    ws_weight: 20,
                    reality_weight: 10,
                    enable_warp: false,
                    enable_cn_warp: false,
                    enable_web_services: false,
                    enable_distribution: false,
                    enable_vless_encryption: false,
                    enable_shared_console: true,
                }
            }
            fn default_safety_policy(&self) -> SafetyPolicy {
                SafetyPolicy::standard()
            }
            fn materialize(&self, seed: &PresetSeed) -> Config {
                build_sample_cfg(&seed.domain, 70, 20, 10)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let initial_cfg = build_sample_cfg("node.example.com", 80, 15, 5);
        let secrets = Secrets {
            xhttp_uuid: Uuid::new_v4().to_string(),
            ws_uuid: Uuid::new_v4().to_string(),
            reality_uuid: Uuid::new_v4().to_string(),
            reality_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        let validated = ValidatedConfig::try_new(initial_cfg.clone(), secrets.clone()).unwrap();
        store.save_inputs(&validated).unwrap();

        let preset: Arc<dyn PresetProvider> = Arc::new(DummyPreset);
        let domain = Arc::new(DeployDomain::new(
            store.clone(),
            vec![preset],
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
            None,
        ));
        let http = Arc::new(HttpRuntime::new(
            store.clone(),
            OriginPolicy::parse("http://127.0.0.1:3100", true),
            true,
            Vec::new(),
            "test-preset".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(StaticManagedUnits::new(Vec::<String>::new())),
        ));
        let state = DomainState { http, domain };

        // 1. Preview returns 200 with initial revision.
        let preview_resp = execute_preset_defaults(
            state.clone(),
            ConfigPresetDefaultsRequest {
                preset: "test-preset".into(),
                apply: false,
                confirm: None,
                expected_revision: None,
            },
        )
        .await;
        assert_eq!(preview_resp.status(), StatusCode::OK);
        let preview_bytes = to_bytes(preview_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let preview_body: ConfigPresetDefaultsResponse =
            serde_json::from_slice(&preview_bytes).unwrap();
        assert!(!preview_body.revision.is_empty());

        // 2. Simulate concurrent mutation to node.toml between preview and apply.
        let mut mutated_cfg = initial_cfg;
        mutated_cfg.node.domain = "mutated.example.com".into();
        let mutated_validated = ValidatedConfig::try_new(mutated_cfg, secrets).unwrap();
        store.save_inputs(&mutated_validated).unwrap();

        // 3. Apply with stale expected_revision must fail with 409 stale_revision!
        let stale_resp = execute_preset_defaults(
            state,
            ConfigPresetDefaultsRequest {
                preset: "test-preset".into(),
                apply: true,
                confirm: Some("test-preset".into()),
                expected_revision: Some(preview_body.revision),
            },
        )
        .await;
        assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
        let stale_bytes = to_bytes(stale_resp.into_body(), 1024 * 1024).await.unwrap();
        let stale_json: serde_json::Value = serde_json::from_slice(&stale_bytes).unwrap();
        assert_eq!(
            stale_json.get("error").and_then(|v| v.as_str()),
            Some("stale_revision")
        );
    }

    fn sample_test_config(domain: &str) -> Config {
        use nodectl_contracts::{
            SafetyPolicy,
            config::{
                Clients, Node, Ports, Reality, Runtime, Tls, Transport, Warp, Website, Ws, Xhttp,
            },
        };
        use std::collections::BTreeMap;

        let mut fingerprint_weights = BTreeMap::new();
        fingerprint_weights.insert("chrome".into(), 5);
        fingerprint_weights.insert("firefox".into(), 3);
        Config {
            schema_version: 1,
            node: Node {
                domain: domain.into(),
                aliases: vec!["alt.example.com".into()],
                reality_domain: format!("files.{domain}"),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
                xhttp: Xhttp {
                    path: "/assets/modules/01/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/xhttp.sock".into(),
                },
                ws: Ws {
                    path: "/api/events/02/channel".into(),
                    socket: "/tmp/ws.sock".into(),
                },
                reality: Reality {
                    path: "/assets/modules/03/stream/".into(),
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
                reserved_paths: vec!["/.well-known/".into()],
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
                fingerprint_weights,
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
            management: None,
            auth_portal: None,
            shared_console: true,
            preset: Some("generic".into()),
            policy: Some(SafetyPolicy::standard()),
            edge: None,
            xray: None,
        }
    }

    #[test]
    fn credentials_rotation_syncs_materialized_inbounds_map() {
        use nodectl_contracts::config::InboundSecret;
        use std::collections::BTreeMap;

        let old_xhttp = Uuid::new_v4().to_string();
        let old_ws = Uuid::new_v4().to_string();
        let old_reality = Uuid::new_v4().to_string();
        let old_short = "0123456789abcdef".to_owned();

        let mut inbounds = BTreeMap::new();
        inbounds.insert(
            seed_inbound_uuid("xhttp"),
            InboundSecret {
                client_uuid: Some(old_xhttp.clone()),
                ..Default::default()
            },
        );
        inbounds.insert(
            seed_inbound_uuid("ws"),
            InboundSecret {
                client_uuid: Some(old_ws.clone()),
                ..Default::default()
            },
        );
        inbounds.insert(
            seed_inbound_uuid("reality"),
            InboundSecret {
                client_uuid: Some(old_reality.clone()),
                reality_short_id: Some(old_short.clone()),
                ..Default::default()
            },
        );

        let mut secrets = Secrets {
            xhttp_uuid: old_xhttp.clone(),
            ws_uuid: old_ws.clone(),
            reality_uuid: old_reality.clone(),
            reality_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            reality_short_id: old_short.clone(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds,
        };

        let rotated = rotate_credentials_in_secrets(
            &mut secrets,
            &[
                "xhttp_uuid".into(),
                "ws_uuid".into(),
                "reality_uuid".into(),
                "reality_short_id".into(),
                "xhttp_uuid".into(), // duplicate should be ignored
            ],
        );
        assert_eq!(
            rotated,
            vec!["xhttp_uuid", "ws_uuid", "reality_uuid", "reality_short_id"]
        );

        assert_ne!(secrets.xhttp_uuid, old_xhttp);
        assert_eq!(
            secrets
                .inbounds
                .get(&seed_inbound_uuid("xhttp"))
                .and_then(|s| s.client_uuid.as_deref()),
            Some(secrets.xhttp_uuid.as_str())
        );

        assert_ne!(secrets.ws_uuid, old_ws);
        assert_eq!(
            secrets
                .inbounds
                .get(&seed_inbound_uuid("ws"))
                .and_then(|s| s.client_uuid.as_deref()),
            Some(secrets.ws_uuid.as_str())
        );

        assert_ne!(secrets.reality_uuid, old_reality);
        assert_eq!(
            secrets
                .inbounds
                .get(&seed_inbound_uuid("reality"))
                .and_then(|s| s.client_uuid.as_deref()),
            Some(secrets.reality_uuid.as_str())
        );

        assert_ne!(secrets.reality_short_id, old_short);
        assert_eq!(
            secrets
                .inbounds
                .get(&seed_inbound_uuid("reality"))
                .and_then(|s| s.reality_short_id.as_deref()),
            Some(secrets.reality_short_id.as_str())
        );
    }

    #[test]
    fn dns_san_collection_includes_aliases_and_enabled_domain_edge_sites_only() {
        use nodectl_contracts::edge::{EdgeConfig, EdgeLogPolicy, EdgeSite, EdgeSiteKind};

        let mut cfg = sample_test_config("node.example.com");
        cfg.edge = Some(EdgeConfig {
            materialized_edge: true,
            sites: vec![
                EdgeSite {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: "IP Default".into(),
                    hostnames: vec!["_".into(), "ignored-ip.example.com".into()],
                    certificate_ref: EdgeCertRef::Ip,
                    site_kind: EdgeSiteKind::IpDefault,
                    attach_shared_inbounds: false,
                    http3_alt_svc: false,
                    log_policy: EdgeLogPolicy::Standard,
                    locations: Vec::new(),
                },
                EdgeSite {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: "Custom Blog".into(),
                    hostnames: vec![
                        "blog.example.com".into(),
                        "SHOP.EXAMPLE.COM".into(),
                        "_".into(),
                        "node.example.com".into(), // duplicate of primary
                    ],
                    certificate_ref: EdgeCertRef::Domain,
                    site_kind: EdgeSiteKind::Custom,
                    attach_shared_inbounds: false,
                    http3_alt_svc: true,
                    log_policy: EdgeLogPolicy::Standard,
                    locations: Vec::new(),
                },
                EdgeSite {
                    id: Uuid::new_v4(),
                    enabled: false,
                    name: "Disabled Site".into(),
                    hostnames: vec!["disabled.example.com".into()],
                    certificate_ref: EdgeCertRef::Domain,
                    site_kind: EdgeSiteKind::Custom,
                    attach_shared_inbounds: false,
                    http3_alt_svc: false,
                    log_policy: EdgeLogPolicy::Standard,
                    locations: Vec::new(),
                },
            ],
        });

        let domains = collect_dns_san_domains(Some(&cfg), None, None);
        assert_eq!(
            domains,
            vec![
                "node.example.com",
                "files.node.example.com",
                "alt.example.com",
                "blog.example.com",
                "shop.example.com",
            ]
        );
    }

    #[test]
    fn backup_preview_computes_structured_changes_and_unified_diff() {
        let current = sample_test_config("node.example.com");
        let same_toml = toml::to_string_pretty(&current).unwrap();
        let (no_changes, no_diff) =
            compute_backup_preview_diff("snap-same", &current, &same_toml).unwrap();
        assert!(no_changes.is_empty());
        assert!(no_diff.is_empty());

        let mut target = current.clone();
        target.node.domain = "restored.example.com".into();
        target.clients.xhttp_weight = 50;
        let target_toml = toml::to_string_pretty(&target).unwrap();

        let (changes, diff) =
            compute_backup_preview_diff("snap-diff", &current, &target_toml).unwrap();
        assert!(
            changes.iter().any(|c| c.field == "node.domain"),
            "expected node.domain in structured changes: {changes:?}"
        );
        assert!(
            changes.iter().any(|c| c.field == "clients.xhttp_weight"),
            "expected clients.xhttp_weight in structured changes: {changes:?}"
        );
        assert!(diff.contains("--- current/node.toml"));
        assert!(diff.contains("+++ snapshot/snap-diff/node.toml"));
        assert!(diff.contains("@@ "));
        assert!(diff.contains("-domain = \"node.example.com\""));
        assert!(diff.contains("+domain = \"restored.example.com\""));
    }

    #[test]
    fn nodes_inbounds_reads_materialized_catalogue() {
        use nodectl_contracts::catalogue::{Inbound, Security, Transport};

        let mut cfg = sample_test_config("node.example.com");
        let mut cat = adapt_legacy_v1_to_catalogue(&cfg);
        cat.materialized_builtins = true;

        // Disable legacy ws inbound and add a custom Shadowsocks-2022 inbound.
        if let Some(ws) = cat.inbounds.get_mut(&seed_inbound_uuid("ws")) {
            ws.enabled = false;
        }
        let custom_id = Uuid::new_v4();
        cat.inbounds.insert(
            custom_id,
            Inbound {
                remark: "SS-2022 Custom".into(),
                protocol: Protocol::Shadowsocks2022,
                path: String::new(),
                port: 10443,
                enabled: true,
                transport: Some(Transport::Raw),
                security: Some(Security::None),
                listener: Some(Listener::Dedicated),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("ss2022-custom".into()),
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
            },
        );
        cfg.management = Some(cat);

        let summaries = build_nodes_inbounds(&cfg);
        assert!(
            !summaries.iter().any(|s| s.tag == "vless-ws"),
            "disabled ws inbound must not appear in NodesData.inbounds"
        );
        let xhttp = summaries
            .iter()
            .find(|s| s.tag == "vless-xhttp")
            .expect("xhttp inbound missing");
        assert_eq!(xhttp.port, 443);
        assert_eq!(xhttp.weight, 80);

        let custom = summaries
            .iter()
            .find(|s| s.tag == "ss2022-custom")
            .expect("custom ss2022 inbound missing");
        assert_eq!(custom.protocol, "shadowsocks-2022");
        assert_eq!(custom.port, 10443);
        assert_eq!(custom.weight, 1);
    }
}
