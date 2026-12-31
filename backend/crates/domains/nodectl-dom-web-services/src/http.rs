use crate::{
    WebServicesDomain,
    dto::{
        NginxCertificatesSummary, NginxOverviewResponse, NginxReloadResponse, NginxRenderedQuery,
        NginxRenderedResponse, NginxSitesCommitRequest, NginxSitesCommitResponse, NginxTestRequest,
        NginxTestResponse,
    },
};
use axum::{
    Json, Router,
    extract::{Query, State},
    response::Response,
    routing::{get, post},
};
use nodectl_contracts::{
    Config, FieldDiff, JobStepStatus, RenderContributor, Secrets, ValidatedConfig,
    api_dto::ApiErrorResponse,
    edge::{
        EdgeBackend, EdgeCertRef, EdgeConfig, EdgeEdit, EdgeLocation, EdgeLogPolicy, EdgeMatchKind,
        EdgeResponseHeader, EdgeSite, EdgeSiteKind, Effective443Route, Effective443RouteMap,
        EffectiveRouteSource, LoopbackProxyProfile, LoopbackProxyProtocol, RouteConflict,
        RouteConflictKind, RouteConflictSeverity, adapt_legacy_v1_to_edge, apply_edge_edits,
        compute_effective_443_routes,
    },
    evaluate_mutation,
    ports::{HostProvisionerPort, SystemdPort},
    spi::{NginxFragments, RenderContext},
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, error_response,
    json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode, digest_bytes, redact_text};
use nodectl_render::{
    TEMPLATE_VERSION, compile_edge_site_block, inbound_compile::compile_nginx_transports,
    render_files,
};
use nodectl_tx::{
    ApplyHooks, ImpactAction, ReferenceClient, Transaction, collect_release_artifacts,
    compute_artifact_impact_plan,
};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use utoipa::OpenApi;
use uuid::Uuid;

/// RAII guard guaranteeing a started job in `JobRunner` is always finalized on drop.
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

/// RAII guard removing isolated temporary `nginx -t` config files on drop.
struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        // best-effort: clean up isolated temporary nginx -t file on drop.
        let _ = std::fs::remove_file(&self.0);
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

fn build_apply_hooks(http: &HttpRuntime, cfg: &Config) -> ApplyHooks {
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

fn format_impact_action(action: &ImpactAction) -> String {
    match action {
        ImpactAction::NoOp => "noop".to_owned(),
        ImpactAction::SymlinkFlip => "symlink_flip".to_owned(),
        ImpactAction::Reload(unit) => format!("reload:{unit}"),
        ImpactAction::Restart(unit) => format!("restart:{unit}"),
        ImpactAction::StopAndRemoveOrphan(unit) => format!("stop_orphan:{unit}"),
    }
}

struct PreparedEdgeCommit {
    expected_rev: String,
    validated: ValidatedConfig,
    changes: Vec<FieldDiff>,
    diff: String,
    impact_actions: Vec<String>,
}

fn prepare_edge_commit(
    http: &HttpRuntime,
    old_cfg: &Config,
    next_cfg: Config,
    next_secrets: Secrets,
    expected_rev: String,
    unlocked: bool,
) -> Result<PreparedEdgeCommit, DomainError> {
    let policy = old_cfg.effective_policy();
    let changes = evaluate_mutation(old_cfg, &next_cfg, &policy, unlocked)?;
    let validated = ValidatedConfig::try_new(next_cfg, next_secrets)?;
    let next_files = render_files(&validated, &http.render_contributors, TEMPLATE_VERSION)?;
    let prev_files = http
        .store
        .pointer_raw("current")?
        .and_then(|pid| http.store.release_path(&pid).ok())
        .and_then(|dir| collect_release_artifacts(&dir).ok());
    let impact = compute_artifact_impact_plan(prev_files.as_ref(), &next_files, None, None)?;
    let impact_actions = impact.actions.iter().map(format_impact_action).collect();
    let diff = changes
        .iter()
        .map(|c| format!("{}: {} -> {}", c.field, c.before, c.after))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(PreparedEdgeCommit {
        expected_rev,
        validated,
        changes,
        diff,
        impact_actions,
    })
}

fn spawn_edge_commit_job(
    http: Arc<HttpRuntime>,
    prepared: PreparedEdgeCommit,
) -> Result<String, DomainError> {
    let job = {
        let mut jobs = http
            .jobs
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::Internal, "jobs lock poisoned"))?;
        jobs.start_with_steps(
            "nginx_edge_commit",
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
    let job_guard = JobSlotGuard::new(Arc::clone(&http), job_id.clone(), "nginx_edge_commit");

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
            let _store_lock = http_bg.store.lock()?;
            let current_rev = http_bg.store.fingerprint()?;
            if !prepared.expected_rev.is_empty() && current_rev != prepared.expected_rev {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "edge configuration changed since overview was loaded; refresh and retry",
                ));
            }
            mark_step("lock_verify", JobStepStatus::Done, None);

            mark_step("backup_render", JobStepStatus::Running, None);
            let fresh_files = render_files(
                &prepared.validated,
                &http_bg.render_contributors,
                TEMPLATE_VERSION,
            )?;
            let rel_id = http_bg.store.commit_rendered_release(
                &prepared.validated,
                TEMPLATE_VERSION,
                env!("CARGO_PKG_VERSION"),
                fresh_files,
            )?;
            mark_step("backup_render", JobStepStatus::Done, Some(rel_id.clone()));

            mark_step("transaction_apply", JobStepStatus::Running, None);
            let prev_id = http_bg.store.pointer_raw("current").ok().flatten();
            let hooks = build_apply_hooks(&http_bg, prepared.validated.config());
            let checked = Transaction::prepare(rel_id, prev_id, prepared.validated)
                .preflight_and_check_with_adapters(
                    &http_bg.store,
                    default_reference_client(),
                    &hooks.lifecycle,
                    &hooks.adapters,
                    hooks.provisioner.as_deref(),
                )?;
            let applied = checked.apply_full(&http_bg.store, None, &hooks, "nginx_edge_commit")?;
            mark_step("transaction_apply", JobStepStatus::Done, None);

            mark_step("commit", JobStepStatus::Running, None);
            let committed = applied.commit(&http_bg.store)?;
            mark_step("commit", JobStepStatus::Done, None);

            Ok(json!({
                "release": committed.release_id(),
                "backup_id": committed.backup_id(),
                "activated_units": committed.activated_units(),
                "impact_actions": prepared.impact_actions,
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
    get,
    path = "/web/nginx/overview",
    tag = "web",
    security(("session" = [])),
    responses((status = 200, body = NginxOverviewResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_nginx_overview(
    _auth: AuthedRead,
    State(state): State<DomainState<WebServicesDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (cfg, _) = http.store.load_raw_inputs()?;
            let revision = http.store.fingerprint()?;
            let edge = adapt_legacy_v1_to_edge(&cfg);
            let route_map = compute_effective_443_routes(&cfg);

            let domain_cert_dir = Path::new(&cfg.tls.domain_cert_dir);
            let ip_cert_dir = Path::new(&cfg.tls.ip_cert_dir);
            let domain_cert_info = http
                .dns_tls
                .as_ref()
                .and_then(|p| p.inspect_certificate(domain_cert_dir));
            let ip_cert_info = http
                .dns_tls
                .as_ref()
                .and_then(|p| p.inspect_certificate(ip_cert_dir));
            let domain_cert_present =
                domain_cert_info.is_some() || domain_cert_dir.join("fullchain.pem").is_file();
            let ip_cert_present =
                ip_cert_info.is_some() || ip_cert_dir.join("fullchain.pem").is_file();

            let nginx_service_active = http
                .systemd
                .as_ref()
                .and_then(|sd| sd.status("nginx").ok())
                .is_some_and(|st| st.active_state == "active");

            Ok(NginxOverviewResponse {
                revision,
                template_version: TEMPLATE_VERSION.to_owned(),
                http_port: cfg.ports.http,
                https_port: cfg.ports.https,
                http2: cfg.tls.http2,
                http3: cfg.tls.http3,
                alt_svc_max_age: cfg.tls.alt_svc_max_age,
                shared_console: cfg.shared_console,
                distribution_enabled: cfg.distributes(),
                web_services_enabled: cfg.serves_web(),
                nginx_service_active,
                domain: cfg.node.domain,
                reality_domain: cfg.node.reality_domain,
                aliases: cfg.node.aliases,
                edge,
                route_map,
                certificates: NginxCertificatesSummary {
                    domain_cert_dir: cfg.tls.domain_cert_dir,
                    domain_cert_present,
                    domain_cert_info,
                    ip_cert_dir: cfg.tls.ip_cert_dir,
                    ip_cert_present,
                    ip_cert_info,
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
    path = "/web/nginx/sites/commit",
    tag = "web",
    security(("session" = []), ("csrf" = [])),
    request_body = NginxSitesCommitRequest,
    responses(
        (status = 200, body = NginxSitesCommitResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 409, body = ApiErrorResponse)
    )
)]
async fn handle_nginx_sites_commit(
    auth: AuthedWrite,
    State(state): State<DomainState<WebServicesDomain>>,
    Json(req): Json<NginxSitesCommitRequest>,
) -> Response {
    let unlocked = auth.verify_step_up(&state.http, None).unwrap_or(false);
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (old_cfg, old_secrets) = http.store.load_raw_inputs()?;
            let current_rev = http.store.fingerprint()?;
            if let Some(expected) = req.base_revision.as_deref()
                && !expected.is_empty()
                && expected != current_rev
            {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "edge configuration changed since overview was loaded; refresh and retry",
                ));
            }

            let mut next_cfg = old_cfg.clone();
            apply_edge_edits(&mut next_cfg, &req.edits)?;
            let route_map = compute_effective_443_routes(&next_cfg);

            if !req.dry_run
                && let Some(conflict) = route_map
                    .conflicts
                    .iter()
                    .find(|cf| cf.severity == RouteConflictSeverity::Error)
            {
                return Err(DomainError::validation(format!(
                    "edge route conflict ({}) on {} {}",
                    conflict.detail_code, conflict.hostname, conflict.path
                )));
            }

            let prepared = prepare_edge_commit(
                &http,
                &old_cfg,
                next_cfg.clone(),
                old_secrets,
                current_rev.clone(),
                unlocked,
            )?;
            let next_edge = adapt_legacy_v1_to_edge(prepared.validated.config());

            if req.dry_run {
                return Ok(NginxSitesCommitResponse {
                    dry_run: true,
                    revision: current_rev,
                    edge: next_edge,
                    route_map,
                    changes: prepared.changes,
                    diff: prepared.diff,
                    impact_actions: prepared.impact_actions,
                    job: None,
                });
            }

            let changes = prepared.changes.clone();
            let diff = prepared.diff.clone();
            let impact_actions = prepared.impact_actions.clone();
            let job_id = spawn_edge_commit_job(Arc::clone(&http), prepared)?;
            Ok(NginxSitesCommitResponse {
                dry_run: false,
                revision: current_rev,
                edge: next_edge,
                route_map,
                changes,
                diff,
                impact_actions,
                job: Some(job_id),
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
    path = "/web/nginx/rendered",
    tag = "web",
    security(("session" = [])),
    params(NginxRenderedQuery),
    responses(
        (status = 200, body = NginxRenderedResponse),
        (status = 404, body = ApiErrorResponse)
    )
)]
async fn handle_nginx_rendered(
    _auth: AuthedRead,
    State(state): State<DomainState<WebServicesDomain>>,
    Query(query): Query<NginxRenderedQuery>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (cfg, secrets) = http.store.load_raw_inputs()?;
            let release = http
                .store
                .pointer_raw("current")?
                .unwrap_or_else(|| "staged".into());
            let validated = ValidatedConfig::try_new(cfg, secrets)?;

            let raw_conf = if let Some(site_id) = query.site_id {
                let edge = adapt_legacy_v1_to_edge(validated.config());
                let site = edge.sites.iter().find(|s| s.id == site_id).ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::NotFound,
                        format!("edge site {site_id} not found"),
                    )
                })?;
                let ctx = RenderContext {
                    validated: &validated,
                    template_version: TEMPLATE_VERSION,
                };
                let mut fragments = NginxFragments::default();
                for contributor in &http.render_contributors {
                    contributor.contribute_nginx(&ctx, &mut fragments)?;
                }
                let mut transport_blocks = compile_nginx_transports(validated.config());
                transport_blocks.extend(fragments.transport_routes.iter().cloned());
                compile_edge_site_block(validated.config(), site, &fragments, &transport_blocks)
            } else {
                let files = render_files(&validated, &http.render_contributors, TEMPLATE_VERSION)?;
                let bytes = files.get("nginx.conf").ok_or_else(|| {
                    DomainError::new(ErrorCode::Internal, "rendered bundle missing nginx.conf")
                })?;
                String::from_utf8(bytes.clone()).map_err(|e| {
                    DomainError::new(ErrorCode::Internal, "invalid UTF-8 in nginx.conf")
                        .with_source(e)
                })?
            };

            let sensitive: Vec<String> = validated
                .secrets()
                .sensitive()
                .into_iter()
                .map(str::to_owned)
                .collect();
            let redacted_conf = redact_text(raw_conf.clone(), &sensitive);
            let redacted = redacted_conf != raw_conf;
            let line_count = redacted_conf.lines().count();
            let sha256 = digest_bytes(redacted_conf.as_bytes());

            Ok(NginxRenderedResponse {
                release,
                template_version: TEMPLATE_VERSION.to_owned(),
                nginx_conf: redacted_conf,
                line_count,
                sha256,
                redacted,
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

fn execute_nginx_test(
    mut cfg: Config,
    secrets: Secrets,
    draft_edge: Option<EdgeConfig>,
    contributors: &[Arc<dyn RenderContributor>],
    state_dir: &Path,
    provisioner: Option<&dyn HostProvisionerPort>,
    skip_exec: bool,
) -> Result<NginxTestResponse, DomainError> {
    let started = Instant::now();
    let source = if let Some(mut draft) = draft_edge {
        draft.materialized_edge = true;
        cfg.edge = Some(draft);
        "draft".to_owned()
    } else {
        "active".to_owned()
    };
    let nginx_binary = cfg.runtime.nginx_binary.clone();
    let route_map = compute_effective_443_routes(&cfg);

    if route_map
        .conflicts
        .iter()
        .any(|cf| cf.severity == RouteConflictSeverity::Error)
    {
        return Ok(NginxTestResponse {
            ok: false,
            source,
            skipped: false,
            nginx_binary,
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "edge route conflicts detected".into(),
            stdout: String::new(),
            stderr: String::new(),
            conflicts: route_map.conflicts,
        });
    }

    let validated = ValidatedConfig::try_new(cfg, secrets)?;
    let files = render_files(&validated, contributors, TEMPLATE_VERSION)?;
    let nginx_bytes = files.get("nginx.conf").ok_or_else(|| {
        DomainError::new(ErrorCode::Internal, "rendered bundle missing nginx.conf")
    })?;

    if skip_exec {
        return Ok(NginxTestResponse {
            ok: true,
            source,
            skipped: true,
            nginx_binary,
            exit_code: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx -t skipped in non-Linux dev mode".into(),
            stdout: String::new(),
            stderr: String::new(),
            conflicts: route_map.conflicts,
        });
    }

    let tmp_dir = state_dir.join("tmp");
    std::fs::create_dir_all(&tmp_dir).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "create nginx test temp dir").with_source(e)
    })?;
    let tmp_path = tmp_dir.join(format!("nginx-test-{}.conf", Uuid::new_v4()));
    let _cleanup = TempFileGuard(tmp_path.clone());
    std::fs::write(&tmp_path, nginx_bytes).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "write temp nginx config").with_source(e)
    })?;

    let Some(provisioner) = provisioner else {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "host provisioner port unavailable",
        ));
    };

    match provisioner.test_nginx_config(Path::new(&nginx_binary), &tmp_path) {
        Ok(()) => Ok(NginxTestResponse {
            ok: true,
            source,
            skipped: false,
            nginx_binary,
            exit_code: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx configuration syntax is ok".into(),
            stdout: String::new(),
            stderr: String::new(),
            conflicts: route_map.conflicts,
        }),
        Err(err) => Ok(NginxTestResponse {
            ok: false,
            source,
            skipped: false,
            nginx_binary,
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx configuration test failed".into(),
            stdout: String::new(),
            stderr: err.detail,
            conflicts: route_map.conflicts,
        }),
    }
}

fn execute_nginx_reload(
    cfg: Config,
    secrets: Secrets,
    contributors: &[Arc<dyn RenderContributor>],
    state_dir: &Path,
    provisioner: Option<&dyn HostProvisionerPort>,
    systemd: Option<&dyn SystemdPort>,
    skip_exec: bool,
) -> Result<NginxReloadResponse, DomainError> {
    let started = Instant::now();
    let nginx_binary = cfg.runtime.nginx_binary.clone();
    let route_map = compute_effective_443_routes(&cfg);

    if let Some(conflict) = route_map
        .conflicts
        .iter()
        .find(|cf| cf.severity == RouteConflictSeverity::Error)
    {
        return Ok(NginxReloadResponse {
            ok: false,
            skipped: false,
            preflight_ok: false,
            reloaded: false,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "edge route conflicts detected; nginx reload aborted".into(),
            error_detail: Some(format!(
                "{} on {} {}",
                conflict.detail_code, conflict.hostname, conflict.path
            )),
        });
    }

    let validated = ValidatedConfig::try_new(cfg, secrets)?;
    let files = render_files(&validated, contributors, TEMPLATE_VERSION)?;
    let nginx_bytes = files.get("nginx.conf").ok_or_else(|| {
        DomainError::new(ErrorCode::Internal, "rendered bundle missing nginx.conf")
    })?;

    if skip_exec {
        return Ok(NginxReloadResponse {
            ok: true,
            skipped: true,
            preflight_ok: true,
            reloaded: false,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx reload skipped in non-Linux dev mode".into(),
            error_detail: None,
        });
    }

    let Some(provisioner) = provisioner else {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "host provisioner port unavailable",
        ));
    };
    let Some(systemd) = systemd else {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "systemd port unavailable",
        ));
    };

    // Preflight `nginx -t` on the live `/etc/nginx/nginx.conf` if present, otherwise on an
    // isolated RAII-cleaned temporary render of the active configuration.
    let live_conf = Path::new("/etc/nginx/nginx.conf");
    let preflight_res = if live_conf.is_file() {
        provisioner.test_nginx_config(Path::new(&nginx_binary), live_conf)
    } else {
        let tmp_dir = state_dir.join("tmp");
        std::fs::create_dir_all(&tmp_dir).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "create nginx reload temp dir").with_source(e)
        })?;
        let tmp_path = tmp_dir.join(format!("nginx-reload-preflight-{}.conf", Uuid::new_v4()));
        let _cleanup = TempFileGuard(tmp_path.clone());
        std::fs::write(&tmp_path, nginx_bytes).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "write temp nginx reload config").with_source(e)
        })?;
        provisioner.test_nginx_config(Path::new(&nginx_binary), &tmp_path)
    };

    if let Err(err) = preflight_res {
        return Ok(NginxReloadResponse {
            ok: false,
            skipped: false,
            preflight_ok: false,
            reloaded: false,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx -t preflight failed; reload aborted".into(),
            error_detail: Some(err.detail),
        });
    }

    // Safe zero-downtime Nginx reload ONLY (never restarts Xray).
    match systemd.reload("nginx") {
        Ok(()) => Ok(NginxReloadResponse {
            ok: true,
            skipped: false,
            preflight_ok: true,
            reloaded: true,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx reloaded cleanly".into(),
            error_detail: None,
        }),
        Err(err) => Ok(NginxReloadResponse {
            ok: false,
            skipped: false,
            preflight_ok: true,
            reloaded: false,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: "nginx reload failed".into(),
            error_detail: Some(err.detail),
        }),
    }
}

#[utoipa::path(
    post,
    path = "/web/nginx/test",
    tag = "web",
    security(("session" = []), ("csrf" = [])),
    request_body = NginxTestRequest,
    responses(
        (status = 200, body = NginxTestResponse),
        (status = 400, body = ApiErrorResponse)
    )
)]
async fn handle_nginx_test(
    _auth: AuthedWrite,
    State(state): State<DomainState<WebServicesDomain>>,
    Json(req): Json<NginxTestRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (cfg, secrets) = http.store.load_raw_inputs()?;
            let skip_exec = http.development || !cfg!(target_os = "linux");
            execute_nginx_test(
                cfg,
                secrets,
                req.draft_edge,
                &http.render_contributors,
                &http.store.state_dir,
                http.provisioner.as_deref(),
                skip_exec,
            )
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/web/nginx/reload",
    tag = "web",
    security(("session" = []), ("csrf" = [])),
    responses(
        (status = 200, body = NginxReloadResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse)
    )
)]
async fn handle_nginx_reload(
    _auth: AuthedWrite,
    State(state): State<DomainState<WebServicesDomain>>,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (cfg, secrets) = http.store.load_raw_inputs()?;
            let skip_exec = http.development || !cfg!(target_os = "linux");
            let outcome = execute_nginx_reload(
                cfg,
                secrets,
                &http.render_contributors,
                &http.store.state_dir,
                http.provisioner.as_deref(),
                http.systemd.as_deref(),
                skip_exec,
            )?;
            // best-effort: append-only audit trail for operator-triggered nginx reload.
            let _ = http.audit.append("admin", "nginx_reload", outcome.ok, None);
            Ok(outcome)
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
        handle_nginx_overview,
        handle_nginx_sites_commit,
        handle_nginx_rendered,
        handle_nginx_test,
        handle_nginx_reload,
    ),
    components(schemas(
        NginxCertificatesSummary,
        NginxOverviewResponse,
        NginxSitesCommitRequest,
        NginxSitesCommitResponse,
        NginxRenderedQuery,
        NginxRenderedResponse,
        NginxTestRequest,
        NginxTestResponse,
        NginxReloadResponse,
        EdgeConfig,
        EdgeSite,
        EdgeSiteKind,
        EdgeCertRef,
        EdgeLogPolicy,
        EdgeLocation,
        EdgeMatchKind,
        EdgeResponseHeader,
        LoopbackProxyProfile,
        LoopbackProxyProtocol,
        EdgeBackend,
        EdgeEdit,
        Effective443RouteMap,
        Effective443Route,
        EffectiveRouteSource,
        RouteConflict,
        RouteConflictSeverity,
        RouteConflictKind,
    ))
)]
pub struct WebServicesApiDoc;

pub struct WebServicesHttpContributor {
    domain: Arc<WebServicesDomain>,
}

impl WebServicesHttpContributor {
    pub fn new(domain: Arc<WebServicesDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for WebServicesHttpContributor {
    fn id(&self) -> &'static str {
        "dom.web_services"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/web/nginx/overview", get(handle_nginx_overview))
            .route("/web/nginx/sites/commit", post(handle_nginx_sites_commit))
            .route("/web/nginx/rendered", get(handle_nginx_rendered))
            .route("/web/nginx/test", post(handle_nginx_test))
            .route("/web/nginx/reload", post(handle_nginx_reload))
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        WebServicesApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        config::{
            Clients, Distribution, Node, Ports, Reality, Runtime, Tls, Transport, Warp,
            WebServices, Website, Ws, Xhttp,
        },
        ports::UnitStatus,
    };
    use std::{collections::BTreeMap, sync::Mutex};

    struct MockProvisioner {
        captured_path: Mutex<Option<PathBuf>>,
        captured_conf: Mutex<Option<String>>,
        fail_with: Option<String>,
    }

    impl HostProvisionerPort for MockProvisioner {
        fn is_port_available(&self, _: u16) -> bool {
            true
        }
        fn ensure_bootstrap_tls_cert(
            &self,
            _: &Path,
            _: Option<&str>,
        ) -> Result<(PathBuf, PathBuf), DomainError> {
            Ok((PathBuf::new(), PathBuf::new()))
        }
        fn ensure_xray_binary(&self, _: &Path) -> Result<(), DomainError> {
            Ok(())
        }
        fn ensure_nginx_with_h3(&self, _: &Path) -> Result<(), DomainError> {
            Ok(())
        }
        fn test_nginx_config(&self, _: &Path, conf_path: &Path) -> Result<(), DomainError> {
            *self.captured_path.lock().unwrap() = Some(conf_path.to_path_buf());
            let content = std::fs::read_to_string(conf_path).unwrap_or_default();
            *self.captured_conf.lock().unwrap() = Some(content);
            if let Some(msg) = &self.fail_with {
                return Err(DomainError::validation(msg.clone()));
            }
            Ok(())
        }
        fn test_xray_config(&self, _: &Path, _: &Path) -> Result<(), DomainError> {
            Ok(())
        }
        fn write_systemd_unit(&self, _: &str, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockSystemd {
        reloaded: Mutex<Vec<String>>,
        restarted: Mutex<Vec<String>>,
    }

    impl SystemdPort for MockSystemd {
        fn daemon_reload(&self) -> Result<(), DomainError> {
            Ok(())
        }
        fn status(&self, unit: &str) -> Result<UnitStatus, DomainError> {
            Ok(UnitStatus {
                name: unit.to_owned(),
                load_state: "loaded".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                main_pid: Some(1234),
                enabled: true,
            })
        }
        fn restart(&self, unit: &str) -> Result<(), DomainError> {
            self.restarted.lock().unwrap().push(unit.to_owned());
            Ok(())
        }
        fn reload(&self, unit: &str) -> Result<(), DomainError> {
            self.reloaded.lock().unwrap().push(unit.to_owned());
            Ok(())
        }
        fn stop(&self, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
        fn enable(&self, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
        fn disable(&self, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    fn test_cfg_and_secrets() -> (Config, Secrets) {
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "speedtest.example.com".into(),
                aliases: vec![],
                reality_domain: "files.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: "2001:db8::10".into(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/dmit/domain".into(),
                ip_cert_dir: "/etc/ssl/dmit/ip".into(),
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
                fingerprint_weights: BTreeMap::from([("chrome".into(), 5)]),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: Some(Distribution {
                enabled: true,
                ..Default::default()
            }),
            cn_warp: None,
            web_services: Some(WebServices::default_managed(true)),
            management: None,
            auth_portal: None,
            shared_console: true,
            preset: Some("dmit".into()),
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        (cfg, secrets)
    }

    #[test]
    fn draft_edge_test_renders_draft_site_and_cleans_up_temp_file() {
        let (cfg, secrets) = test_cfg_and_secrets();
        let mut draft = adapt_legacy_v1_to_edge(&cfg);
        draft.materialized_edge = false; // Must be forced to true during draft test
        draft.sites.push(EdgeSite {
            id: Uuid::new_v4(),
            enabled: true,
            name: "Custom Draft App".into(),
            hostnames: vec!["draft-app.example.com".into()],
            certificate_ref: EdgeCertRef::Domain,
            site_kind: EdgeSiteKind::Custom,
            attach_shared_inbounds: false,
            http3_alt_svc: true,
            log_policy: EdgeLogPolicy::Standard,
            locations: vec![EdgeLocation {
                id: Uuid::new_v4(),
                enabled: true,
                match_kind: EdgeMatchKind::Prefix,
                path: "/".into(),
                backend: EdgeBackend::Status {
                    code: 204,
                    body: None,
                    content_type: None,
                },
                custom_headers: vec![],
                ip_allow: vec![],
                ip_deny: vec![],
                gzip_override: None,
            }],
        });

        let tmp_state = std::env::temp_dir().join(format!("nodectl-web-test-{}", Uuid::new_v4()));
        let provisioner = MockProvisioner {
            captured_path: Mutex::new(None),
            captured_conf: Mutex::new(None),
            fail_with: None,
        };
        let contributors: Vec<Arc<dyn RenderContributor>> =
            vec![Arc::new(WebServicesDomain::new())];

        let resp = execute_nginx_test(
            cfg,
            secrets,
            Some(draft),
            &contributors,
            &tmp_state,
            Some(&provisioner),
            false,
        )
        .unwrap();

        assert!(resp.ok);
        assert_eq!(resp.source, "draft");
        assert!(!resp.skipped);

        let rendered_conf = provisioner.captured_conf.lock().unwrap().clone().unwrap();
        assert!(rendered_conf.contains("server_name draft-app.example.com;"));

        // RAII TempFileGuard must have deleted the temp config file after execute_nginx_test returned.
        let tmp_file = provisioner.captured_path.lock().unwrap().clone().unwrap();
        assert!(
            !tmp_file.exists(),
            "temp nginx -t config must be cleaned up"
        );
        let _ = std::fs::remove_dir_all(&tmp_state);
    }

    #[test]
    fn nginx_reload_runs_preflight_and_reloads_only_nginx_without_xray_restart() {
        let (cfg, secrets) = test_cfg_and_secrets();
        let tmp_state = std::env::temp_dir().join(format!("nodectl-web-reload-{}", Uuid::new_v4()));
        let contributors: Vec<Arc<dyn RenderContributor>> =
            vec![Arc::new(WebServicesDomain::new())];

        // 1. Failing preflight must abort before systemd reload.
        let bad_prov = MockProvisioner {
            captured_path: Mutex::new(None),
            captured_conf: Mutex::new(None),
            fail_with: Some("syntax error near line 42".into()),
        };
        let sd_fail = MockSystemd::default();
        let fail_resp = execute_nginx_reload(
            cfg.clone(),
            secrets.clone(),
            &contributors,
            &tmp_state,
            Some(&bad_prov),
            Some(&sd_fail),
            false,
        )
        .unwrap();
        assert!(!fail_resp.ok);
        assert!(!fail_resp.preflight_ok);
        assert!(!fail_resp.reloaded);
        assert!(sd_fail.reloaded.lock().unwrap().is_empty());

        // 2. Passing preflight reloads ONLY "nginx" with zero restarts.
        let ok_prov = MockProvisioner {
            captured_path: Mutex::new(None),
            captured_conf: Mutex::new(None),
            fail_with: None,
        };
        let sd_ok = MockSystemd::default();
        let ok_resp = execute_nginx_reload(
            cfg,
            secrets,
            &contributors,
            &tmp_state,
            Some(&ok_prov),
            Some(&sd_ok),
            false,
        )
        .unwrap();
        assert!(ok_resp.ok);
        assert!(ok_resp.preflight_ok);
        assert!(ok_resp.reloaded);
        assert_eq!(*sd_ok.reloaded.lock().unwrap(), vec!["nginx".to_owned()]);
        assert!(sd_ok.restarted.lock().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&tmp_state);
    }
}
