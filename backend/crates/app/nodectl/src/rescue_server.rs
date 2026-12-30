#![forbid(unsafe_code)]

//! Pre-release authenticated break-glass rescue HTTP/1.1 server (`#[cfg(feature = "pre-release-rescue")]`).
//!
//! Exposes strictly 5 allowlisted recovery endpoints authenticated by constant-time
//! SHA-256 verification of `X-Rescue-Token` against `/etc/nodectl/rescue.json` (`0600`)
//! with per-IP sliding-window rate limiting and zero arbitrary shell execution.

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nodectl_assemble::Assembly;
use nodectl_contracts::AdminUnitSpec;
use nodectl_kernel::{DomainError, ErrorCode, fs_atomic::atomic_write};
use nodectl_sys_host::{
    rescue::{
        RescueAuthError, RescueRateLimiter, load_rescue_config, normalize_exe_path, now_unix_secs,
        parse_version_triple, resolve_installed_binary_path, rollback_previous_binary,
    },
    self_update::validate_release_tag,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::net::TcpListener;

const DIRTY_JOURNAL_FILES: &[&str] = &[
    "transaction.json",
    "deployment.json",
    "uninstall.json",
    "admin-input.json",
];

const STATUS_UNITS: &[&str] = &[
    "nodectl-admin",
    "nodectl-rescue",
    "nginx",
    "xray",
    "nodectl-share",
    "nodectl-proxy-access",
];

pub struct RescueServerState {
    pub app: Arc<Assembly>,
    pub rescue_config_path: PathBuf,
    pub rate_limiter: RescueRateLimiter,
    pub mutation_in_flight: AtomicBool,
}

struct MutationInFlightGuard(Arc<RescueServerState>);

impl Drop for MutationInFlightGuard {
    fn drop(&mut self) {
        self.0.mutation_in_flight.store(false, Ordering::Release);
    }
}

impl RescueServerState {
    fn try_acquire_mutation_guard(self: &Arc<Self>) -> Result<MutationInFlightGuard, DomainError> {
        if self
            .mutation_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "another rescue mutation is already in progress",
            ));
        }
        Ok(MutationInFlightGuard(Arc::clone(self)))
    }
}

fn parse_exec_flag(exec_line: &str, flag: &str) -> Option<String> {
    let tokens: Vec<&str> = exec_line.split_whitespace().collect();
    tokens
        .windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].to_owned())
}

#[derive(Deserialize)]
struct UpgradeRequest {
    version: String,
    #[serde(default)]
    clear_dirty_journals: bool,
}

#[derive(Deserialize)]
struct LogsQuery {
    #[serde(default = "default_log_source")]
    source: String,
    #[serde(default = "default_log_lines")]
    lines: usize,
}

fn default_log_source() -> String {
    "journal:nodectl-admin".to_owned()
}

const fn default_log_lines() -> usize {
    120
}

fn auth_error_response(err: RescueAuthError) -> Response {
    let status = StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::UNAUTHORIZED);
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "code": err.code_str(),
        })),
    )
        .into_response()
}

fn domain_error_response(err: &DomainError) -> Response {
    let status = match err.code {
        nodectl_kernel::ErrorCode::InvalidInput | nodectl_kernel::ErrorCode::ValidationFailed => {
            StatusCode::BAD_REQUEST
        }
        nodectl_kernel::ErrorCode::NotFound => StatusCode::NOT_FOUND,
        nodectl_kernel::ErrorCode::PolicyViolation => StatusCode::FORBIDDEN,
        nodectl_kernel::ErrorCode::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "code": err.code.as_str(),
        })),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn authenticate_request(
    state: &RescueServerState,
    peer_ip: std::net::IpAddr,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let now = Instant::now();
    if !state.rate_limiter.check_allowed(peer_ip, now) {
        return Err(auth_error_response(RescueAuthError::RateLimited));
    }
    let cfg = match load_rescue_config(&state.rescue_config_path) {
        Ok(cfg) => cfg,
        Err(_) => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "code": "RESCUE_CONFIG_UNAVAILABLE",
                })),
            )
                .into_response());
        }
    };
    let provided = headers.get("x-rescue-token").and_then(|v| v.to_str().ok());
    state
        .rate_limiter
        .authenticate(peer_ip, now, &cfg, provided, now_unix_secs())
        .map_err(auth_error_response)
}

async fn handle_status(
    State(state): State<Arc<RescueServerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authenticate_request(&state, peer.ip(), &headers) {
        return resp;
    }
    let app = Arc::clone(&state.app);
    let result = tokio::task::spawn_blocking(move || {
        let dirty_journals: Vec<&'static str> = DIRTY_JOURNAL_FILES
            .iter()
            .copied()
            .filter(|name| app.store.state_dir.join(name).exists())
            .collect();
        let current_release = app.store.pointer_raw("current").ok().flatten();
        let mut units_active = BTreeMap::new();
        for &unit in STATUS_UNITS {
            let active = if cfg!(target_os = "linux") {
                app.systemd
                    .status(unit)
                    .map(|s| s.active_state == "active")
                    .unwrap_or(false)
            } else {
                false
            };
            units_active.insert(unit, active);
        }
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "dirty_journals": dirty_journals,
            "current_release": current_release,
            "units_active": units_active,
        })
    })
    .await;

    match result {
        Ok(payload) => (StatusCode::OK, Json(payload)).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "code": "INTERNAL_ERROR" })),
        )
            .into_response(),
    }
}

async fn handle_recover(
    State(state): State<Arc<RescueServerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authenticate_request(&state, peer.ip(), &headers) {
        return resp;
    }
    let guard = match state.try_acquire_mutation_guard() {
        Ok(g) => g,
        Err(err) => return domain_error_response(&err),
    };
    let app = Arc::clone(&state.app);
    match tokio::task::spawn_blocking(move || {
        let _guard = guard;
        app.deploy.recover()
    })
    .await
    {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)).into_response(),
        Ok(Err(err)) => domain_error_response(&err),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "code": "INTERNAL_ERROR" })),
        )
            .into_response(),
    }
}

async fn handle_upgrade(
    State(state): State<Arc<RescueServerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<UpgradeRequest>,
) -> Response {
    if let Err(resp) = authenticate_request(&state, peer.ip(), &headers) {
        return resp;
    }
    let guard = match state.try_acquire_mutation_guard() {
        Ok(g) => g,
        Err(err) => return domain_error_response(&err),
    };
    let app = Arc::clone(&state.app);
    let outcome = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, DomainError> {
        let _guard = guard;
        let switch_marker = app.store.state_dir.join("admin/version-switch.json");
        if switch_marker.exists() {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "another version switch is already in progress (admin/version-switch.json exists)",
            ));
        }

        let raw_ver = req.version.trim();
        if raw_ver.is_empty() {
            return Err(DomainError::validation("upgrade version is required"));
        }
        let target_tag = if raw_ver.starts_with('v') {
            raw_ver.to_owned()
        } else {
            format!("v{raw_ver}")
        };
        validate_release_tag(&target_tag)?;

        let mut cleared_journals = if req.clear_dirty_journals {
            app.deploy.recover()?.cleared_journals
        } else {
            Vec::new()
        };
        if req.clear_dirty_journals {
            let shared_console_marker = app.store.state_dir.join("admin/shared-console.json");
            if shared_console_marker.exists() {
                std::fs::remove_file(&shared_console_marker)
                    .map_err(|e| DomainError::io("remove admin/shared-console.json", e))?;
                cleared_journals.push("admin/shared-console.json".to_owned());
            }
        }
        let static_root = PathBuf::from(Assembly::default_admin_static_root());
        let noop_observer =
            |_step: &str, _status: nodectl_contracts::JobStepStatus, _detail: Option<&str>| {};

        let staged = app.self_updater.verify_and_stage_release(
            &target_tag,
            &app.store.config_dir,
            &app.store.state_dir,
            &noop_observer,
        )?;
        let receipt = app
            .self_updater
            .swap_binary_and_record_backup(&staged, &static_root)?;
        let plan = app.admin_install_archive(&staged.archive_path, &static_root, true)?;
        if cfg!(target_os = "linux") {
            let snapshot_dir = app.store.state_dir.join("admin/rollback-snapshots");
            let unit_path = Path::new("/etc/systemd/system/nodectl-admin.service");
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
                parse_version_triple(&staged.target_version).is_none_or(|v| v >= (0, 24, 0));

            if let Some(prev_unit) = existing.as_deref() {
                let _ = std::fs::create_dir_all(&snapshot_dir);
                atomic_write(
                    &snapshot_dir.join("nodectl-admin.service"),
                    prev_unit.as_bytes(),
                )?;
            }
            let installed_bin = normalize_exe_path(receipt.installed_binary.clone());
            let installed_bin_str = if installed_bin.as_os_str().is_empty() {
                resolve_installed_binary_path().display().to_string()
            } else {
                installed_bin.display().to_string()
            };
            let healed_unit = app.render_admin_service_unit_for_version(
                &AdminUnitSpec {
                    nodectl_binary: installed_bin_str,
                    config_dir: app.store.config_dir.display().to_string(),
                    state_dir: app.store.state_dir.display().to_string(),
                    static_dir: plan.asset_prefix.clone(),
                    listen,
                    origin_arg,
                    tls_cert,
                    tls_key,
                },
                notify_capable,
            );
            if existing.as_deref() != Some(healed_unit.as_str()) {
                app.provisioner
                    .write_systemd_unit("nodectl-admin.service", &healed_unit)?;
            }

            let shared_path = Path::new("/etc/nodectl-admin/shared.d/console.conf");
            if shared_path.is_file()
                && let Ok((cfg, _)) = app.store.load_raw_inputs()
                && cfg.shared_console
            {
                if let Ok(prev_conf) = std::fs::read(shared_path) {
                    let _ = std::fs::create_dir_all(&snapshot_dir);
                    atomic_write(&snapshot_dir.join("console.conf"), &prev_conf)?;
                }
                let shared_conf = app.render_shared_nginx_conf(
                    &cfg.node.domain,
                    &plan.asset_prefix,
                    &plan.csp_script_hashes,
                );
                app.provisioner
                    .install_host_file(shared_path, shared_conf.as_bytes(), 0o644)?;
            }
        }
        app.self_updater.schedule_restart_with_rollback(
            &receipt,
            &app.store.config_dir,
            &app.store.state_dir,
            &staged.stage_dir,
            &static_root,
        )?;

        Ok(serde_json::json!({
            "ok": true,
            "target_tag": receipt.target_tag,
            "from_version": receipt.from_version,
            "to_version": receipt.to_version,
            "cleared_journals": cleared_journals,
        }))
    })
    .await;

    match outcome {
        Ok(Ok(payload)) => (StatusCode::OK, Json(payload)).into_response(),
        Ok(Err(err)) => domain_error_response(&err),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "code": "INTERNAL_ERROR" })),
        )
            .into_response(),
    }
}

async fn handle_rollback_binary(
    State(state): State<Arc<RescueServerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authenticate_request(&state, peer.ip(), &headers) {
        return resp;
    }
    let guard = match state.try_acquire_mutation_guard() {
        Ok(g) => g,
        Err(err) => return domain_error_response(&err),
    };
    let app = Arc::clone(&state.app);
    let outcome = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let switch_marker = app.store.state_dir.join("admin/version-switch.json");
        if switch_marker.exists() {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "another version switch is already in progress (admin/version-switch.json exists)",
            ));
        }
        let dest = resolve_installed_binary_path();
        let static_root = PathBuf::from(Assembly::default_admin_static_root());
        rollback_previous_binary(
            Path::new("/usr/local/lib/nodectl/versions"),
            &dest,
            &static_root,
            &app.store.state_dir,
            Some(app.systemd.as_ref()),
        )
    })
    .await;

    match outcome {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)).into_response(),
        Ok(Err(err)) => domain_error_response(&err),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "code": "INTERNAL_ERROR" })),
        )
            .into_response(),
    }
}

async fn handle_logs(
    State(state): State<Arc<RescueServerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<LogsQuery>,
) -> Response {
    if let Err(resp) = authenticate_request(&state, peer.ip(), &headers) {
        return resp;
    }
    let app = Arc::clone(&state.app);
    let outcome = tokio::task::spawn_blocking(move || {
        let mut units = app.managed_systemd_units.clone();
        if !units.iter().any(|u| u == "nodectl-rescue") {
            units.push("nodectl-rescue".to_owned());
        }
        app.host_diagnostics_port.read_logs(
            &query.source,
            query.lines.clamp(1, 500),
            &app.store.config_dir,
            &app.store.state_dir,
            &units,
        )
    })
    .await;

    match outcome {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)).into_response(),
        Ok(Err(err)) => domain_error_response(&err),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "code": "INTERNAL_ERROR" })),
        )
            .into_response(),
    }
}

pub fn build_rescue_router(state: Arc<RescueServerState>) -> Router {
    Router::new()
        .route("/rescue/status", get(handle_status))
        .route("/rescue/recover", post(handle_recover))
        .route("/rescue/upgrade", post(handle_upgrade))
        .route("/rescue/rollback-binary", post(handle_rollback_binary))
        .route("/rescue/logs", get(handle_logs))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match &mut sigterm {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Bind and run the independent minimal rescue HTTP/1.1 server with `sd-notify`
/// `Ready`, `Watchdog`, and `Stopping` lifecycle notifications.
pub async fn serve_rescue(app: Assembly, rescue_config_path: PathBuf) -> anyhow::Result<()> {
    let cfg = load_rescue_config(&rescue_config_path)?;
    let listener = TcpListener::bind(&cfg.listen).await?;

    let state = Arc::new(RescueServerState {
        app: Arc::new(app),
        rescue_config_path,
        rate_limiter: RescueRateLimiter::default(),
        mutation_in_flight: AtomicBool::new(false),
    });
    let router = build_rescue_router(Arc::clone(&state));

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(());
        let _ = drain_tx.send(());
    });

    let watchdog = crate::systemd_notify_ready_and_watchdog();
    let server = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
            crate::systemd_notify_stopping(watchdog);
        }),
    );

    tokio::pin!(server);
    tokio::select! {
        res = &mut server => {
            res?;
        }
        _ = drain_rx => {
            match tokio::time::timeout(std::time::Duration::from_secs(10), server).await {
                Ok(res) => res?,
                Err(_) => {
                    // Bounded graceful drain elapsed; proceed directly to kernel host teardown.
                }
            }
        }
    }

    let _ = state
        .app
        .stop_kernel_host(std::time::Duration::from_secs(5));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use nodectl_sys_host::rescue::init_rescue_config;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn rescue_status_enforces_token_auth_and_returns_diagnostics_when_valid() {
        let tmp =
            std::env::temp_dir().join(format!("nodectl-rescue-http-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let rescue_cfg_path = tmp.join("rescue.json");
        let (_cfg, token) = init_rescue_config(&rescue_cfg_path, 24, "127.0.0.1:9089").unwrap();

        let app = Assembly::build(tmp.join("cfg"), tmp.join("state")).unwrap();
        let state = Arc::new(RescueServerState {
            app: Arc::new(app),
            rescue_config_path: rescue_cfg_path.clone(),
            rate_limiter: RescueRateLimiter::default(),
            mutation_in_flight: AtomicBool::new(false),
        });
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);

        // Missing token -> 401
        let resp_missing = handle_status(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(resp_missing.status(), StatusCode::UNAUTHORIZED);

        // Wrong token -> 401
        let mut wrong_headers = HeaderMap::new();
        wrong_headers.insert("x-rescue-token", HeaderValue::from_static("wrong-token"));
        let resp_wrong =
            handle_status(State(Arc::clone(&state)), ConnectInfo(peer), wrong_headers).await;
        assert_eq!(resp_wrong.status(), StatusCode::UNAUTHORIZED);

        // Valid token -> 200
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert("x-rescue-token", HeaderValue::from_str(&token).unwrap());
        let resp_ok = handle_status(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
        )
        .await;
        assert_eq!(resp_ok.status(), StatusCode::OK);

        // Shared mutation_in_flight lock -> 409 Conflict across upgrade, rollback-binary, and recover
        state.mutation_in_flight.store(true, Ordering::Release);
        let resp_conflict = handle_upgrade(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
            Json(UpgradeRequest {
                version: "0.25.0".into(),
                clear_dirty_journals: false,
            }),
        )
        .await;
        assert_eq!(resp_conflict.status(), StatusCode::CONFLICT);
        let resp_rb_conflict = handle_rollback_binary(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
        )
        .await;
        assert_eq!(resp_rb_conflict.status(), StatusCode::CONFLICT);
        let resp_rec_conflict = handle_recover(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
        )
        .await;
        assert_eq!(resp_rec_conflict.status(), StatusCode::CONFLICT);
        state.mutation_in_flight.store(false, Ordering::Release);

        // Invalid version must fail BEFORE clearing dirty journals or shared-console.json!
        let shared_console_marker = state.app.store.state_dir.join("admin/shared-console.json");
        std::fs::create_dir_all(shared_console_marker.parent().unwrap()).unwrap();
        std::fs::write(&shared_console_marker, b"{}").unwrap();
        let resp_bad_ver = handle_upgrade(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
            Json(UpgradeRequest {
                version: "not-a-semver".into(),
                clear_dirty_journals: true,
            }),
        )
        .await;
        assert_eq!(resp_bad_ver.status(), StatusCode::BAD_REQUEST);
        assert!(
            shared_console_marker.exists(),
            "invalid upgrade version must not clear admin/shared-console.json"
        );

        // Existing version-switch.json -> 409 Conflict on both upgrade and rollback-binary
        let switch_marker = state.app.store.state_dir.join("admin/version-switch.json");
        std::fs::create_dir_all(switch_marker.parent().unwrap()).unwrap();
        std::fs::write(&switch_marker, b"{}").unwrap();
        let resp_marker_conflict = handle_upgrade(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
            Json(UpgradeRequest {
                version: "0.25.0".into(),
                clear_dirty_journals: false,
            }),
        )
        .await;
        assert_eq!(resp_marker_conflict.status(), StatusCode::CONFLICT);
        let resp_rb_marker_conflict = handle_rollback_binary(
            State(Arc::clone(&state)),
            ConnectInfo(peer),
            ok_headers.clone(),
        )
        .await;
        assert_eq!(resp_rb_marker_conflict.status(), StatusCode::CONFLICT);

        // Rate-limiter check runs BEFORE reading rescue.json from disk.
        let throttled_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)), 40001);
        let now = Instant::now();
        for _ in 0..nodectl_sys_host::rescue::RESCUE_MAX_ATTEMPTS_PER_MIN {
            state.rate_limiter.record_failure(throttled_peer.ip(), now);
        }
        std::fs::remove_file(&rescue_cfg_path).unwrap();
        let resp_rate_limited = handle_status(
            State(Arc::clone(&state)),
            ConnectInfo(throttled_peer),
            ok_headers,
        )
        .await;
        assert_eq!(resp_rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
