#![forbid(unsafe_code)]

//! Thin single-binary CLI entrypoint for `nodectl`.
//!
//! Zero HTTP/TLS/openssl/systemd implementation details here: parses CLI arguments,
//! adapts stdin for `PromptPort`, and delegates all lifecycle work to `Assembly`.

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use nodectl_assemble::Assembly;
use nodectl_contracts::{
    AdminUnitSpec, NodePhase, TlsBootstrapMode,
    api_dto::SetupInitRequest,
    ports::{PromptPort, SetupPort},
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::ClientExportFormat;
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[cfg(feature = "pre-release-rescue")]
mod rescue_server;

/// Notify systemd `READY=1` and spawn a periodic `WATCHDOG=1` pinger at `interval / 2`
/// whenever `WATCHDOG_USEC` is enabled by the service manager.
pub(crate) fn systemd_notify_ready_and_watchdog() -> Option<tokio::task::JoinHandle<()>> {
    #[cfg(unix)]
    {
        // best-effort: no-op when not launched under systemd Type=notify.
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
        if let Some(interval) = sd_notify::watchdog_enabled() {
            let half = (interval / 2).max(std::time::Duration::from_secs(1));
            return Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(half);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticker.tick().await;
                    let _ = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]);
                }
            }));
        }
    }
    None
}

/// Abort any active watchdog pinger and notify systemd `STOPPING=1` before draining in-flight work.
pub(crate) fn systemd_notify_stopping(watchdog: Option<tokio::task::JoinHandle<()>>) {
    if let Some(handle) = watchdog {
        handle.abort();
    }
    #[cfg(unix)]
    {
        // best-effort: inform systemd that graceful drain has started.
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    }
}

fn make_systemd_lifecycle_hooks() -> (
    impl FnOnce() + Send + 'static,
    impl FnOnce() + Send + 'static,
) {
    let slot: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let ready_slot = Arc::clone(&slot);
    let on_ready = move || {
        let handle = systemd_notify_ready_and_watchdog();
        if let Ok(mut guard) = ready_slot.lock() {
            *guard = handle;
        }
    };
    let on_stopping = move || {
        let handle = slot.lock().ok().and_then(|mut g| g.take());
        systemd_notify_stopping(handle);
    };
    (on_ready, on_stopping)
}

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, default_value = nodectl_preset_dmit::DEFAULT_CONFIG_DIR, global = true)]
    config_dir: PathBuf,
    #[arg(long, default_value = nodectl_preset_dmit::DEFAULT_STATE_DIR, global = true)]
    state_dir: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliExportFormat {
    Xray,
    Mihomo,
    All,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliTlsMode {
    CloudflareAuto,
    ManualHttp01,
    ConfigOnly,
}

impl From<CliTlsMode> for TlsBootstrapMode {
    fn from(value: CliTlsMode) -> Self {
        match value {
            CliTlsMode::CloudflareAuto => Self::CloudflareAuto,
            CliTlsMode::ManualHttp01 => Self::ManualHttp01,
            CliTlsMode::ConfigOnly => Self::ConfigOnly,
        }
    }
}

#[derive(Subcommand)]
enum AdminAction {
    Init,
    ResetToken,
    ResetPassword {
        #[arg(long, default_value = "admin")]
        username: String,
        #[arg(long)]
        password: String,
    },
    IssueClaim,
    Install {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long, default_value = Assembly::default_admin_static_root())]
        static_root: PathBuf,
        #[arg(long)]
        execute: bool,
    },
    Serve {
        #[arg(long, default_value = "same-host")]
        origin: String,
        #[arg(long)]
        development: bool,
        #[arg(long, default_value = "127.0.0.1:9080")]
        listen: String,
        #[arg(long)]
        static_dir: Option<PathBuf>,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
    },
    Openapi,
}

#[derive(Subcommand)]
enum ShareAction {
    Status,
    Rotate,
    Reveal,
    Revoke,
    Serve {
        #[arg(long, default_value = "/run/nodectl-share/api.sock")]
        socket: PathBuf,
        #[arg(long)]
        from_systemd: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliCnRoutePhase {
    Prepare,
    Ready,
    Block,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliDoctorProfile {
    PostUpdate,
    Full,
}

impl CliDoctorProfile {
    const fn as_str(self) -> &'static str {
        match self {
            Self::PostUpdate => "post-update",
            Self::Full => "full",
        }
    }
}

#[derive(Subcommand)]
enum WebAction {
    /// Show managed camouflage website URLs without printing credentials.
    Status,
    /// Reveal the saved initial OpenList administrator password on /dev/tty.
    Reveal,
}

#[derive(Subcommand)]
enum Action {
    /// Print JSON Schema for node.toml.
    Schema,
    /// List registered deployment presets and their default policies.
    Presets,
    /// Manage deployed camouflage websites (Network Lab / LibreSpeed / OpenList).
    Web {
        #[command(subcommand)]
        action: WebAction,
    },
    /// Internal fail-closed dual-stack RPDB lifecycle for the isolated CN WARP tunnel.
    #[command(hide = true)]
    CnRoute {
        #[arg(value_enum)]
        phase: CliCnRoutePhase,
        #[arg(long)]
        interface: String,
        #[arg(long)]
        table: u32,
        #[arg(long)]
        priority: u32,
        #[arg(long)]
        mark: u32,
    },
    /// Host bootstrap handoff invoked by `install.sh` (publishes /nc/ assets, starts setup UI or upgrades).
    Bootstrap {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long, alias = "port")]
        bootstrap_port: Option<u16>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, default_value = Assembly::default_admin_static_root())]
        static_root: PathBuf,
    },
    /// Execute registered certificate renewal hooks (invoked by acme.sh --reloadcmd).
    RenewHook,
    /// Initialize node configuration with minimal inputs (domain required; IPs & preset defaults auto-filled).
    Setup {
        #[arg(long)]
        domain: String,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        reality_domain: Option<String>,
        #[arg(long)]
        ipv4: Option<String>,
        #[arg(long)]
        ipv6: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        acme_email: Option<String>,
        #[arg(long, value_enum, default_value = "config-only")]
        tls_mode: CliTlsMode,
        #[arg(long, action = clap::ArgAction::Set)]
        warp: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        cn_warp: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        web_services: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        vless_encryption: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        distribution: Option<bool>,
        #[arg(long)]
        execute: bool,
    },
    /// Streamlined interactive preset setup (domain-only when IP auto-detect succeeds).
    Deploy {
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        wizard: bool,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        execute: bool,
    },
    Validate,
    Render,
    /// Render and run transactional preflight + adapter/config checks.
    Check,
    /// Transactionally apply current configuration with automatic backup and LIFO rollback.
    Apply {
        #[arg(long)]
        dry_run: bool,
    },
    /// Transactionally roll back to a previously rendered release snapshot.
    Rollback {
        release: String,
    },
    /// Recover from interrupted transaction/deployment journals and restore last good state.
    Recover,
    Diff {
        release: String,
    },
    ExportClients {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, value_enum, default_value = "xray")]
        format: CliExportFormat,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    Share {
        #[command(subcommand)]
        action: ShareAction,
    },
    /// Check for signed GitHub releases and perform verified in-place self-updates.
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// Verify node health, admin unit/socket consistency, and WebUI/CSP manifest integrity.
    Doctor {
        #[arg(long, value_enum, default_value = "post-update")]
        profile: CliDoctorProfile,
        #[arg(long)]
        json: bool,
    },
    /// Initialize pre-release break-glass rescue plane (`0600` hashed token + `nodectl-rescue.service`).
    #[cfg(feature = "pre-release-rescue")]
    RescueInit {
        #[arg(long, default_value_t = 72)]
        ttl_hours: u64,
        #[arg(long, default_value = nodectl_sys_host::rescue::DEFAULT_RESCUE_LISTEN)]
        listen: String,
        #[arg(long, default_value = nodectl_sys_host::rescue::DEFAULT_RESCUE_CONFIG_PATH)]
        config: PathBuf,
    },
    /// Disable and remove the pre-release break-glass rescue plane and its systemd unit.
    #[cfg(feature = "pre-release-rescue")]
    RescueDisable {
        #[arg(long, default_value = nodectl_sys_host::rescue::DEFAULT_RESCUE_CONFIG_PATH)]
        config: PathBuf,
    },
    /// Run the independent minimal pre-release rescue HTTP/1.1 server.
    #[cfg(feature = "pre-release-rescue")]
    RescueServe {
        #[arg(long, default_value = nodectl_sys_host::rescue::DEFAULT_RESCUE_CONFIG_PATH)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum UpdateAction {
    /// Query GitHub Releases for newer stable versions.
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Download, Cosign-verify, validate, and apply a release update (dry-run unless --execute).
    Apply {
        #[arg(long)]
        version: Option<String>,
        #[arg(long, default_value = Assembly::default_admin_static_root())]
        static_root: PathBuf,
        #[arg(long)]
        execute: bool,
    },
}

struct StdinPromptPort;

impl PromptPort for StdinPromptPort {
    fn text(&self, label: &str, default: Option<&str>) -> Result<String, DomainError> {
        let mut stdout = io::stdout();
        match default {
            Some(d) => write!(stdout, "{label} [{d}]: "),
            None => write!(stdout, "{label}: "),
        }
        .map_err(|e| DomainError::io("write prompt", e))?;
        stdout
            .flush()
            .map_err(|e| DomainError::io("flush prompt", e))?;
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| DomainError::io("read prompt", e))?;
        let trimmed = line.trim();
        if trimmed.is_empty()
            && let Some(d) = default
        {
            return Ok(d.to_owned());
        }
        if trimmed.is_empty() {
            return Err(DomainError::validation(format!(
                "missing value for `{label}`"
            )));
        }
        Ok(trimmed.to_owned())
    }

    fn secret(&self, label: &str) -> Result<String, DomainError> {
        self.text(label, None)
    }

    fn confirm(&self, label: &str, default: bool) -> Result<bool, DomainError> {
        let hint = if default { "Y/n" } else { "y/N" };
        let raw = self.text(
            &format!("{label} ({hint})"),
            Some(if default { "y" } else { "n" }),
        )?;
        Ok(matches!(
            raw.to_ascii_lowercase().as_str(),
            "y" | "yes" | "true" | "1"
        ))
    }
}

fn parse_exec_flag(exec_line: &str, flag: &str) -> Option<String> {
    let tokens: Vec<&str> = exec_line.split_whitespace().collect();
    tokens
        .windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].to_owned())
}

fn check_webui_and_csp(
    static_dir: &std::path::Path,
    shared_console: bool,
    shared_conf_path: &std::path::Path,
) -> nodectl_contracts::spi::HealthCheck {
    if !static_dir.is_dir() {
        return nodectl_contracts::spi::HealthCheck {
            component: "webui_manifest_and_csp".into(),
            ok: !shared_console,
            summary: format!("static directory `{}` absent", static_dir.display()),
        };
    }
    let has_entry =
        static_dir.join("200.html").is_file() || static_dir.join("index.html").is_file();
    if !has_entry {
        return nodectl_contracts::spi::HealthCheck {
            component: "webui_manifest_and_csp".into(),
            ok: false,
            summary: format!("missing 200.html/index.html in `{}`", static_dir.display()),
        };
    }
    let manifest_path = static_dir
        .parent()
        .map(|p| p.join("webui-manifest.json"))
        .filter(|p| p.is_file())
        .or_else(|| {
            let p = static_dir.join("webui-manifest.json");
            p.is_file().then_some(p)
        });
    if let Some(mp) = &manifest_path
        && std::fs::read(mp)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_none()
    {
        return nodectl_contracts::spi::HealthCheck {
            component: "webui_manifest_and_csp".into(),
            ok: false,
            summary: format!("corrupt webui-manifest.json at `{}`", mp.display()),
        };
    }
    let hashes = Assembly::compute_static_dir_csp_hashes(static_dir);
    if shared_console && shared_conf_path.is_file() {
        let Ok(conf_text) = std::fs::read_to_string(shared_conf_path) else {
            return nodectl_contracts::spi::HealthCheck {
                component: "webui_manifest_and_csp".into(),
                ok: false,
                summary: format!(
                    "unable to read shared console config `{}`",
                    shared_conf_path.display()
                ),
            };
        };
        let missing: Vec<&String> = hashes
            .iter()
            .filter(|h| !conf_text.contains(h.as_str()))
            .collect();
        if !missing.is_empty() {
            return nodectl_contracts::spi::HealthCheck {
                component: "webui_manifest_and_csp".into(),
                ok: false,
                summary: format!(
                    "CSP hash mismatch in {}: {} hash(es) missing",
                    shared_conf_path.display(),
                    missing.len()
                ),
            };
        }
    }
    nodectl_contracts::spi::HealthCheck {
        component: "webui_manifest_and_csp".into(),
        ok: true,
        summary: format!(
            "static entry verified ({} CSP script hash(es))",
            hashes.len()
        ),
    }
}

fn run_doctor(app: &Assembly, profile: CliDoctorProfile, json_out: bool) -> Result<()> {
    let mut checks: Vec<nodectl_contracts::spi::HealthCheck> = Vec::new();
    checks.push(nodectl_contracts::spi::HealthCheck {
        component: "binary".into(),
        ok: true,
        summary: format!("nodectl v{}", env!("CARGO_PKG_VERSION")),
    });

    let cfg_path = app.store.config_dir.join("node.toml");
    let validated_cfg = if cfg_path.is_file() {
        match app.store.load_validated_inputs() {
            Ok(v) => {
                checks.push(nodectl_contracts::spi::HealthCheck {
                    component: "config_valid".into(),
                    ok: true,
                    summary: format!("valid node.toml for {}", v.config().node.domain),
                });
                Some(v)
            }
            Err(err) => {
                checks.push(nodectl_contracts::spi::HealthCheck {
                    component: "config_valid".into(),
                    ok: false,
                    summary: err.detail,
                });
                None
            }
        }
    } else {
        checks.push(nodectl_contracts::spi::HealthCheck {
            component: "config_valid".into(),
            ok: true,
            summary: "uninitialized (no node.toml yet)".into(),
        });
        None
    };

    let mut effective_static_dir =
        PathBuf::from(format!("{}/current", Assembly::default_admin_static_root()));

    if cfg!(target_os = "linux") {
        let admin_status = app.systemd.status("nodectl-admin");
        let admin_active = admin_status
            .as_ref()
            .is_ok_and(|s| s.active_state == "active");
        checks.push(nodectl_contracts::spi::HealthCheck {
            component: "admin_service".into(),
            ok: admin_active,
            summary: match admin_status {
                Ok(s) => format!("{} ({})", s.active_state, s.sub_state),
                Err(e) => e.detail,
            },
        });

        let unit_path = std::path::Path::new("/etc/systemd/system/nodectl-admin.service");
        if let Ok(unit_raw) = std::fs::read_to_string(unit_path) {
            let exec_line = unit_raw
                .lines()
                .find(|l| l.trim_start().starts_with("ExecStart="))
                .unwrap_or_default();
            let listen = parse_exec_flag(exec_line, "--listen")
                .unwrap_or_else(|| "127.0.0.1:9080".to_owned());
            if let Some(sd) = parse_exec_flag(exec_line, "--static-dir") {
                effective_static_dir = PathBuf::from(sd);
            }
            let cfg_flag = parse_exec_flag(exec_line, "--config-dir");
            let state_flag = parse_exec_flag(exec_line, "--state-dir");
            let dirs_match = cfg_flag
                .as_deref()
                .is_none_or(|d| std::path::Path::new(d) == app.store.config_dir.as_path())
                && state_flag
                    .as_deref()
                    .is_none_or(|d| std::path::Path::new(d) == app.store.state_dir.as_path());

            let probe_addr = listen.replace("0.0.0.0:", "127.0.0.1:");
            let socket_ok = probe_addr
                .parse::<std::net::SocketAddr>()
                .ok()
                .is_some_and(|addr| {
                    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2))
                        .is_ok()
                });
            checks.push(nodectl_contracts::spi::HealthCheck {
                component: "admin_socket_and_unit".into(),
                ok: dirs_match && socket_ok,
                summary: format!("listen={listen} reachable={socket_ok} dirs_match={dirs_match}"),
            });
        }

        if validated_cfg.is_some() && app.store.pointer_raw("current").ok().flatten().is_some() {
            for svc in ["nginx", "xray"] {
                if let Ok(st) = app.systemd.status(svc)
                    && st.load_state == "loaded"
                {
                    checks.push(nodectl_contracts::spi::HealthCheck {
                        component: format!("service:{svc}"),
                        ok: st.active_state == "active",
                        summary: format!("{} ({})", st.active_state, st.sub_state),
                    });
                }
            }
        }
    }

    let shared_console = validated_cfg
        .as_ref()
        .is_some_and(|v| v.config().shared_console);
    checks.push(check_webui_and_csp(
        &effective_static_dir,
        shared_console,
        std::path::Path::new("/etc/nodectl-admin/shared.d/console.conf"),
    ));

    if matches!(profile, CliDoctorProfile::Full)
        && let Ok(suite) = app.host_diagnostics_port.run_probe(
            nodectl_contracts::ports::DiagnosticProbeKind::FullSmoke,
            &app.store.config_dir,
            &app.store.state_dir,
            &app.managed_systemd_units,
        )
    {
        for res in suite.results {
            checks.push(nodectl_contracts::spi::HealthCheck {
                component: format!("probe:{}", res.probe),
                ok: res.ok,
                summary: res.summary,
            });
        }
    }

    let ok = checks.iter().all(|c| c.ok);
    let checked_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let payload = serde_json::json!({
        "profile": profile.as_str(),
        "version": env!("CARGO_PKG_VERSION"),
        "ok": ok,
        "checked_at": checked_at,
        "checks": checks,
    });
    if json_out {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "nodectl doctor ({}) v{}: {}",
            profile.as_str(),
            env!("CARGO_PKG_VERSION"),
            if ok { "OK" } else { "FAILED" }
        );
        for c in payload["checks"].as_array().into_iter().flatten() {
            println!(
                "  [{}] {}: {}",
                if c["ok"].as_bool().unwrap_or(false) {
                    "PASS"
                } else {
                    "FAIL"
                },
                c["component"].as_str().unwrap_or(""),
                c["summary"].as_str().unwrap_or("")
            );
        }
    }
    if !ok {
        anyhow::bail!("doctor checks failed for profile `{}`", profile.as_str());
    }
    Ok(())
}

fn run_bootstrap(
    app: &Assembly,
    archive: &std::path::Path,
    bootstrap_port: Option<u16>,
    domain: Option<String>,
    static_root: &std::path::Path,
) -> Result<()> {
    let plan = app.admin_install_archive(archive, static_root, true)?;
    let phase = app.deploy.node_phase();

    if phase == NodePhase::Active {
        if cfg!(target_os = "linux") {
            let unit_path = std::path::Path::new("/etc/systemd/system/nodectl-admin.service");
            let existing = std::fs::read_to_string(unit_path).ok();
            let exec_line = existing
                .as_deref()
                .and_then(|raw| {
                    raw.lines()
                        .find(|l| l.trim_start().starts_with("ExecStart="))
                })
                .unwrap_or_default();
            let exe =
                std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nodectl"));
            let listen = parse_exec_flag(exec_line, "--listen")
                .unwrap_or_else(|| "127.0.0.1:9080".to_owned());
            let origin_arg =
                parse_exec_flag(exec_line, "--origin").unwrap_or_else(|| "same-host".to_owned());
            let tls_cert = parse_exec_flag(exec_line, "--tls-cert");
            let tls_key = parse_exec_flag(exec_line, "--tls-key");

            // Always re-render the full nodectl-admin.service unit on upgrade so legacy
            // ProtectSystem=strict units are healed automatically without manual SSH edits.
            let healed_unit = app.render_admin_service_unit(&AdminUnitSpec {
                nodectl_binary: exe.display().to_string(),
                config_dir: app.store.config_dir.display().to_string(),
                state_dir: app.store.state_dir.display().to_string(),
                static_dir: plan.asset_prefix.clone(),
                listen,
                origin_arg,
                tls_cert,
                tls_key,
            });
            if existing.as_deref() != Some(healed_unit.as_str()) {
                app.provisioner
                    .write_systemd_unit("nodectl-admin.service", &healed_unit)?;
                app.systemd.daemon_reload()?;
            }

            // Refresh shared /nc/ Nginx CSP hashes when Nginx is serving the shared console.
            if let Ok((cfg, _)) = app.store.load_raw_inputs()
                && cfg.shared_console
            {
                let shared_path = std::path::Path::new("/etc/nodectl-admin/shared.d/console.conf");
                let nginx_active = app
                    .systemd
                    .status("nginx")
                    .map(|s| s.active_state == "active")
                    .unwrap_or(false);
                if shared_path.is_file() || nginx_active {
                    let shared_conf = app.render_shared_nginx_conf(
                        &cfg.node.domain,
                        &plan.asset_prefix,
                        &plan.csp_script_hashes,
                    );
                    if app
                        .provisioner
                        .install_host_file(shared_path, shared_conf.as_bytes(), 0o644)
                        .is_ok()
                        && nginx_active
                    {
                        // best-effort: reload nginx so updated CSP script hashes take effect.
                        let _ = app.systemd.reload("nginx");
                    }
                }
            }

            // best-effort: restart control plane and optional active companion daemons.
            let _ = app.systemd.restart("nodectl-admin");
            for optional_svc in ["nodectl-share", "nodectl-proxy-access"] {
                if app
                    .systemd
                    .status(optional_svc)
                    .map(|s| s.active_state == "active")
                    .unwrap_or(false)
                {
                    // best-effort: refresh already-active optional companion unit.
                    let _ = app.systemd.restart(optional_svc);
                }
            }
        }
        println!(
            "nodectl {} upgraded (existing configuration and credentials preserved).",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    if let Some(domain) = domain {
        let res = app.deploy.initialize_minimal(&SetupInitRequest {
            domain,
            tls_mode: TlsBootstrapMode::ManualHttp01,
            execute: true,
            ..Default::default()
        })?;
        let _ = app.admin_reset_token(false)?;
        println!(
            "nodectl {} initialized for {}.",
            env!("CARGO_PKG_VERSION"),
            res.config.node.domain
        );
        return Ok(());
    }

    if cfg!(target_os = "linux") {
        // Release any port held by a prior bootstrap nodectl-admin before probing port 443.
        let _ = app.systemd.stop("nodectl-admin");
    }

    let status = app.deploy.setup_status()?;
    let public_ip = status.detected_ipv4.first().cloned();
    let port = app.deploy.choose_bootstrap_port(bootstrap_port);

    if cfg!(target_os = "linux") {
        std::fs::create_dir_all(&app.store.config_dir)?;
        std::fs::create_dir_all(&app.store.state_dir)?;
        let (cert_path, key_path) = app
            .provisioner
            .ensure_bootstrap_tls_cert(&app.store.state_dir, public_ip.as_deref())?;
        let exe =
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nodectl"));
        let unit = app.render_admin_service_unit(&AdminUnitSpec {
            nodectl_binary: exe.display().to_string(),
            config_dir: app.store.config_dir.display().to_string(),
            state_dir: app.store.state_dir.display().to_string(),
            static_dir: plan.asset_prefix,
            listen: format!("0.0.0.0:{port}"),
            origin_arg: "same-host".into(),
            tls_cert: Some(cert_path.display().to_string()),
            tls_key: Some(key_path.display().to_string()),
        });
        app.provisioner
            .write_systemd_unit("nodectl-admin.service", &unit)?;
        app.systemd.daemon_reload()?;
        app.systemd.enable("nodectl-admin")?;
        app.systemd.restart("nodectl-admin")?;
    }

    let host = public_ip.as_deref().unwrap_or("<VPS-IP>");
    let url = if port == 443 {
        format!("https://{host}/nc/setup")
    } else {
        format!("https://{host}:{port}/nc/setup")
    };
    println!();
    println!("nodectl {} ready!", env!("CARGO_PKG_VERSION"));
    println!("  Open Setup : {url}");
    println!("  (Headless) : sudo nodectl setup --domain <your-domain> --execute");
    Ok(())
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.command, Action::Schema) {
        let schema = schemars::schema_for!(nodectl_contracts::Config);
        println!("{}", serde_json::to_string_pretty(&schema)?);
        return Ok(());
    }
    if let Action::CnRoute {
        phase,
        interface,
        table,
        priority,
        mark,
    } = cli.command
    {
        let policy = nodectl_sys_host::cn_route::CnRoutePolicy {
            interface,
            table,
            priority,
            mark,
        };
        let target_phase = match phase {
            CliCnRoutePhase::Prepare => nodectl_sys_host::cn_route::CnRoutePhase::Prepare,
            CliCnRoutePhase::Ready => nodectl_sys_host::cn_route::CnRoutePhase::Ready,
            CliCnRoutePhase::Block => nodectl_sys_host::cn_route::CnRoutePhase::Block,
        };
        policy.reconcile(target_phase)?;
        return Ok(());
    }

    let app = Assembly::build(cli.config_dir, cli.state_dir)?;
    match cli.command {
        Action::Schema | Action::CnRoute { .. } => unreachable!(),
        Action::Web { action } => match action {
            WebAction::Status => {
                let (cfg, _) = app.store.load_raw_inputs()?;
                println!(
                    "{}",
                    nodectl_sys_host::web_provision::format_web_status(&cfg)
                );
            }
            WebAction::Reveal => {
                nodectl_sys_host::web_provision::reveal_initial_password()?;
            }
        },
        Action::Presets => {
            println!(
                "{}",
                serde_json::to_string_pretty(&app.deploy.list_presets())?
            );
        }
        Action::Bootstrap {
            archive,
            bootstrap_port,
            domain,
            static_root,
        } => {
            run_bootstrap(&app, &archive, bootstrap_port, domain, &static_root)?;
        }
        Action::RenewHook => {
            app.run_renew_hooks()?;
            println!("renew-hook completed");
        }
        Action::Setup {
            domain,
            preset,
            reality_domain,
            ipv4,
            ipv6,
            token_file,
            acme_email,
            tls_mode,
            warp,
            cn_warp,
            web_services,
            vless_encryption,
            distribution,
            execute,
        } => {
            let cloudflare_token = match token_file {
                Some(path) => {
                    nodectl_kernel::fs_atomic::check_private(&path, false)?;
                    Some(std::fs::read_to_string(&path)?)
                }
                None => None,
            };
            let res = app.deploy.initialize_minimal(&SetupInitRequest {
                domain,
                preset,
                reality_domain,
                ipv4,
                ipv6,
                cloudflare_token,
                acme_email,
                tls_mode: tls_mode.into(),
                enable_warp: warp,
                enable_cn_warp: cn_warp,
                enable_web_services: web_services,
                enable_vless_encryption: vless_encryption,
                enable_distribution: distribution,
                execute,
                ..Default::default()
            })?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Action::Deploy {
            preset,
            wizard,
            token_file: _,
            execute,
        } => {
            if !wizard {
                anyhow::bail!("pass --wizard for interactive preset setup");
            }
            let prompt = StdinPromptPort;
            let seed = app.deploy.wizard_seed(preset.as_deref(), &prompt)?;
            let plan = app
                .deploy
                .initialize_from_preset(preset.as_deref(), &seed, execute)?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
        Action::Validate => {
            let _validated = app.store.load_validated_inputs()?;
            println!("Configuration valid.");
        }
        Action::Render => {
            let _guard = app.store.lock()?;
            let id = app.deploy.render_current()?;
            println!("{id}");
        }
        Action::Check => {
            let hooks = app.apply_hooks(false);
            let id = app.deploy.check_current(&hooks)?;
            println!("{id}");
        }
        Action::Apply { dry_run } => {
            let hooks = app.apply_hooks(!dry_run && cfg!(target_os = "linux"));
            let id = app.deploy.apply_current(&hooks)?;
            println!("{id}");
        }
        Action::Rollback { release } => {
            let hooks = app.apply_hooks(cfg!(target_os = "linux"));
            let id = app.deploy.rollback_release(&release, &hooks)?;
            println!("{id}");
        }
        Action::Recover => {
            let report = app.deploy.recover()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Action::Diff { release } => {
            print!(
                "{}",
                nodectl_render::diff_release(&app.store, &release, &app.render_contributors)?
            );
        }
        Action::ExportClients { output, format } => {
            let _guard = app.store.lock()?;
            let fmt = match format {
                CliExportFormat::Xray => ClientExportFormat::Xray,
                CliExportFormat::Mihomo => ClientExportFormat::Mihomo,
                CliExportFormat::All => ClientExportFormat::All,
            };
            nodectl_render::export_clients(&app.store, &output, fmt, &app.render_contributors)?;
            println!("Exported current client profiles.");
        }
        Action::Status { json } => {
            let report = app.deploy.status_report();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "nodectl {} | phase={} | current={}",
                    report["version"].as_str().unwrap_or("unknown"),
                    report["phase"].as_str().unwrap_or("unknown"),
                    report["current_release"].as_str().unwrap_or("none")
                );
            }
        }
        Action::Admin { action } => match action {
            AdminAction::Init => {
                if let Some(tok) = app.admin_reset_token(false)? {
                    println!("{tok}");
                } else {
                    println!("Administrator token already configured.");
                }
            }
            AdminAction::ResetToken => {
                let tok = app.admin_reset_token(true)?.ok_or_else(|| {
                    DomainError::new(ErrorCode::Internal, "token rotation failed")
                })?;
                println!("{tok}");
            }
            AdminAction::ResetPassword { username, password } => {
                let saved = app.admin_set_account(&username, &password)?;
                println!("Administrator password updated for `{saved}`.");
            }
            AdminAction::IssueClaim => {
                println!("{}", app.issue_setup_claim()?);
            }
            AdminAction::Install {
                archive,
                static_root,
                execute,
            } => {
                let plan = app.admin_install_archive(&archive, &static_root, execute)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "release": plan.release_digest,
                        "asset_prefix": plan.asset_prefix,
                        "csp_script_hashes": plan.csp_script_hashes,
                        "executed": execute,
                    }))?
                );
            }
            AdminAction::Openapi => {
                println!("{}", app.admin_openapi_json()?);
            }
            AdminAction::Serve {
                origin,
                development,
                listen,
                static_dir,
                tls_cert,
                tls_key,
            } => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?;
                let (on_ready, on_stopping) = make_systemd_lifecycle_hooks();
                rt.block_on(app.serve_admin_with_hooks(
                    origin,
                    development,
                    listen,
                    static_dir,
                    tls_cert,
                    tls_key,
                    on_ready,
                    on_stopping,
                ))?;
            }
        },
        Action::Share { action } => match action {
            ShareAction::Status => {
                println!("{}", serde_json::to_string_pretty(&app.share_status())?);
            }
            ShareAction::Rotate => {
                println!("{}", app.share_rotate_token()?);
            }
            ShareAction::Reveal => {
                println!("{}", app.share_reveal_token()?);
            }
            ShareAction::Revoke => {
                app.share_revoke_token()?;
                println!("Distribution token revoked.");
            }
            ShareAction::Serve {
                socket,
                from_systemd: _,
            } => {
                #[cfg(unix)]
                {
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .enable_all()
                        .build()?;
                    let (on_ready, on_stopping) = make_systemd_lifecycle_hooks();
                    rt.block_on(app.serve_share_with_hooks(&socket, on_ready, on_stopping))?;
                }
                #[cfg(not(unix))]
                {
                    let _ = socket;
                    anyhow::bail!("Unix domain socket share server requires Linux/Unix");
                }
            }
        },
        Action::Update { action } => match action {
            UpdateAction::Check { json } => {
                let report = app.self_updater.check_update(true)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else if report.update_available {
                    println!(
                        "Update available: v{} -> {} ({})",
                        report.current_version, report.latest_tag, report.release_url
                    );
                } else {
                    println!(
                        "Up to date: v{} (latest: {})",
                        report.current_version, report.latest_tag
                    );
                }
            }
            UpdateAction::Apply {
                version,
                static_root,
                execute,
            } => {
                let target_tag = match version {
                    Some(v) => {
                        if v.starts_with('v') {
                            v
                        } else {
                            format!("v{v}")
                        }
                    }
                    None => {
                        let check = app.self_updater.check_update(true)?;
                        if !check.update_available {
                            println!("Already running latest version v{}.", check.current_version);
                            return Ok(());
                        }
                        check.latest_tag
                    }
                };
                if !execute {
                    println!(
                        "Dry-run: would verify and upgrade v{} -> {target_tag}. Re-run with --execute to apply.",
                        env!("CARGO_PKG_VERSION")
                    );
                    return Ok(());
                }
                let observer =
                    |step: &str, status: nodectl_contracts::JobStepStatus, detail: Option<&str>| {
                        if let Some(d) = detail {
                            println!("[{step}] {status:?}: {d}");
                        } else {
                            println!("[{step}] {status:?}");
                        }
                    };
                let staged = app.self_updater.verify_and_stage_release(
                    &target_tag,
                    &app.store.config_dir,
                    &app.store.state_dir,
                    &observer,
                )?;
                let receipt = app
                    .self_updater
                    .swap_binary_and_record_backup(&staged, &static_root)?;
                let plan = app.admin_install_archive(&staged.archive_path, &static_root, true)?;
                if cfg!(target_os = "linux") {
                    let shared_path =
                        std::path::Path::new("/etc/nodectl-admin/shared.d/console.conf");
                    if shared_path.is_file()
                        && let Ok((cfg, _)) = app.store.load_raw_inputs()
                        && cfg.shared_console
                    {
                        let shared_conf = app.render_shared_nginx_conf(
                            &cfg.node.domain,
                            &plan.asset_prefix,
                            &plan.csp_script_hashes,
                        );
                        app.provisioner.install_host_file(
                            shared_path,
                            shared_conf.as_bytes(),
                            0o644,
                        )?;
                    }
                }
                app.self_updater.schedule_restart_with_rollback(
                    &receipt,
                    &app.store.config_dir,
                    &app.store.state_dir,
                    &staged.stage_dir,
                    &static_root,
                )?;
                println!(
                    "Scheduled verified self-update to {target_tag}; nodectl-admin will restart momentarily."
                );
            }
        },
        Action::Doctor { profile, json } => {
            run_doctor(&app, profile, json)?;
        }
        #[cfg(feature = "pre-release-rescue")]
        Action::RescueInit {
            ttl_hours,
            listen,
            config,
        } => {
            let (cfg, one_time_token) =
                nodectl_sys_host::rescue::init_rescue_config(&config, ttl_hours, &listen)?;
            if cfg!(target_os = "linux") {
                let exe = std::env::current_exe()
                    .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nodectl"));
                let unit = nodectl_sys_host::rescue::render_rescue_service_unit(
                    &nodectl_sys_host::rescue::RescueUnitSpec {
                        nodectl_binary: exe.display().to_string(),
                        config_dir: app.store.config_dir.display().to_string(),
                        state_dir: app.store.state_dir.display().to_string(),
                        rescue_config: config.display().to_string(),
                    },
                );
                app.provisioner
                    .write_systemd_unit(nodectl_sys_host::rescue::RESCUE_UNIT_FILE, &unit)?;
                app.systemd.daemon_reload()?;
                app.systemd
                    .enable(nodectl_sys_host::rescue::RESCUE_SERVICE_NAME)?;
                app.systemd
                    .restart(nodectl_sys_host::rescue::RESCUE_SERVICE_NAME)?;
            }
            println!(
                "Rescue plane initialized (listen={}, expires_at={}).",
                cfg.listen, cfg.expires_at
            );
            println!("One-time X-Rescue-Token (store securely; will not be shown again):");
            println!("{one_time_token}");
        }
        #[cfg(feature = "pre-release-rescue")]
        Action::RescueDisable { config } => {
            if cfg!(target_os = "linux") {
                let _ = app
                    .systemd
                    .stop(nodectl_sys_host::rescue::RESCUE_SERVICE_NAME);
                let _ = app
                    .systemd
                    .disable(nodectl_sys_host::rescue::RESCUE_SERVICE_NAME);
                let unit_path = std::path::Path::new("/etc/systemd/system")
                    .join(nodectl_sys_host::rescue::RESCUE_UNIT_FILE);
                app.provisioner.remove_host_file(&unit_path)?;
                app.systemd.daemon_reload()?;
            }
            let _ = nodectl_sys_host::rescue::disable_rescue_config(&config)?;
            println!("Rescue plane disabled and unit removed.");
        }
        #[cfg(feature = "pre-release-rescue")]
        Action::RescueServe { config } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(rescue_server::serve_rescue(app, config))?;
        }
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("nodectl: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_webui_csp_check_detects_hash_mismatch_and_passes_when_matching() {
        let root = std::env::temp_dir().join(format!("nodectl-doctor-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let static_dir = root.join("current");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(
            static_dir.join("200.html"),
            "<!doctype html><html><head><script>window.__NUXT__={};</script></head></html>",
        )
        .unwrap();
        let hashes = Assembly::compute_static_dir_csp_hashes(&static_dir);
        assert!(!hashes.is_empty());

        let conf = root.join("console.conf");
        std::fs::write(
            &conf,
            "add_header Content-Security-Policy \"default-src 'none'; script-src 'self'\";",
        )
        .unwrap();
        let bad = check_webui_and_csp(&static_dir, true, &conf);
        assert!(!bad.ok);
        assert!(bad.summary.contains("CSP hash mismatch"));

        std::fs::write(
            &conf,
            format!(
                "add_header Content-Security-Policy \"default-src 'none'; script-src 'self' {}\";",
                hashes.join(" ")
            ),
        )
        .unwrap();
        let good = check_webui_and_csp(&static_dir, true, &conf);
        assert!(good.ok);
        let _ = std::fs::remove_dir_all(&root);
    }
}
