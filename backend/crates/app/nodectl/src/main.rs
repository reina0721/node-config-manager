#![forbid(unsafe_code)]

//! Thin single-binary CLI entrypoint for `nodectl`.
//!
//! Owns Clap parsing, TTY `PromptPort`, and graceful Tokio signal shutdown;
//! delegates all domain work to the explicitly assembled four-quadrant graph.

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use nodectl_assemble::Assembly;
use nodectl_contracts::{
    api_dto::SetupInitRequest,
    ports::{PromptPort, SetupPort},
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::ClientExportFormat;
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
};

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

#[derive(Subcommand)]
enum AdminAction {
    Init,
    ResetToken,
    Install {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long)]
        bootstrap: bool,
        #[arg(long, default_value = Assembly::default_admin_static_root())]
        static_root: PathBuf,
        #[arg(long)]
        execute: bool,
    },
    Serve {
        #[arg(long)]
        origin: String,
        #[arg(long)]
        development: bool,
        #[arg(long, default_value = "127.0.0.1:9080")]
        listen: String,
        #[arg(long)]
        static_dir: Option<PathBuf>,
    },
    Openapi,
}

#[derive(Subcommand)]
enum ShareAction {
    Status,
    Rotate,
    Revoke,
}

#[derive(Subcommand)]
enum Action {
    /// Print JSON Schema for node.toml.
    Schema,
    /// List registered deployment presets and their default policies.
    Presets,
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
        #[arg(long)]
        execute: bool,
    },
    /// Streamlined interactive preset deployment wizard (domain-only when IP auto-detect succeeds).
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

fn run() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.command, Action::Schema) {
        let schema = schemars::schema_for!(nodectl_contracts::Config);
        println!("{}", serde_json::to_string_pretty(&schema)?);
        return Ok(());
    }

    let app = Assembly::build(cli.config_dir, cli.state_dir)?;
    match cli.command {
        Action::Schema => unreachable!(),
        Action::Presets => {
            println!(
                "{}",
                serde_json::to_string_pretty(&app.deploy.list_presets())?
            );
        }
        Action::Setup {
            domain,
            preset,
            reality_domain,
            ipv4,
            ipv6,
            token_file,
            acme_email,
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
                execute,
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
                anyhow::bail!("pass --wizard for interactive preset deployment");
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
                    "nodectl {} | configured={} | current={}",
                    report["version"].as_str().unwrap_or("unknown"),
                    report["configured"],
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
            AdminAction::Install {
                archive,
                port: _,
                bootstrap,
                static_root,
                execute,
            } => {
                let plan = app.admin_install_archive(&archive, &static_root, execute)?;
                if execute && bootstrap && cfg!(target_os = "linux") {
                    let exe = std::env::current_exe()
                        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nodectl"));
                    let unit = app.render_admin_service_unit(
                        &exe.display().to_string(),
                        &plan.asset_prefix,
                        "127.0.0.1:9080",
                        "http://127.0.0.1:9080",
                    );
                    let unit_path = PathBuf::from("/etc/systemd/system/nodectl-admin.service");
                    if unit_path.parent().is_some_and(|p| p.is_dir()) {
                        std::fs::write(&unit_path, unit)?;
                        let _ = app.systemd.daemon_reload();
                        let _ = app.systemd.enable("nodectl-admin");
                        let _ = app.systemd.restart("nodectl-admin");
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "release": plan.release_digest,
                        "asset_prefix": plan.asset_prefix,
                        "csp_script_hashes": plan.csp_script_hashes,
                        "executed": execute,
                        "bootstrap": bootstrap,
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
            } => {
                let (router, shutdown) = app.admin_router(origin, development, static_dir);
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::bind(&listen).await?;
                    axum::serve(listener, router)
                        .with_graceful_shutdown(async move {
                            let _ = tokio::signal::ctrl_c().await;
                            shutdown.begin_quiesce();
                        })
                        .await?;
                    Ok::<(), anyhow::Error>(())
                })?;
            }
        },
        Action::Share { action } => match action {
            ShareAction::Status => {
                println!("{}", serde_json::to_string_pretty(&app.share_status())?);
            }
            ShareAction::Rotate => {
                println!("{}", app.share_rotate_token()?);
            }
            ShareAction::Revoke => {
                app.share_revoke_token()?;
                println!("Distribution token revoked.");
            }
        },
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("nodectl: {err:#}");
        std::process::exit(1);
    }
}
