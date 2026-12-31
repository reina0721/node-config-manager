#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: authoritative node lifecycle phase (`NodePhase`),
//! preset-driven minimal setup, 5-step provisioning & cutover pipeline, transactional
//! check/apply/rollback/recover orchestration, upgrade downgrade-floor aggregation, and HTTP API.

pub mod dto;
pub mod http;

pub use http::{DeployApiDoc, DeployHttpContributor};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nodectl_contracts::{
    AdminUnitSpec, Config, DomainDescriptor, DomainModule, DowngradeFloorContributor,
    JobStepStatus, NodePhase, PresetProvider, PresetSeed, RenewHookContributor, Secrets,
    TlsBootstrapMode, ValidatedConfig,
    api_dto::{SetupInitRequest, SetupInitResponse, SetupStatusResponse},
    config::domain as is_valid_domain,
    ports::{
        DnsTlsProvisionPort, HostNetworkPort, HostProvisionerPort, KeyGeneratorPort, PromptPort,
        SetupPort, StepObserver, SystemdPort, UpgradeStatusPort,
    },
    spi::RenderContributor,
};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, private_dir},
};
use nodectl_sys_store::ReleaseStore;
use nodectl_tx::{ApplyHooks, RecoveryReport, ReferenceClient, Transaction, recover_interrupted};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

pub const SETUP_STEP_IDS: &[&str] = &[
    "config",
    "dependencies",
    "dns_tls",
    "render_verify",
    "cutover",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeploymentPlan {
    pub preset: String,
    pub digest: String,
    pub config: Config,
}

pub struct DeployDomain {
    store: ReleaseStore,
    presets: Vec<Arc<dyn PresetProvider>>,
    downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
    render_contributors: Vec<Arc<dyn RenderContributor>>,
    key_generator: Option<Arc<dyn KeyGeneratorPort>>,
    network: Option<Arc<dyn HostNetworkPort>>,
    provisioner: Option<Arc<dyn HostProvisionerPort>>,
    dns_tls: Option<Arc<dyn DnsTlsProvisionPort>>,
    systemd: Option<Arc<dyn SystemdPort>>,
}

impl DeployDomain {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: ReleaseStore,
        presets: Vec<Arc<dyn PresetProvider>>,
        downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
        render_contributors: Vec<Arc<dyn RenderContributor>>,
        key_generator: Option<Arc<dyn KeyGeneratorPort>>,
        network: Option<Arc<dyn HostNetworkPort>>,
        provisioner: Option<Arc<dyn HostProvisionerPort>>,
        systemd: Option<Arc<dyn SystemdPort>>,
    ) -> Self {
        Self {
            store,
            presets,
            downgrade_floors,
            render_contributors,
            key_generator,
            network,
            provisioner,
            dns_tls: None,
            systemd,
        }
    }

    pub fn with_dns_tls(mut self, dns_tls: Option<Arc<dyn DnsTlsProvisionPort>>) -> Self {
        self.dns_tls = dns_tls;
        self
    }

    pub fn preset(&self, id: &str) -> Result<Arc<dyn PresetProvider>, DomainError> {
        self.presets
            .iter()
            .find(|p| p.descriptor().id == id)
            .cloned()
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, format!("unknown preset `{id}`")))
    }

    pub fn default_preset(&self) -> Result<Arc<dyn PresetProvider>, DomainError> {
        self.presets
            .iter()
            .find(|p| p.descriptor().default_active)
            .or_else(|| self.presets.first())
            .cloned()
            .ok_or_else(|| DomainError::new(ErrorCode::Internal, "no deployment preset registered"))
    }

    pub fn list_presets(&self) -> Vec<nodectl_contracts::PresetDescriptor> {
        self.presets.iter().map(|p| p.descriptor()).collect()
    }

    /// Merge a registered preset's default stack onto an existing node configuration while
    /// strictly preserving host identity, aliases, transport paths/sockets, and all
    /// `ImmutableBoundary` host paths.
    pub fn merge_preset_defaults(
        &self,
        current: &Config,
        preset_id: &str,
    ) -> Result<Config, DomainError> {
        let provider = self.preset(preset_id)?;
        let defaults = provider.wizard_defaults();
        let seed = PresetSeed {
            domain: current.node.domain.clone(),
            reality_domain: current.node.reality_domain.clone(),
            ipv4: current.node.ipv4.clone(),
            ipv6: current.node.ipv6.clone(),
            enable_warp: defaults.enable_warp,
            enable_cn_warp: defaults.enable_cn_warp,
            enable_web_services: defaults.enable_web_services,
            enable_distribution: defaults.enable_distribution,
            enable_shared_console: defaults.enable_shared_console,
            enable_vless_encryption: defaults.enable_vless_encryption,
        };
        let mut target = provider.materialize(&seed);
        target.canonicalize_ips();

        // Preserve host identity extensions and existing client-subscribed transport routes/sockets.
        target.schema_version = current.schema_version;
        target.node.aliases = current.node.aliases.clone();
        target.transport.xhttp.path = current.transport.xhttp.path.clone();
        target.transport.xhttp.socket = current.transport.xhttp.socket.clone();
        target.transport.ws.path = current.transport.ws.path.clone();
        target.transport.ws.socket = current.transport.ws.socket.clone();
        target.transport.reality.path = current.transport.reality.path.clone();

        // Preserve all ImmutableBoundary host paths.
        target.tls.domain_cert_dir = current.tls.domain_cert_dir.clone();
        target.tls.ip_cert_dir = current.tls.ip_cert_dir.clone();
        target.website = current.website.clone();
        target.runtime = current.runtime.clone();
        target.warp.config_file = current.warp.config_file.clone();
        if let (Some(target_cn), Some(current_cn)) = (&mut target.cn_warp, &current.cn_warp) {
            target_cn.config_file = current_cn.config_file.clone();
            target_cn.geodata_dir = current_cn.geodata_dir.clone();
        }
        if let (Some(target_web), Some(current_web)) =
            (&mut target.web_services, &current.web_services)
        {
            target_web.openlist_data_dir = current_web.openlist_data_dir.clone();
            target_web.openlist_files_dir = current_web.openlist_files_dir.clone();
        }

        // Preserve operator-configured catalogue and auth portal blocks if present.
        target.management = current.management.clone();
        target.auth_portal = current.auth_portal.clone();

        Ok(target)
    }

    /// Select the best bootstrap HTTPS port: prefer `443` when free on a fresh VPS (universally
    /// open in cloud firewalls), falling back to `9443` if `443` is occupied.
    pub fn choose_bootstrap_port(&self, explicit: Option<u16>) -> u16 {
        if let Some(port) = explicit {
            return port;
        }
        if let Some(prov) = &self.provisioner
            && prov.is_port_available(443)
        {
            return 443;
        }
        9443
    }

    /// Derive `(primary_domain, reality_domain)` from a minimal domain input.
    pub fn derive_domains(
        provider: &dyn PresetProvider,
        raw_domain: &str,
        reality_override: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        let normalized = raw_domain.trim().to_ascii_lowercase();
        if !is_valid_domain(&normalized) {
            return Err(DomainError::validation(
                "domain must be a valid lowercase DNS hostname (e.g. example.com)",
            ));
        }
        let defaults = provider.wizard_defaults();
        let labels: Vec<&str> = normalized.split('.').collect();
        let (primary, base_root) = if labels.len() == 2 {
            (
                format!("{}.{normalized}", defaults.primary_prefix),
                normalized.clone(),
            )
        } else {
            let root = labels[1..].join(".");
            (normalized.clone(), root)
        };
        let reality = match reality_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                let lower = explicit.to_ascii_lowercase();
                if !is_valid_domain(&lower) {
                    return Err(DomainError::validation(
                        "reality_domain must be a valid lowercase DNS hostname",
                    ));
                }
                lower
            }
            None => {
                let first_label = labels[0];
                let primary_dash = format!("{}-", defaults.primary_prefix);
                let candidate = if labels.len() >= 3
                    && let Some(suffix) = first_label.strip_prefix(&primary_dash)
                    && !suffix.is_empty()
                {
                    format!("{}-{suffix}.{base_root}", defaults.reality_prefix)
                } else {
                    format!("{}.{base_root}", defaults.reality_prefix)
                };
                if candidate == primary {
                    format!("edge.{base_root}")
                } else {
                    candidate
                }
            }
        };
        if primary == reality {
            return Err(DomainError::validation(
                "primary domain and REALITY domain must be distinct",
            ));
        }
        Ok((primary, reality))
    }

    /// Generate fresh cryptographic secrets (UUIDs, x25519 REALITY keypair, short_id) + random transport paths.
    pub fn initialize_from_preset(
        &self,
        preset_id: Option<&str>,
        seed: &PresetSeed,
        execute: bool,
    ) -> Result<DeploymentPlan, DomainError> {
        let provider = match preset_id {
            Some(id) => self.preset(id)?,
            None => self.default_preset()?,
        };
        let mut config = provider.materialize(seed);
        config.canonicalize_ips();

        let rand_hex = || {
            let mut b = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut b);
            hex::encode(b)
        };
        config.transport.xhttp.path = format!("/assets/modules/{}/stream/", rand_hex());
        config.transport.ws.path = format!("/api/events/{}/channel", rand_hex());
        config.transport.reality.path = format!("/assets/modules/{}/stream/", rand_hex());

        let mut priv_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
        if priv_bytes == [0; 32] {
            priv_bytes[0] = 1;
        }
        let mut short_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut short_bytes);
        let mut master_seed_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut master_seed_bytes);
        let mut secrets = Secrets {
            xhttp_uuid: Uuid::new_v4().to_string(),
            ws_uuid: Uuid::new_v4().to_string(),
            reality_uuid: Uuid::new_v4().to_string(),
            reality_private_key: URL_SAFE_NO_PAD.encode(priv_bytes),
            reality_short_id: hex::encode(short_bytes),
            master_seed: Some(URL_SAFE_NO_PAD.encode(master_seed_bytes)),
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };

        if config.encrypted() {
            if let Some(keygen) = &self.key_generator
                && keygen.is_available(&config)
            {
                secrets.vless = Some(keygen.generate_vless_encryption(&config)?);
            } else {
                config.vless = None;
            }
        }

        if config
            .management
            .as_ref()
            .is_some_and(|m| m.materialized_builtins)
        {
            config.management = None;
            nodectl_contracts::catalogue::materialize_legacy_v1_into_catalogue(&mut config);
        }

        let validated = ValidatedConfig::try_new(config.clone(), secrets)?;
        let raw_plan = serde_json::to_vec(&config)
            .map_err(|e| DomainError::new(ErrorCode::Internal, "encode plan").with_source(e))?;
        let digest = digest_bytes(&raw_plan);

        if execute {
            self.store.save_inputs(&validated)?;
        }

        Ok(DeploymentPlan {
            preset: provider.descriptor().id,
            digest,
            config,
        })
    }

    pub fn wizard_seed(
        &self,
        preset_id: Option<&str>,
        prompt: &dyn PromptPort,
    ) -> Result<PresetSeed, DomainError> {
        let provider = match preset_id {
            Some(id) => self.preset(id)?,
            None => self.default_preset()?,
        };
        let raw_domain = prompt.text("Domain (e.g. example.com)", None)?;
        let (primary, reality) = Self::derive_domains(provider.as_ref(), &raw_domain, None)?;
        let detected = self
            .network
            .as_ref()
            .and_then(|net| net.detect_public_ips().ok())
            .unwrap_or_default();
        let ipv4 = if detected.ipv4.len() == 1 {
            detected.ipv4[0].clone()
        } else {
            prompt.text("Public IPv4", detected.ipv4.first().map(String::as_str))?
        };
        let ipv6 = if detected.ipv6.len() == 1 {
            detected.ipv6[0].clone()
        } else {
            String::new()
        };
        let defaults = provider.wizard_defaults();
        Ok(PresetSeed {
            domain: primary,
            reality_domain: reality,
            ipv4,
            ipv6,
            enable_warp: defaults.enable_warp,
            enable_cn_warp: defaults.enable_cn_warp,
            enable_web_services: defaults.enable_web_services,
            enable_distribution: defaults.enable_distribution,
            enable_shared_console: defaults.enable_shared_console,
            enable_vless_encryption: defaults.enable_vless_encryption,
        })
    }

    /// Generate ML-KEM-768 VLESS encryption secrets on demand when encryption is enabled
    /// and the host Xray binary is available (installing locked Xray first on Linux if needed).
    pub fn ensure_vless_keys_if_needed(
        &self,
        config: &Config,
        secrets: &mut Secrets,
    ) -> Result<(), DomainError> {
        if !config.encrypted() || secrets.vless.is_some() {
            return Ok(());
        }
        let Some(keygen) = &self.key_generator else {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                "VLESS encryption key generator is unavailable",
            ));
        };
        if !keygen.is_available(config)
            && cfg!(target_os = "linux")
            && let Some(prov) = &self.provisioner
        {
            prov.ensure_xray_binary(Path::new(&config.runtime.xray_binary))?;
        }
        if !keygen.is_available(config) {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                "Xray binary must be installed to generate VLESS ML-KEM-768 encryption keys",
            ));
        }
        secrets.vless = Some(keygen.generate_vless_encryption(config)?);
        Ok(())
    }

    pub fn minimum_downgrade_version(&self) -> Result<(u32, u32, u32), DomainError> {
        let mut floor = (0u32, 6u32, 5u32);
        for contributor in &self.downgrade_floors {
            if let Some(candidate) = contributor.minimum_version(&self.store.state_dir)?
                && candidate > floor
            {
                floor = candidate;
            }
        }
        Ok(floor)
    }

    pub fn render_current(&self) -> Result<String, DomainError> {
        nodectl_render::render_to_store(&self.store, &self.render_contributors)
    }

    /// Unified bare-metal host cutover shared by `Setup` Step 5 and `POST /dns/provision` Step 7.
    ///
    /// Ensures host user/directories, pinned Xray & official nginx.org (HTTP/3), catch-all IP
    /// certificate, stages `/etc/xray/config.json`, `/etc/nginx/nginx.conf`, and
    /// `/etc/nodectl-admin/shared.d/console.conf` with live CSP hashes, validates both configs
    /// before touching services, starts non-nginx services, and either reloads Nginx directly or
    /// schedules a detached `systemd-run` port-443 handoff with automatic rollback.
    pub fn activate_production_host(
        store: &ReleaseStore,
        render_contributors: &[Arc<dyn RenderContributor>],
        provisioner: &dyn HostProvisionerPort,
        systemd: &dyn SystemdPort,
        static_dir: Option<&Path>,
        ensure_deps: bool,
    ) -> Result<(String, bool), DomainError> {
        let validated = store.load_validated_inputs()?;
        let cfg = validated.config();

        provisioner.ensure_runtime_prerequisites(cfg)?;
        if ensure_deps {
            provisioner.ensure_xray_binary(Path::new(&cfg.runtime.xray_binary))?;
            provisioner.ensure_nginx_with_h3(Path::new(&cfg.runtime.nginx_binary))?;
        }
        provisioner.ensure_ip_tls_cert(cfg)?;

        let rel_id = nodectl_render::render_to_store(store, render_contributors)?;
        let rel_dir = store.release_path(&rel_id)?;

        // Provision enabled companion web services (Network Lab, LibreSpeed, OpenList),
        // CN geodata assets, and isolated WARP / CN WARP credentials BEFORE validating
        // staged configs and activating systemd units.
        provisioner.provision_cn_geodata(cfg, &rel_dir)?;
        provisioner.provision_web_services(cfg, &rel_dir, &rel_id)?;
        provisioner.provision_warp_and_cn(cfg)?;

        let xray_bytes = std::fs::read(rel_dir.join("xray.json"))
            .map_err(|e| DomainError::io("read rendered xray.json", e))?;
        provisioner.install_host_file(Path::new("/etc/xray/config.json"), &xray_bytes, 0o600)?;

        let nginx_bytes = std::fs::read(rel_dir.join("nginx.conf"))
            .map_err(|e| DomainError::io("read rendered nginx.conf", e))?;
        provisioner.install_host_file(Path::new("/etc/nginx/nginx.conf"), &nginx_bytes, 0o644)?;

        let effective_static_dir = static_dir.map(PathBuf::from).unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}/current",
                nodectl_http::DEFAULT_ADMIN_STATIC_ROOT
            ))
        });
        if cfg.shared_console {
            let hashes = nodectl_http::compute_static_dir_csp_hashes(&effective_static_dir);
            let shared_conf = nodectl_http::render_shared_nginx_conf(
                &cfg.node.domain,
                &effective_static_dir.display().to_string(),
                &hashes,
            );
            provisioner.install_host_file(
                Path::new("/etc/nodectl-admin/shared.d/console.conf"),
                shared_conf.as_bytes(),
                0o644,
            )?;
        }

        // Validate live staged configs BEFORE restarting or handing off port 443.
        provisioner.test_xray_config(
            Path::new(&cfg.runtime.xray_binary),
            Path::new("/etc/xray/config.json"),
        )?;
        // Re-align runtime ownership in case `xray run -test` touched log files as root.
        provisioner.ensure_runtime_prerequisites(cfg)?;
        provisioner.test_nginx_config(
            Path::new(&cfg.runtime.nginx_binary),
            Path::new("/etc/nginx/nginx.conf"),
        )?;

        let units = nodectl_tx::discover_release_units(&rel_dir)?;
        for (unit_file, content) in &units {
            provisioner.write_systemd_unit(unit_file, content)?;
        }
        systemd.daemon_reload()?;

        // Enable & start all rendered non-nginx core units (xray, nodectl-share, and any ready
        // optional companion units). Skip unprovisioned optional addons (e.g. usque-warp without
        // /etc/usque/config.json) so core proxy + HTTPS cutover never aborts.
        let mut started_web_services = false;
        for unit_file in units.keys() {
            let svc = unit_file.trim_end_matches(".service");
            if svc == "nginx" {
                continue;
            }
            if nodectl_tx::optional_unit_missing_reason(cfg, svc).is_some() {
                continue;
            }
            // best-effort: clear stale StartLimitBurst state before activating unit.
            let _ = systemd.reset_failed(svc);
            systemd.enable(svc)?;
            systemd.restart(svc)?;
            if svc == "openlist" {
                started_web_services = true;
            }
        }
        if cfg.serves_web() && started_web_services {
            provisioner.initialize_web_services_post_start(cfg)?;
        }

        store.set_pointer("current", Some(&rel_id))?;

        // Check whether `nodectl-admin.service` is currently holding port 443 in bootstrap mode.
        let admin_unit_path = Path::new("/etc/systemd/system/nodectl-admin.service");
        let existing_admin_unit = std::fs::read_to_string(admin_unit_path).ok();
        let holding_bootstrap_https = existing_admin_unit
            .as_deref()
            .is_some_and(|u| u.contains("--tls-cert") || u.contains("--listen 0.0.0.0:"));

        if holding_bootstrap_https {
            let backup_unit = existing_admin_unit.unwrap_or_default();
            let exe =
                std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nodectl"));
            let loopback_unit = nodectl_http::render_admin_service_unit(&AdminUnitSpec {
                nodectl_binary: exe.display().to_string(),
                config_dir: store.config_dir.display().to_string(),
                state_dir: store.state_dir.display().to_string(),
                static_dir: effective_static_dir.display().to_string(),
                listen: "127.0.0.1:9080".into(),
                origin_arg: "same-host".into(),
                tls_cert: None,
                tls_key: None,
            });
            provisioner.schedule_port_cutover(&backup_unit, &loopback_unit)?;
            return Ok((rel_id, true));
        }

        // best-effort: clear stale nginx failed state before reload/restart.
        let _ = systemd.reset_failed("nginx");
        systemd.enable("nginx")?;
        systemd
            .reload("nginx")
            .or_else(|_| systemd.restart("nginx"))?;
        Ok((rel_id, false))
    }

    /// Run preflight + render + check receipt (`nodectl check`) via `Transaction<Prepared -> Checked>`.
    pub fn check_current(&self, hooks: &ApplyHooks) -> Result<String, DomainError> {
        let _lock = self.store.lock()?;
        let validated = self.store.load_validated_inputs()?;
        let files = nodectl_render::render_files(
            &validated,
            &self.render_contributors,
            nodectl_render::TEMPLATE_VERSION,
        )?;
        let rel_id = self.store.commit_rendered_release(
            &validated,
            nodectl_render::TEMPLATE_VERSION,
            env!("CARGO_PKG_VERSION"),
            files,
        )?;
        let prev = self.store.pointer_raw("current").ok().flatten();
        let _checked = Transaction::prepare(rel_id.clone(), prev, validated)
            .preflight_and_check_with_adapters(
                &self.store,
                ReferenceClient {
                    binary: PathBuf::from("nodectl"),
                    sha256: "0".repeat(64),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    probe_url: "local".into(),
                },
                &hooks.lifecycle,
                &hooks.adapters,
                hooks.provisioner.as_deref(),
            )?;
        Ok(rel_id)
    }

    /// Execute full transactional apply (`nodectl apply`) with automatic backup + LIFO rollback.
    pub fn apply_current(&self, hooks: &ApplyHooks) -> Result<String, DomainError> {
        let _lock = self.store.lock()?;
        let validated = self.store.load_validated_inputs()?;
        let files = nodectl_render::render_files(
            &validated,
            &self.render_contributors,
            nodectl_render::TEMPLATE_VERSION,
        )?;
        let rel_id = self.store.commit_rendered_release(
            &validated,
            nodectl_render::TEMPLATE_VERSION,
            env!("CARGO_PKG_VERSION"),
            files,
        )?;
        let prev = self.store.pointer_raw("current").ok().flatten();
        let checked = Transaction::prepare(rel_id, prev, validated)
            .preflight_and_check_with_adapters(
                &self.store,
                ReferenceClient {
                    binary: PathBuf::from("nodectl"),
                    sha256: "0".repeat(64),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    probe_url: "local".into(),
                },
                &hooks.lifecycle,
                &hooks.adapters,
                hooks.provisioner.as_deref(),
            )?;
        let applied = checked.apply_full(&self.store, None, hooks, "cli_apply")?;
        let committed = applied.commit(&self.store)?;
        Ok(committed.release_id().to_owned())
    }

    /// Re-render and reload Xray when policy enforcement (quota or expiry eviction) changes
    /// the rendered `xray.json` relative to the active `current` release.
    ///
    /// Returns `Ok(true)` when reconciled (or when `current/xray.json` already matches),
    /// and `Ok(false)` when skipped cleanly because the node is not yet active/deployed or
    /// another transaction holds the exclusive lock.
    pub fn reconcile_policy_evictions(&self, hooks: &ApplyHooks) -> Result<bool, DomainError> {
        use nodectl_contracts::ports::SetupPort;
        if self.node_phase() != NodePhase::Active {
            return Ok(false);
        }
        let _lock = match self.store.try_lock() {
            Ok(guard) => guard,
            Err(err)
                if matches!(
                    err.code,
                    ErrorCode::Busy | ErrorCode::InterruptedTransaction
                ) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
        let Some(prev) = self.store.pointer_raw("current").ok().flatten() else {
            return Ok(false);
        };
        let validated = self.store.load_validated_inputs()?;
        let files = nodectl_render::render_files(
            &validated,
            &self.render_contributors,
            nodectl_render::TEMPLATE_VERSION,
        )?;
        if let Ok(prev_dir) = self.store.release_path(&prev)
            && let (Ok(prev_xray), Some(next_xray)) = (
                std::fs::read(prev_dir.join("xray.json")),
                files.get("xray.json"),
            )
            && prev_xray == *next_xray
        {
            return Ok(true);
        }
        let rel_id = self.store.commit_rendered_release(
            &validated,
            nodectl_render::TEMPLATE_VERSION,
            env!("CARGO_PKG_VERSION"),
            files,
        )?;
        let checked = Transaction::prepare(rel_id, Some(prev), validated)
            .preflight_and_check_with_adapters(
                &self.store,
                ReferenceClient {
                    binary: PathBuf::from("nodectl"),
                    sha256: "0".repeat(64),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    probe_url: "local".into(),
                },
                &hooks.lifecycle,
                &hooks.adapters,
                hooks.provisioner.as_deref(),
            )?;
        let applied = checked.apply_full(&self.store, None, hooks, "policy_eviction")?;
        let _committed = applied.commit(&self.store)?;
        Ok(true)
    }

    /// Execute transactional rollback (`nodectl rollback <release>`).
    pub fn rollback_release(
        &self,
        target_release: &str,
        hooks: &ApplyHooks,
    ) -> Result<String, DomainError> {
        let _lock = self.store.lock()?;
        let prev = self.store.pointer_raw("current").ok().flatten();
        let (_, cfg, secrets) = self.store.read_manifest(target_release)?;
        let validated = ValidatedConfig::try_new(cfg, secrets)?;
        let checked = Transaction::prepare(target_release.to_owned(), prev, validated)
            .preflight_and_check_with_adapters(
                &self.store,
                ReferenceClient {
                    binary: PathBuf::from("nodectl"),
                    sha256: "0".repeat(64),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    probe_url: "local".into(),
                },
                &hooks.lifecycle,
                &hooks.adapters,
                hooks.provisioner.as_deref(),
            )?;
        let applied = checked.apply_full(&self.store, None, hooks, "cli_rollback")?;
        let committed = applied.commit(&self.store)?;
        Ok(committed.release_id().to_owned())
    }

    /// Recover from interrupted transaction/deployment journals (`nodectl recover`).
    pub fn recover(&self) -> Result<RecoveryReport, DomainError> {
        recover_interrupted(
            &self.store,
            self.provisioner.as_deref(),
            self.systemd.as_deref(),
        )
    }

    fn dirty_journals(&self) -> Vec<&'static str> {
        [
            "transaction.json",
            "deployment.json",
            "uninstall.json",
            "admin-input.json",
        ]
        .into_iter()
        .filter(|name| self.store.state_dir.join(name).exists())
        .collect()
    }

    pub fn status_report(&self) -> Value {
        let phase = self.node_phase();
        let configured = self.store.load_validated_inputs().is_ok();
        let current = self.store.pointer_raw("current").ok().flatten();
        let previous = self.store.pointer_raw("previous").ok().flatten();
        let dirty = self.dirty_journals();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "phase": phase,
            "configured": configured,
            "current_release": current,
            "previous_release": previous,
            "recovery_required": !dirty.is_empty(),
            "dirty_journals": dirty,
            "presets": self.list_presets().into_iter().map(|p| p.id).collect::<Vec<_>>(),
        })
    }

    fn resolve_seed(
        &self,
        req: &SetupInitRequest,
    ) -> Result<(Arc<dyn PresetProvider>, PresetSeed), DomainError> {
        let provider = match req.preset.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(id) => self.preset(id)?,
            None => self.default_preset()?,
        };
        let (primary, reality) = Self::derive_domains(
            provider.as_ref(),
            &req.domain,
            req.reality_domain.as_deref(),
        )?;
        let detected = self
            .network
            .as_ref()
            .and_then(|net| net.detect_public_ips().ok())
            .unwrap_or_default();
        let ipv4 = match req.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_owned(),
            None if detected.ipv4.len() == 1 => detected.ipv4[0].clone(),
            None if detected.ipv4.len() > 1 => {
                return Err(DomainError::validation(
                    "multiple public IPv4 addresses detected; specify ipv4 explicitly",
                ));
            }
            None => {
                return Err(DomainError::validation(
                    "could not auto-detect public IPv4; specify ipv4 explicitly",
                ));
            }
        };
        let ipv6 = match req.ipv6.as_deref() {
            Some(explicit) => explicit.trim().to_owned(),
            None if detected.ipv6.len() == 1 => detected.ipv6[0].clone(),
            None => String::new(),
        };
        let defaults = provider.wizard_defaults();
        let seed = PresetSeed {
            domain: primary,
            reality_domain: reality,
            ipv4,
            ipv6,
            enable_warp: req.enable_warp.unwrap_or(defaults.enable_warp),
            enable_cn_warp: req.enable_cn_warp.unwrap_or(defaults.enable_cn_warp),
            enable_web_services: req
                .enable_web_services
                .unwrap_or(defaults.enable_web_services),
            enable_distribution: req
                .enable_distribution
                .unwrap_or(defaults.enable_distribution),
            enable_shared_console: defaults.enable_shared_console,
            enable_vless_encryption: req
                .enable_vless_encryption
                .unwrap_or(defaults.enable_vless_encryption),
        };
        Ok((provider, seed))
    }

    fn rollback_fresh_inputs(&self) {
        // best-effort: removing partially staged fresh inputs before any prior config existed.
        let _ = std::fs::remove_file(self.store.config_dir.join("node.toml"));
        // best-effort: removing partially staged fresh secrets before any prior config existed.
        let _ = std::fs::remove_file(self.store.config_dir.join("secrets.json"));
    }
}

impl SetupPort for DeployDomain {
    fn node_phase(&self) -> NodePhase {
        if !self.dirty_journals().is_empty() {
            return NodePhase::RecoveryRequired;
        }
        if self.store.load_validated_inputs().is_ok() {
            NodePhase::Active
        } else {
            NodePhase::Uninitialized
        }
    }

    fn setup_status(&self) -> Result<SetupStatusResponse, DomainError> {
        let phase = self.node_phase();
        let existing = self.store.load_validated_inputs().ok();
        let current_release = self.store.pointer_raw("current").ok().flatten();
        let detected = self
            .network
            .as_ref()
            .and_then(|net| net.detect_public_ips().ok())
            .unwrap_or_default();
        let default_preset = self
            .default_preset()
            .map(|p| p.descriptor().id)
            .unwrap_or_else(|_| "generic".into());
        Ok(SetupStatusResponse {
            phase,
            configured: existing.is_some(),
            current_domain: existing.map(|v| v.config().node.domain.clone()),
            current_release,
            default_preset,
            presets: self.list_presets(),
            detected_ipv4: detected.ipv4,
            detected_ipv6: detected.ipv6,
        })
    }

    fn initialize_minimal(&self, req: &SetupInitRequest) -> Result<SetupInitResponse, DomainError> {
        let noop = |_: &str, _: JobStepStatus, _: Option<&str>| {};
        self.execute_setup_stepwise(req, &noop)
    }

    fn execute_setup_stepwise(
        &self,
        req: &SetupInitRequest,
        on_step: &StepObserver<'_>,
    ) -> Result<SetupInitResponse, DomainError> {
        if self.store.load_raw_inputs().is_ok() {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "node configuration already exists; edit via config center instead of re-initializing",
            ));
        }

        let (provider, seed) = self.resolve_seed(req)?;
        if !req.execute {
            let plan =
                self.initialize_from_preset(Some(&provider.descriptor().id), &seed, false)?;
            return Ok(SetupInitResponse {
                preset: plan.preset,
                digest: plan.digest,
                executed: false,
                release_id: None,
                console_url: Some(format!("https://{}/nc/", plan.config.node.domain)),
                config: plan.config,
                dns_token_saved: false,
                job_id: None,
                cutover_required: req.tls_mode != TlsBootstrapMode::ConfigOnly,
                csrf: None,
            });
        }

        let _lock = self.store.lock()?;
        if self.store.load_raw_inputs().is_ok() {
            return Err(DomainError::new(
                ErrorCode::Conflict,
                "node configuration appeared concurrently",
            ));
        }

        // Step 1: Config & cryptographic keys
        on_step("config", JobStepStatus::Running, None);
        let mut plan =
            match self.initialize_from_preset(Some(&provider.descriptor().id), &seed, true) {
                Ok(p) => p,
                Err(err) => {
                    on_step("config", JobStepStatus::Failed, Some(&err.detail));
                    return Err(err);
                }
            };
        if req.http_port.is_some() || req.https_port.is_some() || req.reality_port.is_some() {
            let (mut cfg, secrets) = self.store.load_raw_inputs()?;
            if let Some(p) = req.http_port {
                cfg.ports.http = p;
            }
            if let Some(p) = req.https_port {
                cfg.ports.https = p;
            }
            if let Some(p) = req.reality_port {
                cfg.ports.reality = p;
            }
            if cfg
                .management
                .as_ref()
                .is_some_and(|m| m.materialized_builtins)
            {
                cfg.management = None;
                nodectl_contracts::catalogue::materialize_legacy_v1_into_catalogue(&mut cfg);
            }
            let validated = match ValidatedConfig::try_new(cfg.clone(), secrets) {
                Ok(v) => v,
                Err(err) => {
                    self.rollback_fresh_inputs();
                    on_step("config", JobStepStatus::Failed, Some(&err.detail));
                    return Err(err);
                }
            };
            self.store.save_inputs(&validated)?;
            plan.config = cfg;
        }

        let mut dns_token_saved = false;
        if let Some(token) = req
            .cloudflare_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            if token.chars().any(char::is_control) {
                self.rollback_fresh_inputs();
                on_step(
                    "config",
                    JobStepStatus::Failed,
                    Some("invalid Cloudflare API token"),
                );
                return Err(DomainError::validation("invalid Cloudflare API token"));
            }
            let cred_dir = self.store.config_dir.join("credentials");
            private_dir(&cred_dir)?;
            atomic_write(&cred_dir.join("cloudflare-token"), token.as_bytes())?;
            dns_token_saved = true;
        }
        if let Some(email) = req
            .acme_email
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            let cred_dir = self.store.config_dir.join("credentials");
            private_dir(&cred_dir)?;
            atomic_write(&cred_dir.join("acme-email"), email.as_bytes())?;
        }
        on_step(
            "config",
            JobStepStatus::Done,
            Some(&plan.config.node.domain),
        );

        // Step 2: Dependencies (locked Xray v26.12.22 & Nginx with H3)
        if req.tls_mode == TlsBootstrapMode::ConfigOnly {
            on_step(
                "dependencies",
                JobStepStatus::Skipped,
                Some("config_only mode"),
            );
            on_step("dns_tls", JobStepStatus::Skipped, Some("config_only mode"));
        } else {
            on_step("dependencies", JobStepStatus::Running, None);
            let Some(prov) = &self.provisioner else {
                self.rollback_fresh_inputs();
                let err = DomainError::new(
                    ErrorCode::DependencyMissing,
                    "host provisioner not available",
                );
                on_step("dependencies", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            };
            if let Err(err) = prov
                .ensure_xray_binary(Path::new(&plan.config.runtime.xray_binary))
                .and_then(|()| {
                    prov.ensure_nginx_with_h3(Path::new(&plan.config.runtime.nginx_binary))
                })
            {
                self.rollback_fresh_inputs();
                on_step("dependencies", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
            // Now that locked Xray is installed, backfill VLESS ML-KEM-768 keys if Step 1
            // had to defer them on a fresh host.
            if seed.enable_vless_encryption && !plan.config.encrypted() {
                let (mut cfg, mut secrets) = self.store.load_raw_inputs()?;
                cfg.vless = Some(nodectl_contracts::config::Vless { encryption: true });
                if cfg
                    .management
                    .as_ref()
                    .is_some_and(|m| m.materialized_builtins)
                {
                    cfg.management = None;
                    nodectl_contracts::catalogue::materialize_legacy_v1_into_catalogue(&mut cfg);
                }
                if let Err(err) = self
                    .ensure_vless_keys_if_needed(&cfg, &mut secrets)
                    .and_then(|()| ValidatedConfig::try_new(cfg.clone(), secrets))
                    .and_then(|v| self.store.save_inputs(&v))
                {
                    self.rollback_fresh_inputs();
                    on_step("dependencies", JobStepStatus::Failed, Some(&err.detail));
                    return Err(err);
                }
                plan.config = cfg;
            }
            on_step(
                "dependencies",
                JobStepStatus::Done,
                Some("xray + nginx ready"),
            );

            // Step 3: DNS & TLS certificates
            on_step("dns_tls", JobStepStatus::Running, None);
            if req.tls_mode == TlsBootstrapMode::CloudflareAuto && !dns_token_saved {
                self.rollback_fresh_inputs();
                let err = DomainError::validation(
                    "Cloudflare Auto mode requires a Cloudflare DNS API token",
                );
                on_step("dns_tls", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
            if let Some(dns_tls) = &self.dns_tls {
                let cert_dir = Path::new(&plan.config.tls.domain_cert_dir);
                let email = req
                    .acme_email
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let res = match req.tls_mode {
                    TlsBootstrapMode::CloudflareAuto => {
                        let token = req.cloudflare_token.as_deref().unwrap_or_default().trim();
                        dns_tls.provision_cloudflare(
                            &plan.config.node.domain,
                            &plan.config.node.reality_domain,
                            &plan.config.node.ipv4,
                            (!plan.config.node.ipv6.is_empty())
                                .then_some(plan.config.node.ipv6.as_str()),
                            cert_dir,
                            token,
                            email,
                        )
                    }
                    TlsBootstrapMode::ManualHttp01 => {
                        dns_tls.provision_http01(&plan.config.node.domain, cert_dir, email)
                    }
                    TlsBootstrapMode::ConfigOnly => Ok("config_only mode".into()),
                };
                match res {
                    Ok(msg) => on_step("dns_tls", JobStepStatus::Done, Some(&msg)),
                    Err(err) => {
                        self.rollback_fresh_inputs();
                        on_step("dns_tls", JobStepStatus::Failed, Some(&err.detail));
                        return Err(err);
                    }
                }
            } else {
                on_step(
                    "dns_tls",
                    JobStepStatus::Done,
                    Some(if req.tls_mode == TlsBootstrapMode::CloudflareAuto {
                        "cloudflare credentials staged"
                    } else {
                        "manual DNS verified"
                    }),
                );
            }
        }

        // Step 4: Render immutable snapshot & pre-cutover config verification
        on_step("render_verify", JobStepStatus::Running, None);
        if req.tls_mode != TlsBootstrapMode::ConfigOnly
            && let Some(prov) = &self.provisioner
            && let Err(err) = prov
                .ensure_runtime_prerequisites(&plan.config)
                .and_then(|()| prov.ensure_ip_tls_cert(&plan.config))
        {
            self.rollback_fresh_inputs();
            on_step("render_verify", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        let mut release_id = match self.render_current() {
            Ok(id) => id,
            Err(err) => {
                self.rollback_fresh_inputs();
                on_step("render_verify", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };
        let cert_dir = Path::new(&plan.config.tls.domain_cert_dir);
        let tls_cert_ready =
            cert_dir.join("fullchain.pem").is_file() && cert_dir.join("privkey.pem").is_file();
        if req.tls_mode != TlsBootstrapMode::ConfigOnly
            && let Some(prov) = &self.provisioner
            && let Ok(rel_dir) = self.store.release_path(&release_id)
        {
            if let Err(err) = prov
                .provision_cn_geodata(&plan.config, &rel_dir)
                .and_then(|()| prov.provision_web_services(&plan.config, &rel_dir, &release_id))
            {
                self.rollback_fresh_inputs();
                on_step("render_verify", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
            if let Err(err) = prov.test_xray_config(
                Path::new(&plan.config.runtime.xray_binary),
                &rel_dir.join("xray.json"),
            ) {
                self.rollback_fresh_inputs();
                on_step("render_verify", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
            // best-effort: re-align log ownership if xray -test touched files as root.
            let _ = prov.ensure_runtime_prerequisites(&plan.config);
            if tls_cert_ready
                && let Err(err) = prov.test_nginx_config(
                    Path::new(&plan.config.runtime.nginx_binary),
                    &rel_dir.join("nginx.conf"),
                )
            {
                self.rollback_fresh_inputs();
                on_step("render_verify", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        }
        on_step("render_verify", JobStepStatus::Done, Some(&release_id));

        // Step 5: Activate services & mark cutover
        let cutover_required = req.tls_mode != TlsBootstrapMode::ConfigOnly && tls_cert_ready;
        if cutover_required {
            on_step("cutover", JobStepStatus::Running, None);
            if let (Some(prov), Some(systemd)) = (&self.provisioner, &self.systemd) {
                match Self::activate_production_host(
                    &self.store,
                    &self.render_contributors,
                    prov.as_ref(),
                    systemd.as_ref(),
                    None,
                    false,
                ) {
                    Ok((new_rel_id, _cutover_scheduled)) => {
                        release_id = new_rel_id;
                    }
                    Err(err) => {
                        self.rollback_fresh_inputs();
                        on_step("cutover", JobStepStatus::Failed, Some(&err.detail));
                        return Err(err);
                    }
                }
            } else {
                self.store.set_pointer("current", Some(&release_id))?;
            }
            on_step(
                "cutover",
                JobStepStatus::Done,
                Some(&format!("https://{}/nc/", plan.config.node.domain)),
            );
        } else {
            self.store.set_pointer("current", Some(&release_id))?;
            let reason = if req.tls_mode == TlsBootstrapMode::ConfigOnly {
                "config_only mode"
            } else {
                "TLS certificate not yet present; snapshot staged"
            };
            on_step("cutover", JobStepStatus::Skipped, Some(reason));
        }

        let console_url = Some(format!("https://{}/nc/", plan.config.node.domain));
        Ok(SetupInitResponse {
            preset: plan.preset,
            digest: plan.digest,
            executed: true,
            release_id: Some(release_id),
            config: plan.config,
            dns_token_saved,
            job_id: None,
            console_url,
            cutover_required,
            csrf: None,
        })
    }
}

impl UpgradeStatusPort for DeployDomain {
    fn upgrade_pending(&self) -> bool {
        self.store
            .state_dir
            .join("admin/version-switch.json")
            .exists()
    }
}

fn reload_nginx_if_active(systemd: Option<&Arc<dyn SystemdPort>>) -> Result<(), DomainError> {
    if cfg!(target_os = "linux")
        && let Some(sd) = systemd
    {
        // Only reload Nginx when it is already active in production mode. During initial
        // ACME certificate issuance (before Nginx H3 installation or port-443 cutover),
        // Nginx is not yet active and Step 7 (`activate_production_host`) activates it next.
        if sd
            .status("nginx")
            .is_ok_and(|st| st.active_state == "active")
        {
            sd.reload("nginx")?;
        }
    }
    Ok(())
}

impl RenewHookContributor for DeployDomain {
    fn id(&self) -> &'static str {
        "dom.deploy"
    }

    fn on_certificate_renewed(&self, config: &Config) -> Result<(), DomainError> {
        if let Some(prov) = self.provisioner.as_ref() {
            // best-effort: preserve 0750/0640 root:<nginx_user> cert permissions after renewal.
            let _ = prov.ensure_runtime_prerequisites(config);
        }
        reload_nginx_if_active(self.systemd.as_ref())
    }
}

struct DeployRenewHook {
    systemd: Option<Arc<dyn SystemdPort>>,
    provisioner: Option<Arc<dyn HostProvisionerPort>>,
}

impl RenewHookContributor for DeployRenewHook {
    fn id(&self) -> &'static str {
        "dom.deploy"
    }

    fn on_certificate_renewed(&self, config: &Config) -> Result<(), DomainError> {
        if let Some(prov) = self.provisioner.as_ref() {
            // best-effort: preserve 0750/0640 root:<nginx_user> cert permissions after renewal.
            let _ = prov.ensure_runtime_prerequisites(config);
        }
        reload_nginx_if_active(self.systemd.as_ref())
    }
}

impl DomainModule for DeployDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.deploy",
            depends_on: &["sys.store"],
            owned_state_paths: &[
                "releases",
                "checks",
                "success",
                "transaction.json",
                "admin/backups",
            ],
            managed_systemd_units: &["nginx", "xray"],
            config_sections: &[
                "node",
                "ports",
                "transport",
                "tls",
                "website",
                "runtime",
                "clients",
            ],
        }
    }

    fn renew_hook(&self) -> Option<Arc<dyn RenewHookContributor>> {
        Some(Arc::new(DeployRenewHook {
            systemd: self.systemd.clone(),
            provisioner: self.provisioner.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        PresetDescriptor, SafetyPolicy,
        config::{
            Clients, CnWarp, Config, Distribution, EncryptionPair, EncryptionSecrets, Node, Ports,
            Reality, Runtime, Tls, Transport, Vless, Warp, WebServices, Website, Ws, Xhttp,
        },
        ports::DetectedHostIps,
        spi::WizardDefaults,
    };
    use std::sync::Mutex;

    struct FakePreset;
    impl PresetProvider for FakePreset {
        fn descriptor(&self) -> PresetDescriptor {
            PresetDescriptor {
                id: "test".into(),
                display_name: "Test Preset".into(),
                summary: "Synthetic test preset".into(),
                default_active: true,
                policy: SafetyPolicy::standard(),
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
                xhttp_weight: 60,
                ws_weight: 20,
                reality_weight: 20,
                enable_warp: false,
                enable_cn_warp: false,
                enable_web_services: false,
                enable_distribution: true,
                enable_vless_encryption: true,
                enable_shared_console: true,
            }
        }
        fn default_safety_policy(&self) -> SafetyPolicy {
            SafetyPolicy::standard()
        }
        fn materialize(&self, seed: &PresetSeed) -> Config {
            let mut fingerprint_weights = BTreeMap::new();
            fingerprint_weights.insert("chrome".into(), 5);
            Config {
                schema_version: 1,
                node: Node {
                    domain: seed.domain.clone(),
                    aliases: Vec::new(),
                    reality_domain: seed.reality_domain.clone(),
                    ipv4: seed.ipv4.clone(),
                    ipv6: seed.ipv6.clone(),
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
                        socket: "/tmp/vless-xhttp.socket".into(),
                    },
                    ws: Ws {
                        path: "/api/events/02/channel".into(),
                        socket: "/tmp/vless-ws.socket".into(),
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
                    xhttp_weight: 60,
                    ws_weight: 20,
                    reality_weight: 20,
                    fingerprint_weights,
                },
                warp: Warp {
                    enabled: false,
                    config_file: "/etc/usque/config.json".into(),
                    take_over_default_route: false,
                },
                vless: seed
                    .enable_vless_encryption
                    .then_some(Vless { encryption: true }),
                distribution: None,
                cn_warp: None,
                web_services: None,
                management: None,
                auth_portal: None,
                shared_console: seed.enable_shared_console,
                preset: Some("test".into()),
                policy: Some(SafetyPolicy::standard()),
                edge: None,
                xray: None,
            }
        }
    }

    struct FakeKeygen {
        available: bool,
    }
    impl KeyGeneratorPort for FakeKeygen {
        fn is_available(&self, _config: &Config) -> bool {
            self.available
        }
        fn generate_vless_encryption(
            &self,
            _config: &Config,
        ) -> Result<EncryptionSecrets, DomainError> {
            let pair = |seed: u8| EncryptionPair {
                decryption: format!(
                    "mlkem768x25519plus.native.600s.{}",
                    URL_SAFE_NO_PAD.encode([seed; 64])
                ),
                encryption: format!(
                    "mlkem768x25519plus.native.0rtt.{}",
                    URL_SAFE_NO_PAD.encode([seed; 1184])
                ),
            };
            Ok(EncryptionSecrets {
                xhttp: pair(1),
                ws: pair(2),
                reality: pair(3),
            })
        }
    }

    struct FakeNetwork(DetectedHostIps);
    impl HostNetworkPort for FakeNetwork {
        fn detect_public_ips(&self) -> Result<DetectedHostIps, DomainError> {
            Ok(self.0.clone())
        }
    }

    struct FakeFloor((u32, u32, u32));
    impl DowngradeFloorContributor for FakeFloor {
        fn id(&self) -> &'static str {
            "fake-floor"
        }
        fn minimum_version(
            &self,
            _state_dir: &Path,
        ) -> Result<Option<(u32, u32, u32)>, DomainError> {
            Ok(Some(self.0))
        }
    }

    #[test]
    fn keygen_available_populates_vless_secrets_and_unavailable_defers_cleanly() {
        let seed = PresetSeed {
            domain: "edge.example.com".into(),
            reality_domain: "files.example.com".into(),
            ipv4: "203.0.113.10".into(),
            ipv6: String::new(),
            enable_warp: false,
            enable_cn_warp: false,
            enable_web_services: false,
            enable_distribution: true,
            enable_shared_console: true,
            enable_vless_encryption: true,
        };

        let tmp1 = tempfile::tempdir().unwrap();
        let dom_available = DeployDomain::new(
            ReleaseStore::new(tmp1.path().join("cfg"), tmp1.path().join("state")).unwrap(),
            vec![Arc::new(FakePreset)],
            vec![Arc::new(FakeFloor((0, 14, 0)))],
            vec![],
            Some(Arc::new(FakeKeygen { available: true })),
            None,
            None,
            None,
        );
        let plan = dom_available
            .initialize_from_preset(None, &seed, true)
            .unwrap();
        assert!(plan.config.encrypted());
        assert_eq!(
            dom_available.minimum_downgrade_version().unwrap(),
            (0, 14, 0)
        );

        let tmp2 = tempfile::tempdir().unwrap();
        let dom_unavailable = DeployDomain::new(
            ReleaseStore::new(tmp2.path().join("cfg"), tmp2.path().join("state")).unwrap(),
            vec![Arc::new(FakePreset)],
            vec![],
            vec![],
            Some(Arc::new(FakeKeygen { available: false })),
            None,
            None,
            None,
        );
        let deferred = dom_unavailable
            .initialize_from_preset(None, &seed, true)
            .unwrap();
        assert!(!deferred.config.encrypted());
        assert_eq!(
            dom_unavailable.minimum_downgrade_version().unwrap(),
            (0, 6, 5)
        );
    }

    #[test]
    fn minimal_setup_tracks_steps_transitions_phase_and_blocks_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let net = Arc::new(FakeNetwork(DetectedHostIps {
            ipv4: vec!["203.0.113.42".into()],
            ipv6: vec!["2001:db8::42".into()],
        }));
        let dom = DeployDomain::new(
            ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap(),
            vec![Arc::new(FakePreset)],
            vec![],
            vec![],
            None,
            Some(net),
            None,
            None,
        );

        assert_eq!(dom.node_phase(), NodePhase::Uninitialized);
        let status = dom.setup_status().unwrap();
        assert_eq!(status.phase, NodePhase::Uninitialized);
        assert_eq!(status.detected_ipv4, vec!["203.0.113.42"]);

        let events = Mutex::new(Vec::<(String, JobStepStatus)>::new());
        let observer = |id: &str, st: JobStepStatus, _: Option<&str>| {
            events.lock().unwrap().push((id.to_owned(), st));
        };
        let res = dom
            .execute_setup_stepwise(
                &SetupInitRequest {
                    domain: "example.com".into(),
                    tls_mode: TlsBootstrapMode::ConfigOnly,
                    execute: true,
                    ..Default::default()
                },
                &observer,
            )
            .unwrap();
        assert!(res.executed);
        assert!(res.release_id.is_some());
        assert_eq!(dom.node_phase(), NodePhase::Active);
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|(id, st)| id == "config" && *st == JobStepStatus::Done)
        );
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|(id, st)| id == "render_verify" && *st == JobStepStatus::Done)
        );

        let err = dom
            .initialize_minimal(&SetupInitRequest {
                domain: "other.com".into(),
                tls_mode: TlsBootstrapMode::ConfigOnly,
                execute: true,
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict);
    }

    struct FullStackPreset;
    impl PresetProvider for FullStackPreset {
        fn descriptor(&self) -> PresetDescriptor {
            PresetDescriptor {
                id: "fullstack".into(),
                display_name: "Full Stack Preset".into(),
                summary: "Synthetic full-stack preset for merge verification".into(),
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
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                enable_warp: true,
                enable_cn_warp: true,
                enable_web_services: true,
                enable_distribution: true,
                enable_vless_encryption: true,
                enable_shared_console: true,
            }
        }
        fn default_safety_policy(&self) -> SafetyPolicy {
            let mut p = SafetyPolicy::standard();
            p.profile = "fullstack".into();
            p.require_http3 = true;
            p
        }
        fn materialize(&self, seed: &PresetSeed) -> Config {
            let mut fingerprint_weights = BTreeMap::new();
            fingerprint_weights.insert("chrome".into(), 5);
            fingerprint_weights.insert("firefox".into(), 3);
            fingerprint_weights.insert("ios".into(), 2);
            fingerprint_weights.insert("qq".into(), 1);
            Config {
                schema_version: 1,
                node: Node {
                    domain: seed.domain.clone(),
                    aliases: Vec::new(),
                    reality_domain: seed.reality_domain.clone(),
                    ipv4: seed.ipv4.clone(),
                    ipv6: seed.ipv6.clone(),
                },
                ports: Ports {
                    http: 80,
                    https: 443,
                    reality: 8443,
                },
                transport: Transport {
                    xhttp: Xhttp {
                        path: "/assets/modules/preset-default/stream/".into(),
                        mode: "stream-one".into(),
                        socket: "/tmp/preset-xhttp.socket".into(),
                    },
                    ws: Ws {
                        path: "/api/events/preset-default/channel".into(),
                        socket: "/tmp/preset-ws.socket".into(),
                    },
                    reality: Reality {
                        path: "/assets/modules/preset-reality/stream/".into(),
                        mode: "stream-one".into(),
                    },
                },
                tls: Tls {
                    protocols: vec!["TLSv1.3".into()],
                    http2: true,
                    http3: true,
                    alt_svc_max_age: 86400,
                    domain_cert_dir: "/etc/ssl/preset/domain".into(),
                    ip_cert_dir: "/etc/ssl/preset/ip".into(),
                },
                website: Website {
                    root: "/var/www/preset".into(),
                    reserved_paths: vec!["/.well-known/".into()],
                },
                runtime: Runtime {
                    xray_binary: "/opt/preset/xray".into(),
                    nginx_binary: "/opt/preset/nginx".into(),
                    usque_binary: "/opt/preset/usque".into(),
                    xray_user: "xray".into(),
                    nginx_user: "www-data".into(),
                    log_root: "/var/log/preset".into(),
                },
                clients: Clients {
                    xhttp_weight: 80,
                    ws_weight: 15,
                    reality_weight: 5,
                    fingerprint_weights,
                },
                warp: Warp {
                    enabled: seed.enable_warp,
                    config_file: "/etc/preset-usque/config.json".into(),
                    take_over_default_route: false,
                },
                vless: seed
                    .enable_vless_encryption
                    .then_some(Vless { encryption: true }),
                distribution: Some(Distribution {
                    enabled: seed.enable_distribution,
                    ..Default::default()
                }),
                cn_warp: Some(CnWarp::default_managed(seed.enable_cn_warp)),
                web_services: Some(WebServices::default_managed(seed.enable_web_services)),
                management: None,
                auth_portal: None,
                shared_console: seed.enable_shared_console,
                preset: Some("fullstack".into()),
                policy: Some(self.default_safety_policy()),
                edge: None,
                xray: None,
            }
        }
    }

    #[test]
    fn merge_preset_defaults_preserves_host_identity_and_immutable_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let dom = DeployDomain::new(
            ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap(),
            vec![Arc::new(FullStackPreset)],
            vec![],
            vec![],
            None,
            None,
            None,
            None,
        );

        let mut current = FakePreset.materialize(&PresetSeed {
            domain: "node-a.example.com".into(),
            reality_domain: "files-a.example.com".into(),
            ipv4: "203.0.113.77".into(),
            ipv6: "2001:db8::77".into(),
            enable_warp: false,
            enable_cn_warp: false,
            enable_web_services: false,
            enable_distribution: false,
            enable_shared_console: false,
            enable_vless_encryption: false,
        });
        current.node.aliases = vec!["cdn.example.com".into()];
        current.ports.reality = 9444;
        current.transport.xhttp.path = "/assets/modules/keep-xhttp/stream/".into();
        current.transport.xhttp.socket = "/run/keep-xhttp.sock".into();
        current.transport.ws.path = "/api/events/keep-ws/channel".into();
        current.transport.ws.socket = "/run/keep-ws.sock".into();
        current.transport.reality.path = "/assets/modules/keep-reality/stream/".into();
        current.tls.domain_cert_dir = "/etc/ssl/host-custom/domain".into();
        current.tls.ip_cert_dir = "/etc/ssl/host-custom/ip".into();
        current.website.root = "/srv/www/custom".into();
        current.website.reserved_paths = vec!["/.well-known/".into(), "/custom-static/".into()];
        current.runtime.xray_binary = "/usr/local/bin/custom-xray".into();
        current.warp.config_file = "/etc/custom-warp/config.json".into();
        current.cn_warp = Some(CnWarp {
            enabled: false,
            interface: "warp-cn".into(),
            config_file: "/etc/custom-cn-warp/config.json".into(),
            routing_table: 5271,
            rule_priority: 15271,
            socket_mark: 5271,
            geodata_dir: "/var/lib/custom-geodata".into(),
        });
        current.web_services = Some(WebServices {
            enabled: false,
            librespeed_port: 8989,
            openlist_port: 5244,
            openlist_data_dir: "/var/lib/custom-openlist".into(),
            openlist_files_dir: "/var/lib/custom-openlist-files".into(),
            download_size_mib: 128,
        });

        let merged = dom.merge_preset_defaults(&current, "fullstack").unwrap();

        // Host identity & transport paths preserved
        assert_eq!(merged.node.domain, "node-a.example.com");
        assert_eq!(merged.node.reality_domain, "files-a.example.com");
        assert_eq!(merged.node.aliases, vec!["cdn.example.com"]);
        assert_eq!(merged.node.ipv4, "203.0.113.77");
        assert_eq!(merged.node.ipv6, "2001:db8::77");
        assert_eq!(
            merged.transport.xhttp.path,
            "/assets/modules/keep-xhttp/stream/"
        );
        assert_eq!(merged.transport.xhttp.socket, "/run/keep-xhttp.sock");
        assert_eq!(merged.transport.ws.path, "/api/events/keep-ws/channel");
        assert_eq!(merged.transport.ws.socket, "/run/keep-ws.sock");
        assert_eq!(
            merged.transport.reality.path,
            "/assets/modules/keep-reality/stream/"
        );

        // ImmutableBoundary host paths preserved
        assert_eq!(merged.tls.domain_cert_dir, "/etc/ssl/host-custom/domain");
        assert_eq!(merged.tls.ip_cert_dir, "/etc/ssl/host-custom/ip");
        assert_eq!(merged.website.root, "/srv/www/custom");
        assert_eq!(
            merged.website.reserved_paths,
            vec!["/.well-known/", "/custom-static/"]
        );
        assert_eq!(merged.runtime.xray_binary, "/usr/local/bin/custom-xray");
        assert_eq!(merged.warp.config_file, "/etc/custom-warp/config.json");
        let cn = merged.cn_warp.as_ref().unwrap();
        assert_eq!(cn.config_file, "/etc/custom-cn-warp/config.json");
        assert_eq!(cn.geodata_dir, "/var/lib/custom-geodata");
        let web = merged.web_services.as_ref().unwrap();
        assert_eq!(web.openlist_data_dir, "/var/lib/custom-openlist");
        assert_eq!(web.openlist_files_dir, "/var/lib/custom-openlist-files");

        // Preset defaults applied
        assert_eq!(merged.ports.http, 80);
        assert_eq!(merged.ports.https, 443);
        assert_eq!(merged.ports.reality, 8443);
        assert_eq!(merged.clients.xhttp_weight, 80);
        assert_eq!(merged.clients.ws_weight, 15);
        assert_eq!(merged.clients.reality_weight, 5);
        assert_eq!(merged.clients.fingerprint_weights.get("chrome"), Some(&5));
        assert_eq!(merged.clients.fingerprint_weights.get("firefox"), Some(&3));
        assert_eq!(merged.clients.fingerprint_weights.get("ios"), Some(&2));
        assert_eq!(merged.clients.fingerprint_weights.get("qq"), Some(&1));
        assert!(merged.warp.enabled);
        assert!(!merged.warp.take_over_default_route);
        assert!(cn.enabled);
        assert!(web.enabled);
        assert!(merged.distributes());
        assert!(merged.encrypted());
        assert!(merged.shared_console);
        assert_eq!(merged.preset.as_deref(), Some("fullstack"));

        // Mutation evaluation passes cleanly with step-up unlock (zero ImmutableBoundary violations)
        let diffs = nodectl_contracts::evaluate_mutation(
            &current,
            &merged,
            &current.effective_policy(),
            true,
        )
        .unwrap();
        assert!(!diffs.is_empty());

        // Negative control: unknown preset ID returns NotFound
        let err = dom
            .merge_preset_defaults(&current, "nonexistent-preset")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    struct MaterializedPreset;
    impl PresetProvider for MaterializedPreset {
        fn descriptor(&self) -> PresetDescriptor {
            PresetDescriptor {
                id: "mat".into(),
                display_name: "Materialized Test Preset".into(),
                summary: "Preset that materializes defaults during materialize()".into(),
                default_active: true,
                policy: SafetyPolicy::standard(),
                wizard_defaults: self.wizard_defaults(),
            }
        }
        fn wizard_defaults(&self) -> WizardDefaults {
            FakePreset.wizard_defaults()
        }
        fn default_safety_policy(&self) -> SafetyPolicy {
            SafetyPolicy::standard()
        }
        fn materialize(&self, seed: &PresetSeed) -> Config {
            let mut cfg = FakePreset.materialize(seed);
            cfg.transport.xhttp.path = "/assets/modules/0000000000000001/stream/".into();
            cfg.transport.ws.path = "/api/events/0000000000000002/channel".into();
            cfg.transport.reality.path = "/assets/modules/0000000000000003/stream/".into();
            nodectl_contracts::catalogue::materialize_legacy_v1_into_catalogue(&mut cfg);
            cfg
        }
    }

    #[test]
    fn fresh_setup_materialization_syncs_random_paths_custom_port_and_deferred_vless() {
        use nodectl_contracts::catalogue::{seed_host_uuid, seed_inbound_uuid};

        let tmp = tempfile::tempdir().unwrap();
        let net = Arc::new(FakeNetwork(DetectedHostIps {
            ipv4: vec!["203.0.113.42".into()],
            ipv6: vec![],
        }));
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = DeployDomain::new(
            store.clone(),
            vec![Arc::new(MaterializedPreset)],
            vec![],
            vec![],
            Some(Arc::new(FakeKeygen { available: false })),
            Some(net),
            None,
            None,
        );

        let observer = |_: &str, _: JobStepStatus, _: Option<&str>| {};
        let res = dom
            .execute_setup_stepwise(
                &SetupInitRequest {
                    domain: "example.com".into(),
                    tls_mode: TlsBootstrapMode::ConfigOnly,
                    reality_port: Some(9444),
                    execute: true,
                    ..Default::default()
                },
                &observer,
            )
            .unwrap();

        let (cfg, secrets) = store.load_raw_inputs().unwrap();
        assert!(
            secrets
                .master_seed
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            "fresh setup must populate secrets.master_seed"
        );
        let m = cfg
            .management
            .as_ref()
            .expect("materialized preset must populate management");
        assert!(m.materialized_builtins);

        let xh = m.inbounds.get(&seed_inbound_uuid("xhttp")).unwrap();
        let ws = m.inbounds.get(&seed_inbound_uuid("ws")).unwrap();
        let re = m.inbounds.get(&seed_inbound_uuid("reality")).unwrap();

        assert_ne!(xh.path, "/assets/modules/0000000000000001/stream/");
        assert_ne!(ws.path, "/api/events/0000000000000002/channel");
        assert_ne!(re.path, "/assets/modules/0000000000000003/stream/");
        assert_eq!(xh.path, cfg.transport.xhttp.path);
        assert_eq!(ws.path, cfg.transport.ws.path);
        assert_eq!(re.path, cfg.transport.reality.path);
        assert_eq!(re.port, 9444);
        assert_eq!(re.reality_target.as_deref(), Some("127.0.0.1:443"));
        assert!(
            re.reality_server_names
                .as_ref()
                .is_some_and(|names| names.contains(&cfg.node.reality_domain))
        );
        assert_eq!(xh.vless_encryption, Some(false));
        assert_eq!(ws.vless_encryption, Some(false));
        assert_eq!(re.vless_encryption, Some(false));

        let re_host = m.hosts.get(&seed_host_uuid("reality:default")).unwrap();
        assert_eq!(re_host.port, 9444);
        assert_eq!(re_host.path, re.path);
        assert_eq!(res.config.ports.reality, 9444);
    }
}
