use nodectl_contracts::{
    Config, ValidatedConfig,
    ports::{HostProvisionerPort, SystemdPort},
    spi::{
        HealthCheck, HealthContributor, LifecycleContributor, RenewHookContributor, RuntimeAdapter,
    },
};
use nodectl_kernel::{
    DomainError, ErrorCode, RollbackLedger,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use nodectl_sys_store::{BackupStore, ReleaseStore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    marker::PhantomData,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Typestate markers enforcing strict transactional progression at compile time:
/// `Prepared -> Checked -> Applied -> Committed`.
pub struct Prepared;
pub struct Checked;
pub struct Applied;
pub struct Committed;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceClient {
    pub binary: PathBuf,
    pub sha256: String,
    pub version: String,
    pub probe_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckReceipt {
    pub release: String,
    pub reference: ReferenceClient,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionJournal {
    pub release: String,
    pub previous: Option<String>,
    pub phase: String,
    #[serde(default)]
    pub backup_id: Option<String>,
}

/// Report returned by `recover_interrupted` when clearing crashed transaction journals.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub recovered: bool,
    pub cleared_journals: Vec<String>,
    pub restored_release: Option<String>,
    pub restored_units: Vec<String>,
}

/// Runtime hooks passed into `Transaction::apply` so every enabled domain participates
/// in preflight, runtime adapter binary verification, unit activation, and post-apply health.
#[derive(Clone, Default)]
pub struct ApplyHooks {
    pub lifecycle: Vec<Arc<dyn LifecycleContributor>>,
    pub health: Vec<Arc<dyn HealthContributor>>,
    pub adapters: Vec<Arc<dyn RuntimeAdapter>>,
    pub provisioner: Option<Arc<dyn HostProvisionerPort>>,
    pub systemd: Option<Arc<dyn SystemdPort>>,
    /// Optional rendered `/etc/nodectl-admin/shared.d/console.conf` snippet installed when
    /// `config.shared_console` is enabled.
    pub shared_nginx_conf: Option<String>,
    /// If true, executes Linux host file/unit installation and systemd restarts.
    pub execute_host_units: bool,
}

/// Compile-time typestate transaction coordinator with RAII `RollbackLedger`.
///
/// Impossible to call `apply()` without first obtaining a verified `Transaction<Checked>`,
/// and impossible to call `commit()` before `apply()` + post-apply health checks succeed.
/// If dropped in `Applied` before `commit()`, `RollbackLedger`'s `Drop` safeguard automatically
/// reverses all mutations in strict LIFO order.
#[must_use = "Transaction must advance to Committed or be explicitly rolled back"]
pub struct Transaction<State> {
    release_id: String,
    previous_id: Option<String>,
    validated: ValidatedConfig,
    ledger: RollbackLedger,
    checks: Vec<HealthCheck>,
    backup_id: Option<String>,
    activated_units: Vec<String>,
    _state: PhantomData<State>,
}

impl Transaction<Prepared> {
    pub fn prepare(
        release_id: String,
        previous_id: Option<String>,
        validated: ValidatedConfig,
    ) -> Self {
        Self {
            release_id,
            previous_id,
            validated,
            ledger: RollbackLedger::new(),
            checks: Vec::new(),
            backup_id: None,
            activated_units: Vec::new(),
            _state: PhantomData,
        }
    }

    pub fn preflight_and_check(
        self,
        store: &ReleaseStore,
        reference: ReferenceClient,
        contributors: &[Arc<dyn LifecycleContributor>],
    ) -> Result<Transaction<Checked>, DomainError> {
        self.preflight_and_check_with_adapters(store, reference, contributors, &[], None)
    }

    pub fn preflight_and_check_with_adapters(
        self,
        store: &ReleaseStore,
        reference: ReferenceClient,
        contributors: &[Arc<dyn LifecycleContributor>],
        adapters: &[Arc<dyn RuntimeAdapter>],
        provisioner: Option<&dyn HostProvisionerPort>,
    ) -> Result<Transaction<Checked>, DomainError> {
        let cfg = self.validated.config();
        for contributor in contributors {
            contributor.preflight(cfg)?;
        }
        for adapter in adapters {
            if adapter.is_active(cfg) {
                adapter.verify_binary()?;
            }
        }
        if let Some(prov) = provisioner
            && let Ok(rel_dir) = store.release_path(&self.release_id)
        {
            // Ensure geodata exists before testing Xray config (read-only check never mutates live web bundles).
            prov.provision_cn_geodata(cfg, &rel_dir)?;

            let xray_conf = rel_dir.join("xray.json");
            if xray_conf.is_file() && Path::new(&cfg.runtime.xray_binary).is_file() {
                prov.test_xray_config(Path::new(&cfg.runtime.xray_binary), &xray_conf)?;
                // best-effort: re-align log dir ownership if xray -test touched log files as root.
                let _ = prov.ensure_runtime_prerequisites(cfg);
            }
            let nginx_conf = rel_dir.join("nginx.conf");
            let cert_dir = Path::new(&cfg.tls.domain_cert_dir);
            if nginx_conf.is_file()
                && Path::new(&cfg.runtime.nginx_binary).is_file()
                && cert_dir.join("fullchain.pem").is_file()
                && cert_dir.join("privkey.pem").is_file()
            {
                prov.test_nginx_config(Path::new(&cfg.runtime.nginx_binary), &nginx_conf)?;
            }
        }

        let checks_dir = store.state_dir.join("checks");
        private_dir(&checks_dir)?;
        let receipt = CheckReceipt {
            release: self.release_id.clone(),
            reference,
        };
        let bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode check receipt").with_source(e)
        })?;
        atomic_write(&checks_dir.join(&self.release_id), &bytes)?;

        Ok(Transaction {
            release_id: self.release_id,
            previous_id: self.previous_id,
            validated: self.validated,
            ledger: self.ledger,
            checks: self.checks,
            backup_id: self.backup_id,
            activated_units: self.activated_units,
            _state: PhantomData,
        })
    }
}

/// Returns a human-readable reason if an optional operator-provisioned companion unit
/// (`usque-warp`, `usque-cn`, `librespeed`, `openlist`) lacks its host binary or registration
/// config file on disk, so core proxy/HTTPS activation never aborts on unprovisioned addons.
pub fn optional_unit_missing_reason(cfg: &Config, svc: &str) -> Option<&'static str> {
    match svc {
        "usque-warp" => {
            if !Path::new(&cfg.runtime.usque_binary).is_file() {
                return Some("usque binary not installed");
            }
            if !Path::new(&cfg.warp.config_file).is_file() {
                return Some("WARP registration config not present");
            }
            None
        }
        "usque-cn" => {
            if !Path::new(&cfg.runtime.usque_binary).is_file() {
                return Some("usque binary not installed");
            }
            let cn_cfg = cfg
                .cn_warp
                .as_ref()
                .map(|w| w.config_file.as_str())
                .unwrap_or("/etc/usque-cn/config.json");
            if !Path::new(cn_cfg).is_file() {
                return Some("CN WARP registration config not present");
            }
            None
        }
        "librespeed" => {
            if !Path::new("/usr/local/bin/speedtest-backend").is_file()
                || !Path::new("/etc/nodectl-services/librespeed.toml").is_file()
            {
                return Some("LibreSpeed binary or settings.toml not provisioned");
            }
            None
        }
        "openlist" => {
            if !Path::new("/usr/local/bin/openlist").is_file() {
                return Some("OpenList binary not provisioned");
            }
            None
        }
        _ => None,
    }
}

/// Returns `true` when `/etc/systemd/system/nodectl-admin.service` is currently running in
/// bootstrap HTTPS mode (holding port 443 directly before Nginx cutover).
pub fn is_bootstrap_admin_holding_443() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    fs::read_to_string("/etc/systemd/system/nodectl-admin.service")
        .ok()
        .is_some_and(|u| u.contains("--tls-cert") || u.contains("--listen 0.0.0.0:"))
}

/// Discover every rendered systemd unit (`systemd/*.service`) inside a release directory.
pub fn discover_release_units(release_dir: &Path) -> Result<BTreeMap<String, String>, DomainError> {
    let dir = release_dir.join("systemd");
    let mut out = BTreeMap::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(&dir).map_err(|e| DomainError::io("read release systemd dir", e))? {
        let entry = entry.map_err(|e| DomainError::io("read release systemd entry", e))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(".service")
        {
            let content = fs::read_to_string(&path)
                .map_err(|e| DomainError::io(format!("read rendered unit {name}"), e))?;
            out.insert(name.to_owned(), content);
        }
    }
    Ok(out)
}

impl Transaction<Checked> {
    pub fn apply(
        self,
        store: &ReleaseStore,
        systemd: &dyn SystemdPort,
        contributors: &[Arc<dyn LifecycleContributor>],
    ) -> Result<Transaction<Applied>, DomainError> {
        let hooks = ApplyHooks {
            lifecycle: contributors.to_vec(),
            health: Vec::new(),
            adapters: Vec::new(),
            provisioner: None,
            systemd: None,
            shared_nginx_conf: None,
            execute_host_units: true,
        };
        self.apply_full(store, Some(systemd), &hooks, "apply")
    }

    pub fn apply_full(
        mut self,
        store: &ReleaseStore,
        systemd_override: Option<&dyn SystemdPort>,
        hooks: &ApplyHooks,
        backup_reason: &str,
    ) -> Result<Transaction<Applied>, DomainError> {
        let receipt_path = store.state_dir.join("checks").join(&self.release_id);
        check_private(&receipt_path, false)?;

        // 1. Capture pre-apply backup snapshot when existing inputs are present.
        let prev_inputs = (
            fs::read_to_string(store.config_dir.join("node.toml")).ok(),
            fs::read_to_string(store.config_dir.join("secrets.json")).ok(),
        );
        let backup_id =
            if let (Some(old_toml), Some(old_secrets)) = (&prev_inputs.0, &prev_inputs.1) {
                let backups = BackupStore::new(store.state_dir.join("admin"));
                let snap = backups.create(backup_reason, old_toml.clone(), old_secrets.clone())?;
                Some(snap.id)
            } else {
                None
            };

        // 2. Write transaction journal so crash recovery always knows the exact previous state.
        let journal_path = store.state_dir.join("transaction.json");
        let journal = TransactionJournal {
            release: self.release_id.clone(),
            previous: self.previous_id.clone(),
            phase: "applying".into(),
            backup_id: backup_id.clone(),
        };
        let jbytes = serde_json::to_vec_pretty(&journal).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode transaction.json").with_source(e)
        })?;
        atomic_write(&journal_path, &jbytes)?;

        let rollback_and_clear = |ledger: &mut RollbackLedger| -> Result<(), DomainError> {
            ledger.rollback()?;
            if journal_path.exists() {
                fs::remove_file(&journal_path)
                    .map_err(|e| DomainError::io("clear transaction.json on rollback", e))?;
            }
            Ok(())
        };

        // 3. Register LIFO rollback of inputs + release pointer BEFORE mutating them.
        if let (Some(old_toml), Some(old_secrets)) = prev_inputs {
            let cfg_dir = store.config_dir.clone();
            self.ledger.push("restore-inputs", move || {
                atomic_write(&cfg_dir.join("node.toml"), old_toml.as_bytes())?;
                atomic_write(&cfg_dir.join("secrets.json"), old_secrets.as_bytes())
            });
        }
        let prev_for_undo = self.previous_id.clone();
        let store_clone = store.clone();
        self.ledger.push("restore-current-pointer", move || {
            store_clone.set_pointer("current", prev_for_undo.as_deref())
        });

        // 4. Persist validated inputs & activate ALL rendered release systemd units.
        if let Err(err) = store.save_inputs(&self.validated) {
            let _ = rollback_and_clear(&mut self.ledger);
            return Err(err);
        }

        let systemd_ref: Option<&dyn SystemdPort> = systemd_override.or(hooks.systemd.as_deref());
        let mut activated_units = Vec::new();

        if hooks.execute_host_units {
            // Prepare host prerequisites, install rendered Xray/Nginx/Console config files,
            // and install all rendered systemd/*.service units with LIFO rollback.
            let prev_units = self
                .previous_id
                .as_deref()
                .and_then(|pid| store.release_path(pid).ok())
                .and_then(|dir| discover_release_units(&dir).ok())
                .unwrap_or_default();

            // Register deferred service reconcile BEFORE file/unit writes so LIFO rollback
            // restores old config & unit files first, then reloads systemd and restarts
            // previously active services (nginx last).
            if let Some(sd_undo) = hooks.systemd.as_ref().map(Arc::clone)
                && !prev_units.is_empty()
            {
                let mut prev_services: Vec<String> = prev_units
                    .keys()
                    .map(|f| f.trim_end_matches(".service").to_owned())
                    .collect();
                prev_services.sort_by_key(|s| if s == "nginx" { 1 } else { 0 });
                let bootstrap_holding_443 = is_bootstrap_admin_holding_443();
                self.ledger.push("reconcile-prev-services", move || {
                    sd_undo.daemon_reload()?;
                    for svc in &prev_services {
                        if svc == "nginx" && cfg!(target_os = "linux") && bootstrap_holding_443 {
                            continue;
                        }
                        let _ = sd_undo.reset_failed(svc);
                        if svc == "nginx" {
                            let _ = sd_undo.reload(svc).or_else(|_| sd_undo.restart(svc));
                        } else {
                            let _ = sd_undo.restart(svc);
                        }
                    }
                    Ok(())
                });
            }

            if let Some(prov) = &hooks.provisioner
                && let Ok(rel_dir) = store.release_path(&self.release_id)
            {
                let cfg = self.validated.config();
                if let Err(err) = prov
                    .ensure_runtime_prerequisites(cfg)
                    .and_then(|()| prov.ensure_ip_tls_cert(cfg))
                    .and_then(|()| prov.provision_cn_geodata(cfg, &rel_dir))
                    .and_then(|()| prov.provision_web_services(cfg, &rel_dir, &self.release_id))
                    .and_then(|()| prov.provision_warp_and_cn(cfg))
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                let stage_host_file = |ledger: &mut RollbackLedger,
                                       dest: &Path,
                                       bytes: &[u8],
                                       mode: u32|
                 -> Result<(), DomainError> {
                    if let Ok(prev_bytes) = fs::read(dest) {
                        let prov_undo = Arc::clone(prov);
                        let path_undo = dest.to_path_buf();
                        ledger.push(format!("restore-file:{}", dest.display()), move || {
                            prov_undo.install_host_file(&path_undo, &prev_bytes, mode)
                        });
                    }
                    prov.install_host_file(dest, bytes, mode)
                };

                if let Ok(xray_bytes) = fs::read(rel_dir.join("xray.json"))
                    && let Err(err) = stage_host_file(
                        &mut self.ledger,
                        Path::new("/etc/xray/config.json"),
                        &xray_bytes,
                        0o600,
                    )
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                if let Ok(nginx_bytes) = fs::read(rel_dir.join("nginx.conf"))
                    && let Err(err) = stage_host_file(
                        &mut self.ledger,
                        Path::new("/etc/nginx/nginx.conf"),
                        &nginx_bytes,
                        0o644,
                    )
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                if cfg.shared_console
                    && let Some(shared_conf) = &hooks.shared_nginx_conf
                    && let Err(err) = stage_host_file(
                        &mut self.ledger,
                        Path::new("/etc/nodectl-admin/shared.d/console.conf"),
                        shared_conf.as_bytes(),
                        0o644,
                    )
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                let units = discover_release_units(&rel_dir)?;

                for (unit_file, content) in &units {
                    let service_name = unit_file.trim_end_matches(".service").to_owned();
                    if let Some(prev_content) = prev_units.get(unit_file).cloned() {
                        let prov_undo = Arc::clone(prov);
                        let name_undo = unit_file.clone();
                        self.ledger
                            .push(format!("restore-unit:{unit_file}"), move || {
                                prov_undo.write_systemd_unit(&name_undo, &prev_content)
                            });
                    } else if let Some(sd_undo) = hooks.systemd.as_ref().map(Arc::clone) {
                        let svc_undo = service_name.clone();
                        self.ledger
                            .push(format!("stop-new-unit:{unit_file}"), move || {
                                let _ = sd_undo.stop(&svc_undo);
                                let _ = sd_undo.disable(&svc_undo);
                                Ok(())
                            });
                    }
                    if let Err(err) = prov.write_systemd_unit(unit_file, content) {
                        let _ = rollback_and_clear(&mut self.ledger);
                        return Err(err);
                    }
                    activated_units.push(service_name);
                }
            }

            // Defer nginx activation until all upstream services (xray, share, librespeed, openlist, usque) are running.
            activated_units.sort_by_key(|s| if s == "nginx" { 1 } else { 0 });

            if let Some(systemd) = systemd_ref {
                if let Err(err) = systemd.daemon_reload() {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }
                let cfg = self.validated.config();
                let bootstrap_holding_443 = is_bootstrap_admin_holding_443();
                for svc in &activated_units {
                    if cfg!(target_os = "linux") && optional_unit_missing_reason(cfg, svc).is_some()
                    {
                        continue;
                    }
                    if svc == "nginx"
                        && cfg!(target_os = "linux")
                        && (bootstrap_holding_443
                            || !Path::new(&cfg.runtime.nginx_binary).is_file())
                    {
                        continue;
                    }
                    // best-effort: clear stale failed state before activating unit.
                    let _ = systemd.reset_failed(svc);
                    if let Err(err) = systemd.enable(svc) {
                        let _ = rollback_and_clear(&mut self.ledger);
                        return Err(err);
                    }
                    let activate_res = if svc == "nginx" {
                        systemd.reload(svc).or_else(|_| systemd.restart(svc))
                    } else {
                        systemd.restart(svc)
                    };
                    if let Err(err) = activate_res {
                        let _ = rollback_and_clear(&mut self.ledger);
                        return Err(err);
                    }
                }
                if cfg.serves_web()
                    && activated_units.iter().any(|u| u == "openlist")
                    && (!cfg!(target_os = "linux")
                        || optional_unit_missing_reason(cfg, "openlist").is_none())
                    && let Some(prov) = &hooks.provisioner
                    && let Err(err) = prov.initialize_web_services_post_start(cfg)
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }
            }
        }

        // 5. Post-apply health checks across all lifecycle & health contributors.
        let mut health_checks = Vec::new();
        for contributor in &hooks.lifecycle {
            match contributor.post_apply_health(self.validated.config()) {
                Ok(mut list) => health_checks.append(&mut list),
                Err(err) => {
                    rollback_and_clear(&mut self.ledger)?;
                    return Err(err);
                }
            }
        }
        for contributor in &hooks.health {
            match contributor.check(self.validated.config()) {
                Ok(mut list) => health_checks.append(&mut list),
                Err(err) => {
                    rollback_and_clear(&mut self.ledger)?;
                    return Err(err);
                }
            }
        }
        if let Some(failed) = health_checks.iter().find(|h| !h.ok) {
            rollback_and_clear(&mut self.ledger)?;
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "health check failed for {}: {}",
                    failed.component, failed.summary
                ),
            ));
        }

        Ok(Transaction {
            release_id: self.release_id,
            previous_id: self.previous_id,
            validated: self.validated,
            ledger: self.ledger,
            checks: health_checks,
            backup_id,
            activated_units,
            _state: PhantomData,
        })
    }
}

impl Transaction<Applied> {
    pub fn commit(mut self, store: &ReleaseStore) -> Result<Transaction<Committed>, DomainError> {
        if let Some(prev) = &self.previous_id {
            store.set_pointer("previous", Some(prev))?;
        }
        store.set_pointer("current", Some(&self.release_id))?;
        let success_dir = store.state_dir.join("success");
        private_dir(&success_dir)?;
        atomic_write(&success_dir.join(&self.release_id), b"ok\n")?;
        let journal_path = store.state_dir.join("transaction.json");
        if journal_path.exists() {
            fs::remove_file(&journal_path)
                .map_err(|e| DomainError::io("clear transaction.json", e))?;
        }
        self.ledger.commit();
        Ok(Transaction {
            release_id: self.release_id,
            previous_id: self.previous_id,
            validated: self.validated,
            ledger: self.ledger,
            checks: self.checks,
            backup_id: self.backup_id,
            activated_units: self.activated_units,
            _state: PhantomData,
        })
    }
}

impl Transaction<Committed> {
    pub fn release_id(&self) -> &str {
        &self.release_id
    }

    pub fn checks(&self) -> &[HealthCheck] {
        &self.checks
    }

    pub fn backup_id(&self) -> Option<&str> {
        self.backup_id.as_deref()
    }

    pub fn activated_units(&self) -> &[String] {
        &self.activated_units
    }
}

/// Recover from an interrupted transaction/deployment journal under `recovery_lock`.
///
/// Restores the last verified backup/release inputs and systemd units when a dirty
/// `transaction.json` exists, then clears stale journal markers so normal mutations resume.
pub fn recover_interrupted(
    store: &ReleaseStore,
    provisioner: Option<&dyn HostProvisionerPort>,
    systemd: Option<&dyn SystemdPort>,
) -> Result<RecoveryReport, DomainError> {
    let _lock = store.recovery_lock()?;
    let dirty_names = [
        "transaction.json",
        "deployment.json",
        "uninstall.json",
        "admin-input.json",
    ];
    let mut cleared = Vec::new();
    let mut restored_release = None;
    let mut restored_units = Vec::new();

    let tx_path = store.state_dir.join("transaction.json");
    if tx_path.is_file() {
        let journal: Option<TransactionJournal> = fs::read(&tx_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(j) = journal {
            if let Some(bid) = &j.backup_id {
                let backups = BackupStore::new(store.state_dir.join("admin"));
                if let Ok(snap) = backups.read(bid) {
                    atomic_write(
                        &store.config_dir.join("node.toml"),
                        snap.node_toml.as_bytes(),
                    )?;
                    atomic_write(
                        &store.config_dir.join("secrets.json"),
                        snap.secrets_json.as_bytes(),
                    )?;
                }
            }
            if let Some(prev) = &j.previous {
                store.set_pointer("current", Some(prev))?;
                restored_release = Some(prev.clone());
                if let (Some(prov), Ok(rel_dir)) = (provisioner, store.release_path(prev)) {
                    for (rel_subpath, host_path, mode) in [
                        ("nginx.conf", "/etc/nginx/nginx.conf", 0o644),
                        ("xray.json", "/etc/xray/config.json", 0o600),
                    ] {
                        let artifact = rel_dir.join(rel_subpath);
                        if artifact.is_file()
                            && let Ok(bytes) = fs::read(&artifact)
                        {
                            prov.install_host_file(Path::new(host_path), &bytes, mode)?;
                        }
                    }
                    let units = discover_release_units(&rel_dir)?;
                    for (unit_file, content) in units {
                        prov.write_systemd_unit(&unit_file, &content)?;
                        restored_units.push(unit_file.trim_end_matches(".service").to_owned());
                    }
                    restored_units.sort_by_key(|s| if s == "nginx" { 1 } else { 0 });
                    if let Some(sd) = systemd {
                        let recovered_cfg = store.load_raw_inputs().ok().map(|(c, _)| c);
                        let bootstrap_holding_443 = is_bootstrap_admin_holding_443();
                        sd.daemon_reload()?;
                        for svc in &restored_units {
                            if let Some(cfg) = &recovered_cfg
                                && cfg!(target_os = "linux")
                                && optional_unit_missing_reason(cfg, svc).is_some()
                            {
                                continue;
                            }
                            if svc == "nginx" && cfg!(target_os = "linux") && bootstrap_holding_443
                            {
                                continue;
                            }
                            let _ = sd.reset_failed(svc);
                            if svc == "nginx" {
                                let _ = sd.reload(svc).or_else(|_| sd.restart(svc));
                            } else {
                                let _ = sd.restart(svc);
                            }
                        }
                    }
                }
            }
        }
    }

    for name in dirty_names {
        let p = store.state_dir.join(name);
        if p.exists() {
            fs::remove_file(&p).map_err(|e| DomainError::io(format!("clear {name}"), e))?;
            cleared.push(name.to_owned());
        }
    }

    Ok(RecoveryReport {
        recovered: !cleared.is_empty(),
        cleared_journals: cleared,
        restored_release,
        restored_units,
    })
}

pub fn run_renew_hooks(
    config: &Config,
    hooks: &[Arc<dyn RenewHookContributor>],
) -> Result<(), DomainError> {
    for hook in hooks {
        hook.on_certificate_renewed(config)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        config::{
            Clients, Config, Node, Ports, Reality, Runtime, Secrets, Tls, Transport, Warp, Website,
            Ws, Xhttp,
        },
        ports::UnitStatus,
    };
    use std::sync::Mutex;

    fn sample_validated(domain: &str) -> ValidatedConfig {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: domain.into(),
                aliases: vec![],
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
                xray_binary: "/nonexistent/xray".into(),
                nginx_binary: "/nonexistent/nginx".into(),
                usque_binary: "/nonexistent/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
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
            policy: None,
        };
        let secrets = Secrets {
            xhttp_uuid: uuid::Uuid::new_v4().to_string(),
            ws_uuid: uuid::Uuid::new_v4().to_string(),
            reality_uuid: uuid::Uuid::new_v4().to_string(),
            reality_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            reality_short_id: "0123456789abcdef".into(),
            vless: None,
            upstreams: BTreeMap::new(),
        };
        ValidatedConfig::try_new(cfg, secrets).unwrap()
    }

    struct FakeSystemd {
        fail_unit: Option<String>,
        restarted: Mutex<Vec<String>>,
    }
    impl SystemdPort for FakeSystemd {
        fn daemon_reload(&self) -> Result<(), DomainError> {
            Ok(())
        }
        fn status(&self, unit: &str) -> Result<UnitStatus, DomainError> {
            Ok(UnitStatus {
                name: unit.into(),
                load_state: "loaded".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                main_pid: Some(1),
                enabled: true,
            })
        }
        fn restart(&self, unit: &str) -> Result<(), DomainError> {
            self.restarted.lock().unwrap().push(unit.into());
            if self.fail_unit.as_deref() == Some(unit) {
                return Err(DomainError::new(
                    ErrorCode::RuntimeFailed,
                    format!("failed restarting {unit}"),
                ));
            }
            Ok(())
        }
        fn reload(&self, _unit: &str) -> Result<(), DomainError> {
            Ok(())
        }
        fn stop(&self, _unit: &str) -> Result<(), DomainError> {
            Ok(())
        }
        fn enable(&self, _unit: &str) -> Result<(), DomainError> {
            Ok(())
        }
        fn disable(&self, _unit: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct FakeProvisioner {
        written: Mutex<BTreeMap<String, String>>,
        host_files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    }
    impl HostProvisionerPort for FakeProvisioner {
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
        fn test_nginx_config(&self, _: &Path, _: &Path) -> Result<(), DomainError> {
            Ok(())
        }
        fn test_xray_config(&self, _: &Path, _: &Path) -> Result<(), DomainError> {
            Ok(())
        }
        fn write_systemd_unit(&self, unit_name: &str, content: &str) -> Result<(), DomainError> {
            self.written
                .lock()
                .unwrap()
                .insert(unit_name.to_owned(), content.to_owned());
            Ok(())
        }
        fn install_host_file(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<(), DomainError> {
            self.host_files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), content.to_vec());
            Ok(())
        }
    }

    #[test]
    fn failed_systemd_restart_rolls_back_inputs_units_and_pointer_and_preserves_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

        let v1 = sample_validated("v1.example.com");
        store.save_inputs(&v1).unwrap();
        let rel1 = store
            .commit_rendered_release(
                &v1,
                "5",
                "0.19.0",
                BTreeMap::from([("systemd/xray.service".into(), b"v1-unit".to_vec())]),
            )
            .unwrap();
        store.set_pointer("current", Some(&rel1)).unwrap();

        let v2 = sample_validated("v2.example.com");
        let rel2 = store
            .commit_rendered_release(
                &v2,
                "5",
                "0.19.0",
                BTreeMap::from([
                    ("xray.json".into(), b"{\"v\":2}".to_vec()),
                    ("nginx.conf".into(), b"worker_processes auto;".to_vec()),
                    ("systemd/xray.service".into(), b"v2-unit".to_vec()),
                    ("systemd/usque-cn.service".into(), b"cn-unit".to_vec()),
                ]),
            )
            .unwrap();

        let prov = Arc::new(FakeProvisioner {
            written: Mutex::new(BTreeMap::new()),
            host_files: Mutex::new(BTreeMap::new()),
        });
        let sd = Arc::new(FakeSystemd {
            fail_unit: Some("xray".into()),
            restarted: Mutex::new(Vec::new()),
        });
        let hooks = ApplyHooks {
            provisioner: Some(prov.clone()),
            systemd: Some(sd.clone()),
            shared_nginx_conf: Some("location ^~ /nc/ {}".into()),
            execute_host_units: true,
            ..Default::default()
        };

        let tx = Transaction::prepare(rel2.clone(), Some(rel1.clone()), v2)
            .preflight_and_check(
                &store,
                ReferenceClient {
                    binary: PathBuf::from("nodectl"),
                    sha256: "0".repeat(64),
                    version: "0.19.0".into(),
                    probe_url: "local".into(),
                },
                &[],
            )
            .unwrap();
        let err = tx
            .apply_full(&store, None, &hooks, "test-apply")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::RuntimeFailed);

        // Verify inputs, pointer, AND systemd unit rolled back to v1!
        let (cfg_after, _) = store.load_raw_inputs().unwrap();
        assert_eq!(cfg_after.node.domain, "v1.example.com");
        assert_eq!(
            store.pointer_raw("current").unwrap().as_deref(),
            Some(rel1.as_str())
        );
        assert_eq!(
            prov.written
                .lock()
                .unwrap()
                .get("xray.service")
                .map(String::as_str),
            Some("v1-unit")
        );
        assert!(
            prov.host_files
                .lock()
                .unwrap()
                .contains_key(Path::new("/etc/xray/config.json"))
        );
        assert!(
            prov.host_files
                .lock()
                .unwrap()
                .contains_key(Path::new("/etc/nginx/nginx.conf"))
        );
        assert!(
            prov.host_files
                .lock()
                .unwrap()
                .contains_key(Path::new("/etc/nodectl-admin/shared.d/console.conf"))
        );

        // Verify BackupStore captured the pre-apply snapshot!
        let backups = BackupStore::new(store.state_dir.join("admin"))
            .list()
            .unwrap();
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].2, "test-apply");

        // Clean LIFO rollback removes transaction.json automatically so normal mutations resume.
        assert!(store.lock().is_ok());

        // Simulate a hard crash mid-apply leaving a dirty transaction.json behind, then verify
        // recover_interrupted clears it and unlocks normal mutations.
        let dirty = serde_json::to_vec(&TransactionJournal {
            release: rel2,
            previous: Some(rel1),
            phase: "applying".into(),
            backup_id: Some(backups[0].0.clone()),
        })
        .unwrap();
        atomic_write(&store.state_dir.join("transaction.json"), &dirty).unwrap();
        assert!(store.lock().is_err());
        let report = recover_interrupted(&store, Some(prov.as_ref()), None).unwrap();
        assert!(report.recovered);
        assert!(
            report
                .cleared_journals
                .contains(&"transaction.json".to_owned())
        );
        assert!(store.lock().is_ok());
    }
}
