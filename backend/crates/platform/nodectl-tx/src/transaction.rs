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
    graph::{Edge, topo_sort},
};
use nodectl_sys_store::{BackupStore, ReleaseStore, release_store::load_inputs_from_dir};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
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
pub struct TransactionJournal {
    pub release: String,
    pub previous: Option<String>,
    pub phase: String,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_console_conf: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_units: Vec<String>,
}

/// Backward-compatible legacy `deployment.json` (v1閳ユ悧3) reader for crash recovery.
#[derive(Clone, Debug, Default, Deserialize)]
struct LegacyDeploymentJournal {
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    candidate_release: Option<String>,
    #[serde(default)]
    previous: Option<String>,
    #[serde(default)]
    previous_release: Option<String>,
    #[serde(default)]
    backup_id: Option<String>,
}

/// Fine-grained action derived from the Artifact-Diff Impact DAG between two releases.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ImpactAction {
    NoOp,
    SymlinkFlip,
    Reload(String),
    Restart(String),
    StopAndRemoveOrphan(String),
}

/// Computed execution plan between a previous release and a candidate release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactImpactPlan {
    pub actions: Vec<ImpactAction>,
    pub write_xray_conf: bool,
    pub write_nginx_conf: bool,
    pub write_console_conf: bool,
    pub remove_console_conf: bool,
    pub units_to_write: BTreeMap<String, String>,
    pub orphan_units_reverse_topo: Vec<String>,
    pub unit_activations_forward_topo: Vec<ImpactAction>,
    pub daemon_reload_needed: bool,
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

/// Order systemd service names in deterministic topological activation order using
/// `nodectl_kernel::graph::topo_sort` (`usque-* -> xray -> nginx`, app upstreams -> `nginx`,
/// plus any explicit `After=` / `Requires=` dependencies declared inside `.service` units).
///
/// Reversing the returned vector yields the exact reverse topological teardown order.
pub fn topo_sort_units(units: &BTreeMap<String, String>) -> Result<Vec<String>, DomainError> {
    if units.is_empty() {
        return Ok(Vec::new());
    }
    let mut id_set = BTreeSet::new();
    let mut unit_contents: BTreeMap<String, &str> = BTreeMap::new();
    for (name, content) in units {
        let svc = name.trim_end_matches(".service").to_owned();
        if !svc.is_empty() {
            id_set.insert(svc.clone());
            unit_contents.insert(svc, content.as_str());
        }
    }

    let ids: Vec<String> = id_set.iter().cloned().collect();
    let mut edges = Vec::new();

    // 1. Canonical architectural dependency DAG edges across present units:
    //    egress tunnels (`usque-*`) -> proxy core (`xray`) -> ingress edge (`nginx`),
    //    and loopback/UDS upstream daemons (`librespeed`, `openlist`, `nodectl-share`,
    //    `nodectl-proxy-access`) -> ingress edge (`nginx`).
    for id in &id_set {
        if id.starts_with("usque-") && id_set.contains("xray") && id != "xray" {
            edges.push(Edge::new(id.clone(), "xray", "egress-before-proxy"));
        }
        if matches!(
            id.as_str(),
            "xray" | "librespeed" | "openlist" | "nodectl-share" | "nodectl-proxy-access"
        ) && id_set.contains("nginx")
            && id != "nginx"
        {
            edges.push(Edge::new(id.clone(), "nginx", "upstream-before-ingress"));
        }
    }

    // 2. Parse explicit `After=` and `Requires=` directives from rendered `.service` files.
    for (svc, content) in &unit_contents {
        for line in content.lines() {
            let trimmed = line.trim();
            let rest = trimmed
                .strip_prefix("After=")
                .or_else(|| trimmed.strip_prefix("Requires="));
            if let Some(deps) = rest {
                for tok in deps.split_whitespace() {
                    if let Some(dep_svc) = tok.strip_suffix(".service")
                        && dep_svc != svc
                        && id_set.contains(dep_svc)
                    {
                        edges.push(Edge::new(dep_svc, svc.clone(), "systemd-after"));
                    }
                }
            }
        }
    }

    topo_sort(&ids, &edges)
}

/// Recursively read all non-manifest artifact files inside a release directory.
pub fn collect_release_artifacts(
    release_dir: &Path,
) -> Result<BTreeMap<String, Vec<u8>>, DomainError> {
    fn walk(
        base: &Path,
        dir: &Path,
        out: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), DomainError> {
        if !dir.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(dir).map_err(|e| DomainError::io("read release dir", e))? {
            let entry = entry.map_err(|e| DomainError::io("read release entry", e))?;
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out)?;
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .map_err(|_| DomainError::new(ErrorCode::Internal, "strip release prefix"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel != "manifest.json" {
                    let bytes =
                        fs::read(&p).map_err(|e| DomainError::io(format!("read {rel}"), e))?;
                    out.insert(rel, bytes);
                }
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(release_dir, release_dir, &mut out)?;
    Ok(out)
}

fn web_artifacts_changed(
    prev_files: Option<&BTreeMap<String, Vec<u8>>>,
    next_files: &BTreeMap<String, Vec<u8>>,
) -> bool {
    let is_web_path = |k: &str| k.starts_with("website/") || k.starts_with("web/");
    let Some(prev) = prev_files else {
        return next_files.keys().any(|k| is_web_path(k));
    };
    prev.keys()
        .chain(next_files.keys())
        .filter(|k| is_web_path(k))
        .any(|k| prev.get(k) != next_files.get(k))
}

/// Compute the exact Artifact-Diff Impact DAG plan between `prev_files` and `next_files`.
///
/// Guarantees:
/// - Client-only / metadata edits (`clients/profiles.json`, `operations.json`, `source/*`,
///   `website/*`) yield `ImpactAction::SymlinkFlip` with **0** systemd reloads or restarts.
/// - `nginx.conf` / `console.conf` edits yield `ImpactAction::Reload("nginx")` unless
///   `systemd/nginx.service` itself changed (where `Restart("nginx")` dominates).
/// - Removed `systemd/<unit>.service` files yield `ImpactAction::StopAndRemoveOrphan(unit)`
///   ordered in reverse topological order.
/// - Active unit reloads/restarts are ordered in forward topological order (`usque-* -> xray -> nginx`).
pub fn compute_artifact_impact_plan(
    prev_files: Option<&BTreeMap<String, Vec<u8>>>,
    next_files: &BTreeMap<String, Vec<u8>>,
    prev_console_conf: Option<&[u8]>,
    next_console_conf: Option<&[u8]>,
) -> Result<ArtifactImpactPlan, DomainError> {
    let mut next_units = BTreeMap::new();
    for (path, bytes) in next_files {
        if let Some(unit_file) = path.strip_prefix("systemd/")
            && unit_file.ends_with(".service")
            && !unit_file.contains('/')
        {
            next_units.insert(
                unit_file.to_owned(),
                String::from_utf8_lossy(bytes).into_owned(),
            );
        }
    }

    let Some(prev) = prev_files else {
        let forward_units = topo_sort_units(&next_units)?;
        let mut unit_activations = Vec::with_capacity(forward_units.len());
        let mut actions = Vec::new();
        for svc in forward_units {
            let act = if svc == "nginx" {
                ImpactAction::Reload(svc)
            } else {
                ImpactAction::Restart(svc)
            };
            actions.push(act.clone());
            unit_activations.push(act);
        }
        return Ok(ArtifactImpactPlan {
            actions,
            write_xray_conf: next_files.contains_key("xray.json"),
            write_nginx_conf: next_files.contains_key("nginx.conf"),
            write_console_conf: next_console_conf.is_some(),
            remove_console_conf: next_console_conf.is_none() && prev_console_conf.is_some(),
            daemon_reload_needed: !next_units.is_empty(),
            units_to_write: next_units,
            orphan_units_reverse_topo: Vec::new(),
            unit_activations_forward_topo: unit_activations,
        });
    };

    let mut prev_units = BTreeMap::new();
    for (path, bytes) in prev {
        if let Some(unit_file) = path.strip_prefix("systemd/")
            && unit_file.ends_with(".service")
            && !unit_file.contains('/')
        {
            prev_units.insert(
                unit_file.to_owned(),
                String::from_utf8_lossy(bytes).into_owned(),
            );
        }
    }

    let mut all_paths: BTreeSet<&str> = prev.keys().map(String::as_str).collect();
    all_paths.extend(next_files.keys().map(String::as_str));

    let mut write_xray_conf = false;
    let mut write_nginx_conf = false;
    let mut units_to_write = BTreeMap::new();
    let mut orphan_unit_map = BTreeMap::new();
    // Per-unit dominance level: 1 = Reload, 2 = Restart
    let mut unit_level: BTreeMap<String, u8> = BTreeMap::new();
    let mut has_symlink_flip = false;

    let mut mark_unit = |svc: &str, level: u8| {
        let unit_file = format!("{svc}.service");
        if next_units.contains_key(&unit_file) {
            let entry = unit_level.entry(svc.to_owned()).or_insert(0);
            if level > *entry {
                *entry = level;
            }
        }
    };

    for path in all_paths {
        let before = prev.get(path);
        let after = next_files.get(path);
        if before == after {
            continue;
        }
        if path == "xray.json" {
            write_xray_conf = after.is_some();
            mark_unit("xray", 2);
        } else if path == "nginx.conf" {
            write_nginx_conf = after.is_some();
            mark_unit("nginx", 1);
        } else if path == "web/librespeed.toml" {
            mark_unit("librespeed", 2);
        } else if path.starts_with("web/openlist") {
            mark_unit("openlist", 2);
        } else if let Some(unit_file) = path.strip_prefix("systemd/")
            && unit_file.ends_with(".service")
            && !unit_file.contains('/')
        {
            let svc = unit_file.trim_end_matches(".service");
            if let Some(content) = next_units.get(unit_file) {
                units_to_write.insert(unit_file.to_owned(), content.clone());
                mark_unit(svc, 2);
            } else if let Some(old_content) = prev_units.get(unit_file) {
                orphan_unit_map.insert(unit_file.to_owned(), old_content.clone());
            }
        } else {
            has_symlink_flip = true;
        }
    }

    let write_console_conf = next_console_conf.is_some() && prev_console_conf != next_console_conf;
    let remove_console_conf = next_console_conf.is_none() && prev_console_conf.is_some();
    if write_console_conf || remove_console_conf {
        mark_unit("nginx", 1);
    }

    let mut orphan_units_reverse_topo = topo_sort_units(&orphan_unit_map)?;
    orphan_units_reverse_topo.reverse();

    let forward_units = topo_sort_units(&next_units)?;
    let mut unit_activations_forward_topo = Vec::new();
    for svc in forward_units {
        match unit_level.get(&svc).copied().unwrap_or(0) {
            2 => unit_activations_forward_topo.push(ImpactAction::Restart(svc)),
            1 => unit_activations_forward_topo.push(ImpactAction::Reload(svc)),
            _ => {}
        }
    }

    let mut actions = Vec::new();
    for orphan in &orphan_units_reverse_topo {
        actions.push(ImpactAction::StopAndRemoveOrphan(orphan.clone()));
    }
    actions.extend(unit_activations_forward_topo.iter().cloned());
    if actions.is_empty() {
        if has_symlink_flip {
            actions.push(ImpactAction::SymlinkFlip);
        } else {
            actions.push(ImpactAction::NoOp);
        }
    } else if has_symlink_flip {
        actions.insert(0, ImpactAction::SymlinkFlip);
    }

    let daemon_reload_needed = !units_to_write.is_empty() || !orphan_units_reverse_topo.is_empty();

    Ok(ArtifactImpactPlan {
        actions,
        write_xray_conf,
        write_nginx_conf,
        write_console_conf,
        remove_console_conf,
        units_to_write,
        orphan_units_reverse_topo,
        unit_activations_forward_topo,
        daemon_reload_needed,
    })
}

/// Unified, idempotent host reconciliation restoring `/etc/xray/config.json`,
/// `/etc/nginx/nginx.conf`, `/etc/nodectl-admin/shared.d/console.conf`, orphan unit removal
/// (reverse topological order), target systemd units, `daemon-reload`, and service activations
/// (forward topological order) to match `target_release_id`.
///
/// Shared identically by runtime `Transaction::apply_full` rollback and `recover_interrupted`
/// `SIGKILL` crash recovery.
pub fn reconcile_host_to_release(
    store: &ReleaseStore,
    target_release_id: &str,
    aborted_release_id: Option<&str>,
    extra_candidate_units: &[String],
    restored_console_conf: Option<&[u8]>,
    provisioner: Option<&dyn HostProvisionerPort>,
    systemd: Option<&dyn SystemdPort>,
) -> Result<Vec<String>, DomainError> {
    store.set_pointer("current", Some(target_release_id))?;
    let rel_dir = store.release_path(target_release_id)?;
    let target_cfg: Option<Config> = load_inputs_from_dir(&rel_dir.join("source"))
        .ok()
        .map(|(c, _)| c)
        .or_else(|| store.load_raw_inputs().ok().map(|(c, _)| c));

    let Some(prov) = provisioner else {
        return Ok(Vec::new());
    };

    for (candidates, host_path, mode) in [
        (
            &["xray.json", "xray/config.json"][..],
            "/etc/xray/config.json",
            0o600u32,
        ),
        (
            &["nginx.conf", "nginx/nginx.conf"][..],
            "/etc/nginx/nginx.conf",
            0o644u32,
        ),
    ] {
        for sub in candidates {
            let artifact = rel_dir.join(sub);
            if artifact.is_file()
                && let Ok(bytes) = fs::read(&artifact)
            {
                prov.install_host_file(Path::new(host_path), &bytes, mode)?;
                break;
            }
        }
    }

    let console_path = Path::new("/etc/nodectl-admin/shared.d/console.conf");
    if target_cfg.as_ref().is_some_and(|c| !c.shared_console) {
        prov.remove_host_file(console_path)?;
    } else if let Some(conf_bytes) = restored_console_conf {
        prov.install_host_file(console_path, conf_bytes, 0o644)?;
    } else if let Ok(conf_bytes) = fs::read(rel_dir.join("shared/console.conf")) {
        prov.install_host_file(console_path, &conf_bytes, 0o644)?;
    }

    let target_units = discover_release_units(&rel_dir)?;

    // Identify any orphan units introduced by an aborted release or candidate unit list.
    let mut orphan_map = BTreeMap::new();
    if let Some(aborted_id) = aborted_release_id
        && aborted_id != target_release_id
        && let Ok(aborted_dir) = store.release_path(aborted_id)
        && let Ok(aborted_units) = discover_release_units(&aborted_dir)
    {
        for (unit_file, content) in aborted_units {
            if !target_units.contains_key(&unit_file) {
                orphan_map.insert(unit_file, content);
            }
        }
    }
    for unit_name in extra_candidate_units {
        let unit_file = if unit_name.ends_with(".service") {
            unit_name.clone()
        } else {
            format!("{unit_name}.service")
        };
        if !target_units.contains_key(&unit_file) {
            orphan_map.entry(unit_file).or_default();
        }
    }

    let mut orphans_rev = topo_sort_units(&orphan_map)?;
    orphans_rev.reverse();
    for orphan_svc in &orphans_rev {
        if let Some(sd) = systemd {
            // best-effort: orphan unit might not have been started before failure/crash.
            let _ = sd.stop(orphan_svc);
            // best-effort: orphan unit might not have been enabled before failure/crash.
            let _ = sd.disable(orphan_svc);
        }
        prov.remove_systemd_unit(&format!("{orphan_svc}.service"))?;
    }

    for (unit_file, content) in &target_units {
        prov.write_systemd_unit(unit_file, content)?;
    }

    let ordered_units = topo_sort_units(&target_units)?;
    if let Some(sd) = systemd {
        sd.daemon_reload()?;
        let bootstrap_holding_443 = is_bootstrap_admin_holding_443();
        for svc in &ordered_units {
            if cfg!(target_os = "linux")
                && let Some(cfg) = &target_cfg
                && optional_unit_missing_reason(cfg, svc).is_some()
            {
                continue;
            }
            if svc == "nginx"
                && cfg!(target_os = "linux")
                && (bootstrap_holding_443
                    || target_cfg
                        .as_ref()
                        .is_some_and(|c| !Path::new(&c.runtime.nginx_binary).is_file()))
            {
                continue;
            }
            // best-effort: clear failed counter before reconciliation activation.
            let _ = sd.reset_failed(svc);
            // best-effort: rollback/recovery continues reconciling remaining units even if one enable fails.
            let _ = sd.enable(svc);
            if svc == "nginx" {
                // best-effort: rollback/recovery attempts nginx reload/restart without aborting recovery.
                let _ = sd.reload(svc).or_else(|_| sd.restart(svc));
            } else {
                // best-effort: rollback/recovery attempts each previous unit restart even if one fails.
                let _ = sd.restart(svc);
            }
        }
    }

    Ok(ordered_units)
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

        let rel_dir = store.release_path(&self.release_id)?;
        let candidate_units_map = discover_release_units(&rel_dir)?;
        let candidate_unit_files: Vec<String> = candidate_units_map.keys().cloned().collect();
        let prev_console_bytes = hooks
            .provisioner
            .as_ref()
            .and_then(|p| p.read_host_file(Path::new("/etc/nodectl-admin/shared.d/console.conf")));
        let prev_console_str = prev_console_bytes
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);

        // 2. Write transaction journal BEFORE any input/host mutation so crash recovery (`SIGKILL`)
        //    always has the exact previous state, console.conf snapshot, and candidate unit list.
        let journal_path = store.state_dir.join("transaction.json");
        let journal = TransactionJournal {
            release: self.release_id.clone(),
            previous: self.previous_id.clone(),
            phase: "applying".into(),
            backup_id: backup_id.clone(),
            previous_console_conf: prev_console_str,
            candidate_units: candidate_unit_files.clone(),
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

        // 4. Persist validated inputs.
        if let Err(err) = store.save_inputs(&self.validated) {
            let _ = rollback_and_clear(&mut self.ledger);
            return Err(err);
        }

        let systemd_ref: Option<&dyn SystemdPort> = systemd_override.or(hooks.systemd.as_deref());
        let mut activated_units = Vec::new();

        if hooks.execute_host_units {
            let cfg = self.validated.config();
            let next_files = collect_release_artifacts(&rel_dir)?;
            let prev_files_opt = self
                .previous_id
                .as_deref()
                .and_then(|pid| store.release_path(pid).ok())
                .and_then(|dir| collect_release_artifacts(&dir).ok());
            let next_console_bytes = if cfg.shared_console {
                hooks.shared_nginx_conf.as_deref().map(str::as_bytes)
            } else {
                None
            };

            let impact = match compute_artifact_impact_plan(
                prev_files_opt.as_ref(),
                &next_files,
                prev_console_bytes.as_deref(),
                next_console_bytes,
            ) {
                Ok(plan) => plan,
                Err(err) => {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }
            };

            // Register unified idempotent host reconciliation on the LIFO RollbackLedger
            // BEFORE mutating any host files or systemd units.
            if hooks.provisioner.is_some() || hooks.systemd.is_some() {
                if let Some(prev_id) = self.previous_id.clone() {
                    let store_undo = store.clone();
                    let aborted_id = self.release_id.clone();
                    let cand_undo = candidate_unit_files.clone();
                    let prev_con_undo = prev_console_bytes.clone();
                    let prov_undo = hooks.provisioner.clone();
                    let sd_undo = hooks.systemd.clone();
                    self.ledger.push("reconcile-host-to-prev", move || {
                        reconcile_host_to_release(
                            &store_undo,
                            &prev_id,
                            Some(&aborted_id),
                            &cand_undo,
                            prev_con_undo.as_deref(),
                            prov_undo.as_deref(),
                            sd_undo.as_deref(),
                        )
                        .map(|_| ())
                    });
                } else {
                    let cand_map = candidate_units_map.clone();
                    let prov_undo = hooks.provisioner.clone();
                    let sd_undo = hooks.systemd.clone();
                    self.ledger.push("teardown-initial-units", move || {
                        let mut rev = topo_sort_units(&cand_map)?;
                        rev.reverse();
                        for svc in &rev {
                            if let Some(sd) = sd_undo.as_deref() {
                                // best-effort: unit may not have started before initial apply aborted.
                                let _ = sd.stop(svc);
                                // best-effort: unit may not have been enabled before initial apply aborted.
                                let _ = sd.disable(svc);
                            }
                            if let Some(prov) = prov_undo.as_deref() {
                                prov.remove_systemd_unit(&format!("{svc}.service"))?;
                            }
                        }
                        if let Some(sd) = sd_undo.as_deref()
                            && !rev.is_empty()
                        {
                            sd.daemon_reload()?;
                        }
                        Ok(())
                    });
                }
            }

            if let Some(prov) = &hooks.provisioner {
                let needs_host_mut = impact.write_xray_conf
                    || impact.write_nginx_conf
                    || impact.write_console_conf
                    || impact.remove_console_conf
                    || !impact.units_to_write.is_empty()
                    || !impact.orphan_units_reverse_topo.is_empty()
                    || web_artifacts_changed(prev_files_opt.as_ref(), &next_files);

                if needs_host_mut
                    && let Err(err) = prov
                        .ensure_runtime_prerequisites(cfg)
                        .and_then(|()| prov.ensure_ip_tls_cert(cfg))
                        .and_then(|()| prov.provision_cn_geodata(cfg, &rel_dir))
                        .and_then(|()| prov.provision_web_services(cfg, &rel_dir, &self.release_id))
                        .and_then(|()| prov.provision_warp_and_cn(cfg))
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                if impact.write_xray_conf
                    && let Some(xray_bytes) = next_files.get("xray.json")
                    && let Err(err) = prov.install_host_file(
                        Path::new("/etc/xray/config.json"),
                        xray_bytes,
                        0o600,
                    )
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                if impact.write_nginx_conf
                    && let Some(nginx_bytes) = next_files.get("nginx.conf")
                    && let Err(err) = prov.install_host_file(
                        Path::new("/etc/nginx/nginx.conf"),
                        nginx_bytes,
                        0o644,
                    )
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                if impact.write_console_conf
                    && let Some(shared_bytes) = next_console_bytes
                    && let Err(err) = prov.install_host_file(
                        Path::new("/etc/nodectl-admin/shared.d/console.conf"),
                        shared_bytes,
                        0o644,
                    )
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                } else if impact.remove_console_conf
                    && let Err(err) =
                        prov.remove_host_file(Path::new("/etc/nodectl-admin/shared.d/console.conf"))
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }

                // Stop, disable, and remove orphan `.service` files in reverse topological order!
                for orphan_svc in &impact.orphan_units_reverse_topo {
                    if let Some(sd) = systemd_ref {
                        // best-effort: orphan unit might already be inactive before removal.
                        let _ = sd.stop(orphan_svc);
                        // best-effort: orphan unit might already be disabled before removal.
                        let _ = sd.disable(orphan_svc);
                    }
                    if let Err(err) = prov.remove_systemd_unit(&format!("{orphan_svc}.service")) {
                        let _ = rollback_and_clear(&mut self.ledger);
                        return Err(err);
                    }
                }

                // Write added or modified `.service` files.
                for (unit_file, content) in &impact.units_to_write {
                    if let Err(err) = prov.write_systemd_unit(unit_file, content) {
                        let _ = rollback_and_clear(&mut self.ledger);
                        return Err(err);
                    }
                }
            } else if let Some(sd) = systemd_ref {
                // Even without a host provisioner (pure SystemdPort tests), stop/disable orphans
                // in reverse topological order.
                for orphan_svc in &impact.orphan_units_reverse_topo {
                    // best-effort: orphan unit might already be inactive.
                    let _ = sd.stop(orphan_svc);
                    // best-effort: orphan unit might already be disabled.
                    let _ = sd.disable(orphan_svc);
                }
            }

            if let Some(systemd) = systemd_ref {
                if impact.daemon_reload_needed
                    && let Err(err) = systemd.daemon_reload()
                {
                    let _ = rollback_and_clear(&mut self.ledger);
                    return Err(err);
                }
                let bootstrap_holding_443 = is_bootstrap_admin_holding_443();
                for act in &impact.unit_activations_forward_topo {
                    let (svc, is_reload_only) = match act {
                        ImpactAction::Reload(u) => (u.as_str(), true),
                        ImpactAction::Restart(u) => (u.as_str(), false),
                        _ => continue,
                    };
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
                    let activate_res = if is_reload_only {
                        systemd.reload(svc).or_else(|_| systemd.restart(svc))
                    } else {
                        systemd.restart(svc)
                    };
                    if let Err(err) = activate_res {
                        let _ = rollback_and_clear(&mut self.ledger);
                        return Err(err);
                    }
                    activated_units.push(svc.to_owned());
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
            } else {
                for act in &impact.unit_activations_forward_topo {
                    if let ImpactAction::Reload(u) | ImpactAction::Restart(u) = act {
                        activated_units.push(u.clone());
                    }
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
/// Restores the last verified backup/release inputs and invokes the unified idempotent
/// `reconcile_host_to_release` (restoring `/etc/xray/config.json`, `/etc/nginx/nginx.conf`,
/// `/etc/nodectl-admin/shared.d/console.conf`, and systemd units while removing orphans),
/// then clears stale journal markers so normal mutations resume.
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
    let deploy_path = store.state_dir.join("deployment.json");
    let journal: Option<TransactionJournal> = if tx_path.is_file() {
        fs::read(&tx_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    } else if deploy_path.is_file() {
        fs::read(&deploy_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<LegacyDeploymentJournal>(&b).ok())
            .map(|d| TransactionJournal {
                release: d.release.or(d.candidate_release).unwrap_or_default(),
                previous: d.previous.or(d.previous_release),
                phase: "deploying".into(),
                backup_id: d.backup_id,
                previous_console_conf: None,
                candidate_units: Vec::new(),
            })
    } else {
        None
    };

    if let Some(j) = journal {
        let mut inputs_restored = false;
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
                inputs_restored = true;
            }
        }
        if let Some(prev) = &j.previous {
            if !inputs_restored
                && let Ok(prev_dir) = store.release_path(prev)
                && let (Ok(toml_b), Ok(sec_b)) = (
                    fs::read(prev_dir.join("source/node.toml")),
                    fs::read(prev_dir.join("source/secrets.json")),
                )
            {
                private_dir(&store.config_dir)?;
                atomic_write(&store.config_dir.join("node.toml"), &toml_b)?;
                atomic_write(&store.config_dir.join("secrets.json"), &sec_b)?;
            }
            let aborted = (!j.release.is_empty()).then_some(j.release.as_str());
            restored_units = reconcile_host_to_release(
                store,
                prev,
                aborted,
                &j.candidate_units,
                j.previous_console_conf.as_deref().map(str::as_bytes),
                provisioner,
                systemd,
            )?;
            restored_release = Some(prev.clone());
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
        sample_validated_with_nginx(domain, "/nonexistent/nginx")
    }

    fn sample_validated_with_nginx(domain: &str, nginx_binary: &str) -> ValidatedConfig {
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
                nginx_binary: nginx_binary.into(),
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
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: uuid::Uuid::new_v4().to_string(),
            ws_uuid: uuid::Uuid::new_v4().to_string(),
            reality_uuid: uuid::Uuid::new_v4().to_string(),
            reality_private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        ValidatedConfig::try_new(cfg, secrets).unwrap()
    }

    fn ref_client() -> ReferenceClient {
        ReferenceClient {
            binary: PathBuf::from("nodectl"),
            sha256: "0".repeat(64),
            version: "0.23.0".into(),
            probe_url: "local".into(),
        }
    }

    #[derive(Default)]
    struct FakeSystemd {
        fail_unit: Option<String>,
        restarted: Mutex<Vec<String>>,
        reloaded: Mutex<Vec<String>>,
        stopped: Mutex<Vec<String>>,
        disabled: Mutex<Vec<String>>,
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
        fn reload(&self, unit: &str) -> Result<(), DomainError> {
            self.reloaded.lock().unwrap().push(unit.into());
            Ok(())
        }
        fn stop(&self, unit: &str) -> Result<(), DomainError> {
            self.stopped.lock().unwrap().push(unit.into());
            Ok(())
        }
        fn enable(&self, _unit: &str) -> Result<(), DomainError> {
            Ok(())
        }
        fn disable(&self, unit: &str) -> Result<(), DomainError> {
            self.disabled.lock().unwrap().push(unit.into());
            Ok(())
        }
    }

    #[derive(Default)]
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
        fn remove_systemd_unit(&self, unit_name: &str) -> Result<(), DomainError> {
            self.written.lock().unwrap().remove(unit_name);
            Ok(())
        }
        fn read_host_file(&self, path: &Path) -> Option<Vec<u8>> {
            self.host_files.lock().unwrap().get(path).cloned()
        }
        fn remove_host_file(&self, path: &Path) -> Result<(), DomainError> {
            self.host_files.lock().unwrap().remove(path);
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

        let prov = Arc::new(FakeProvisioner::default());
        let sd = Arc::new(FakeSystemd {
            fail_unit: Some("xray".into()),
            ..Default::default()
        });
        let hooks = ApplyHooks {
            provisioner: Some(prov.clone()),
            systemd: Some(sd.clone()),
            shared_nginx_conf: Some("location ^~ /nc/ {}".into()),
            execute_host_units: true,
            ..Default::default()
        };

        let tx = Transaction::prepare(rel2.clone(), Some(rel1.clone()), v2)
            .preflight_and_check(&store, ref_client(), &[])
            .unwrap();
        let err = tx
            .apply_full(&store, None, &hooks, "test-apply")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::RuntimeFailed);

        // Verify inputs, pointer, AND systemd unit rolled back to v1, and orphan usque-cn was removed!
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
            !prov
                .written
                .lock()
                .unwrap()
                .contains_key("usque-cn.service"),
            "orphan usque-cn.service created by failed v2 must be removed on rollback"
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
            previous_console_conf: None,
            candidate_units: Vec::new(),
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

    #[test]
    fn client_weight_only_edit_triggers_zero_systemd_restarts_or_reloads() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

        let v1 = sample_validated("weights.example.com");
        store.save_inputs(&v1).unwrap();
        let base_files = BTreeMap::from([
            ("xray.json".into(), b"{\"inbounds\":[]}".to_vec()),
            ("nginx.conf".into(), b"worker_processes auto;".to_vec()),
            (
                "systemd/xray.service".into(),
                b"[Service]\nExecStart=/bin/xray\n".to_vec(),
            ),
            (
                "systemd/nginx.service".into(),
                b"[Service]\nExecStart=/bin/nginx\n".to_vec(),
            ),
            (
                "clients/profiles.json".into(),
                b"{\"weights\":[80,15,5]}".to_vec(),
            ),
            ("operations.json".into(), b"{\"xhttp\":80}".to_vec()),
            (
                "source/node.toml".into(),
                fs::read(store.config_dir.join("node.toml")).unwrap(),
            ),
            (
                "source/secrets.json".into(),
                serde_json::to_vec_pretty(v1.secrets()).unwrap(),
            ),
        ]);
        let rel1 = store
            .commit_rendered_release(&v1, "5", "0.23.0", base_files.clone())
            .unwrap();

        let prov = Arc::new(FakeProvisioner::default());
        let sd = Arc::new(FakeSystemd::default());
        let hooks = ApplyHooks {
            provisioner: Some(prov.clone()),
            systemd: Some(sd.clone()),
            shared_nginx_conf: Some("location ^~ /nc/ {}".into()),
            execute_host_units: true,
            ..Default::default()
        };

        // Initial apply installs everything.
        let _ = Transaction::prepare(rel1.clone(), None, v1.clone())
            .preflight_and_check(&store, ref_client(), &[])
            .unwrap()
            .apply_full(&store, None, &hooks, "init")
            .unwrap()
            .commit(&store)
            .unwrap();
        sd.restarted.lock().unwrap().clear();
        sd.reloaded.lock().unwrap().clear();

        // Mutate ONLY client export weights (`80/15/5` -> `60/25/15`).
        let mut cfg2 = v1.config().clone();
        cfg2.clients.xhttp_weight = 60;
        cfg2.clients.ws_weight = 25;
        cfg2.clients.reality_weight = 15;
        let v2 = ValidatedConfig::try_new(cfg2, v1.secrets().clone()).unwrap();
        let tmp_cfg_store =
            ReleaseStore::new(tmp.path().join("tmp-v2-cfg"), tmp.path().join("state")).unwrap();
        tmp_cfg_store.save_inputs(&v2).unwrap();
        let mut next_files = base_files;
        next_files.insert(
            "clients/profiles.json".into(),
            b"{\"weights\":[60,25,15]}".to_vec(),
        );
        next_files.insert("operations.json".into(), b"{\"xhttp\":60}".to_vec());
        next_files.insert(
            "source/node.toml".into(),
            fs::read(tmp_cfg_store.config_dir.join("node.toml")).unwrap(),
        );
        let rel2 = store
            .commit_rendered_release(&v2, "5", "0.23.0", next_files)
            .unwrap();

        let committed = Transaction::prepare(rel2.clone(), Some(rel1), v2)
            .preflight_and_check(&store, ref_client(), &[])
            .unwrap()
            .apply_full(&store, None, &hooks, "weights-edit")
            .unwrap()
            .commit(&store)
            .unwrap();

        assert!(
            committed.activated_units().is_empty(),
            "client-weight-only edit must activate 0 units, got {:?}",
            committed.activated_units()
        );
        assert!(sd.restarted.lock().unwrap().is_empty());
        assert!(sd.reloaded.lock().unwrap().is_empty());
        assert_eq!(
            store.pointer_raw("current").unwrap().as_deref(),
            Some(rel2.as_str())
        );
    }

    #[test]
    fn disabling_managed_unit_stops_disables_and_removes_orphan_service_file() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

        let v1 = sample_validated("orphan.example.com");
        store.save_inputs(&v1).unwrap();
        let files_v1 = BTreeMap::from([
            ("xray.json".into(), b"{\"v\":1}".to_vec()),
            ("nginx.conf".into(), b"nginx-v1".to_vec()),
            ("systemd/xray.service".into(), b"xray-unit".to_vec()),
            ("systemd/nginx.service".into(), b"nginx-unit".to_vec()),
            ("systemd/usque-warp.service".into(), b"warp-unit".to_vec()),
            (
                "systemd/librespeed.service".into(),
                b"librespeed-unit".to_vec(),
            ),
        ]);
        let rel1 = store
            .commit_rendered_release(&v1, "5", "0.23.0", files_v1)
            .unwrap();

        let prov = Arc::new(FakeProvisioner::default());
        let sd = Arc::new(FakeSystemd::default());
        let hooks = ApplyHooks {
            provisioner: Some(prov.clone()),
            systemd: Some(sd.clone()),
            shared_nginx_conf: Some("location ^~ /nc/ {}".into()),
            execute_host_units: true,
            ..Default::default()
        };

        let _ = Transaction::prepare(rel1.clone(), None, v1.clone())
            .preflight_and_check(&store, ref_client(), &[])
            .unwrap()
            .apply_full(&store, None, &hooks, "init")
            .unwrap()
            .commit(&store)
            .unwrap();
        assert!(
            prov.written
                .lock()
                .unwrap()
                .contains_key("usque-warp.service")
        );
        assert!(
            prov.written
                .lock()
                .unwrap()
                .contains_key("librespeed.service")
        );

        sd.restarted.lock().unwrap().clear();
        sd.reloaded.lock().unwrap().clear();
        sd.stopped.lock().unwrap().clear();
        sd.disabled.lock().unwrap().clear();

        // v2 disables `usque-warp` and `librespeed` while keeping `xray` and `nginx` unchanged.
        let files_v2 = BTreeMap::from([
            ("xray.json".into(), b"{\"v\":1}".to_vec()),
            ("nginx.conf".into(), b"nginx-v1".to_vec()),
            ("systemd/xray.service".into(), b"xray-unit".to_vec()),
            ("systemd/nginx.service".into(), b"nginx-unit".to_vec()),
        ]);
        let rel2 = store
            .commit_rendered_release(&v1, "5", "0.23.0", files_v2)
            .unwrap();

        let _ = Transaction::prepare(rel2, Some(rel1), v1)
            .preflight_and_check(&store, ref_client(), &[])
            .unwrap()
            .apply_full(&store, None, &hooks, "disable-addons")
            .unwrap()
            .commit(&store)
            .unwrap();

        let stopped = sd.stopped.lock().unwrap().clone();
        let disabled = sd.disabled.lock().unwrap().clone();
        assert!(stopped.contains(&"usque-warp".to_owned()));
        assert!(stopped.contains(&"librespeed".to_owned()));
        assert!(disabled.contains(&"usque-warp".to_owned()));
        assert!(disabled.contains(&"librespeed".to_owned()));
        assert!(
            !prov
                .written
                .lock()
                .unwrap()
                .contains_key("usque-warp.service")
        );
        assert!(
            !prov
                .written
                .lock()
                .unwrap()
                .contains_key("librespeed.service")
        );
        // Unchanged xray and nginx were NOT needlessly restarted!
        assert!(sd.restarted.lock().unwrap().is_empty());
        assert!(sd.reloaded.lock().unwrap().is_empty());
    }

    #[test]
    fn topological_unit_ordering_activates_usque_before_xray_before_nginx() {
        let units = BTreeMap::from([
            ("nginx.service".to_owned(), "[Unit]\n".to_owned()),
            (
                "xray.service".to_owned(),
                "[Unit]\nAfter=usque-cn.service\n".to_owned(),
            ),
            ("usque-warp.service".to_owned(), "[Unit]\n".to_owned()),
            ("usque-cn.service".to_owned(), "[Unit]\n".to_owned()),
            ("librespeed.service".to_owned(), "[Unit]\n".to_owned()),
        ]);
        // Note: alphabetical BTreeMap order would put `nginx` BEFORE `usque-*` and `xray` LAST!
        let order = topo_sort_units(&units).unwrap();
        let pos = |name: &str| order.iter().position(|u| u == name).unwrap();

        assert!(
            pos("usque-cn") < pos("xray") && pos("usque-warp") < pos("xray"),
            "all usque-* tunnels must start strictly before xray: {order:?}"
        );
        assert!(
            pos("xray") < pos("nginx") && pos("librespeed") < pos("nginx"),
            "xray and upstream web daemons must start strictly before nginx: {order:?}"
        );
    }

    #[test]
    fn simulated_sigkill_crash_mid_apply_recovers_byte_for_byte_to_prev_release() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let fake_nginx_str = if cfg!(target_os = "linux") {
            let fake_nginx = tmp.path().join("fake-nginx");
            fs::write(&fake_nginx, b"").unwrap();
            fake_nginx.display().to_string()
        } else {
            "/nonexistent/nginx".to_owned()
        };

        let v1 = sample_validated_with_nginx("stable.example.com", &fake_nginx_str);
        store.save_inputs(&v1).unwrap();
        let v1_toml = fs::read(store.config_dir.join("node.toml")).unwrap();
        let v1_sec = serde_json::to_vec_pretty(v1.secrets()).unwrap();
        let rel1 = store
            .commit_rendered_release(
                &v1,
                "5",
                "0.23.0",
                BTreeMap::from([
                    ("xray.json".into(), b"{\"release\":\"v1-xray\"}".to_vec()),
                    ("nginx.conf".into(), b"nginx-v1-bytes".to_vec()),
                    ("systemd/xray.service".into(), b"xray-unit-v1".to_vec()),
                    ("systemd/nginx.service".into(), b"nginx-unit-v1".to_vec()),
                    ("source/node.toml".into(), v1_toml),
                    ("source/secrets.json".into(), v1_sec),
                ]),
            )
            .unwrap();

        let prov = Arc::new(FakeProvisioner::default());
        let sd = Arc::new(FakeSystemd::default());
        let hooks_v1 = ApplyHooks {
            provisioner: Some(prov.clone()),
            systemd: Some(sd.clone()),
            shared_nginx_conf: Some("console-conf-v1-bytes".into()),
            execute_host_units: true,
            ..Default::default()
        };

        // Commit clean v1 state.
        let _ = Transaction::prepare(rel1.clone(), None, v1)
            .preflight_and_check(&store, ref_client(), &[])
            .unwrap()
            .apply_full(&store, None, &hooks_v1, "v1-commit")
            .unwrap()
            .commit(&store)
            .unwrap();

        // Stage candidate v2 and simulate a hard SIGKILL crash midway through `apply`:
        // `transaction.json` was written, `/etc/xray/config.json`, `/etc/nginx/nginx.conf`,
        // `console.conf`, and a new `usque-cn.service` were partially written to disk before death!
        let v2 = sample_validated_with_nginx("crashed-v2.example.com", &fake_nginx_str);
        let tmp_v2 =
            ReleaseStore::new(tmp.path().join("tmp-crash-cfg"), tmp.path().join("state")).unwrap();
        tmp_v2.save_inputs(&v2).unwrap();
        let rel2 = store
            .commit_rendered_release(
                &v2,
                "5",
                "0.23.0",
                BTreeMap::from([
                    (
                        "xray.json".into(),
                        b"{\"release\":\"CORRUPT-PARTIAL-V2\"}".to_vec(),
                    ),
                    ("nginx.conf".into(), b"nginx-v2-uncommitted".to_vec()),
                    ("systemd/xray.service".into(), b"xray-unit-v2".to_vec()),
                    ("systemd/nginx.service".into(), b"nginx-unit-v2".to_vec()),
                    ("systemd/usque-cn.service".into(), b"usque-cn-v2".to_vec()),
                    (
                        "source/node.toml".into(),
                        fs::read(tmp_v2.config_dir.join("node.toml")).unwrap(),
                    ),
                    (
                        "source/secrets.json".into(),
                        serde_json::to_vec_pretty(v2.secrets()).unwrap(),
                    ),
                ]),
            )
            .unwrap();

        let (old_toml, old_sec) = (
            fs::read_to_string(store.config_dir.join("node.toml")).unwrap(),
            fs::read_to_string(store.config_dir.join("secrets.json")).unwrap(),
        );
        let snap = BackupStore::new(store.state_dir.join("admin"))
            .create("pre-crash", old_toml, old_sec)
            .unwrap();
        let crashed_journal = TransactionJournal {
            release: rel2,
            previous: Some(rel1.clone()),
            phase: "applying".into(),
            backup_id: Some(snap.id),
            previous_console_conf: Some("console-conf-v1-bytes".into()),
            candidate_units: vec![
                "xray.service".into(),
                "nginx.service".into(),
                "usque-cn.service".into(),
            ],
        };
        atomic_write(
            &store.state_dir.join("transaction.json"),
            &serde_json::to_vec_pretty(&crashed_journal).unwrap(),
        )
        .unwrap();
        store.save_inputs(&v2).unwrap();
        prov.install_host_file(
            Path::new("/etc/xray/config.json"),
            b"{\"release\":\"CORRUPT-PARTIAL-V2\"}",
            0o600,
        )
        .unwrap();
        prov.install_host_file(
            Path::new("/etc/nginx/nginx.conf"),
            b"nginx-v2-uncommitted",
            0o644,
        )
        .unwrap();
        prov.install_host_file(
            Path::new("/etc/nodectl-admin/shared.d/console.conf"),
            b"console-conf-v2-uncommitted",
            0o644,
        )
        .unwrap();
        prov.write_systemd_unit("xray.service", "xray-unit-v2")
            .unwrap();
        prov.write_systemd_unit("usque-cn.service", "usque-cn-v2")
            .unwrap();

        sd.restarted.lock().unwrap().clear();
        sd.reloaded.lock().unwrap().clear();
        sd.stopped.lock().unwrap().clear();

        // Run crash recovery!
        let report = recover_interrupted(&store, Some(prov.as_ref()), Some(sd.as_ref())).unwrap();
        assert!(report.recovered);
        assert_eq!(report.restored_release.as_deref(), Some(rel1.as_str()));

        // Verify EVERY host file, input, pointer, and systemd unit recovered byte-for-byte to v1!
        let (recovered_cfg, _) = store.load_raw_inputs().unwrap();
        assert_eq!(recovered_cfg.node.domain, "stable.example.com");
        assert_eq!(
            store.pointer_raw("current").unwrap().as_deref(),
            Some(rel1.as_str())
        );
        assert_eq!(
            prov.read_host_file(Path::new("/etc/xray/config.json"))
                .as_deref(),
            Some(&b"{\"release\":\"v1-xray\"}"[..])
        );
        assert_eq!(
            prov.read_host_file(Path::new("/etc/nginx/nginx.conf"))
                .as_deref(),
            Some(&b"nginx-v1-bytes"[..])
        );
        assert_eq!(
            prov.read_host_file(Path::new("/etc/nodectl-admin/shared.d/console.conf"))
                .as_deref(),
            Some(&b"console-conf-v1-bytes"[..])
        );
        assert_eq!(
            prov.written
                .lock()
                .unwrap()
                .get("xray.service")
                .map(String::as_str),
            Some("xray-unit-v1")
        );
        assert!(
            !prov
                .written
                .lock()
                .unwrap()
                .contains_key("usque-cn.service"),
            "orphan usque-cn.service from crashed transaction must be purged"
        );
        assert!(sd.stopped.lock().unwrap().contains(&"usque-cn".to_owned()));
        // Topological recovery activation: xray restarted BEFORE nginx reloaded!
        assert_eq!(*sd.restarted.lock().unwrap(), vec!["xray".to_owned()]);
        assert_eq!(*sd.reloaded.lock().unwrap(), vec!["nginx".to_owned()]);
    }

    #[test]
    fn web_artifacts_changed_skips_unchanged_web_files_and_triggers_on_initial_or_diff() {
        let mut prev = BTreeMap::from([
            ("xray.json".to_owned(), b"{}".to_vec()),
            ("website/index.html".to_owned(), b"<h1>v1</h1>".to_vec()),
            ("web/app.js".to_owned(), b"console.log(1)".to_vec()),
        ]);
        let next_same = prev.clone();

        // Initial apply (prev = None) with website/* -> true
        assert!(web_artifacts_changed(None, &next_same));
        // Pure client-weight / SymlinkFlip / NoOp with identical website/* & web/* -> false
        assert!(!web_artifacts_changed(Some(&prev), &next_same));

        // Modified website/* file -> true
        let mut next_mod = next_same.clone();
        next_mod.insert("website/index.html".to_owned(), b"<h1>v2</h1>".to_vec());
        assert!(web_artifacts_changed(Some(&prev), &next_mod));

        // Added web/* file -> true
        let mut next_add = next_same.clone();
        next_add.insert("web/extra.css".to_owned(), b"body{}".to_vec());
        assert!(web_artifacts_changed(Some(&prev), &next_add));

        // Removed website/* file -> true
        prev.insert("website/old.html".to_owned(), b"old".to_vec());
        assert!(web_artifacts_changed(Some(&prev), &next_same));
    }
}
