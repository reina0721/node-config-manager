//! Pre-release authenticated break-glass rescue plane helpers (`#[cfg(feature = "pre-release-rescue")]`).
//!
//! Strictly gated behind the `pre-release-rescue` Cargo feature so it can be compiled out
//! cleanly for `v1.0.0` GA (enforced by `xtask arch-check` GA sunset guard).

use crate::artifacts::validate_service_elf;
use nodectl_contracts::ports::SystemdPort;
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir, replace_link},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

pub const DEFAULT_RESCUE_CONFIG_PATH: &str = "/etc/nodectl/rescue.json";
pub const DEFAULT_RESCUE_LISTEN: &str = "127.0.0.1:9089";
pub const RESCUE_SERVICE_NAME: &str = "nodectl-rescue";
pub const RESCUE_UNIT_FILE: &str = "nodectl-rescue.service";
pub const RESCUE_MAX_ATTEMPTS_PER_MIN: usize = 5;
pub const RESCUE_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 1024;
const MAX_TTL_HOURS: u64 = 720;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RescueConfig {
    pub enabled: bool,
    pub token_sha256: String,
    pub expires_at: u64,
    pub listen: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RescueAuthError {
    MissingToken,
    InvalidToken,
    Disabled,
    Expired,
    RateLimited,
}

impl RescueAuthError {
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::MissingToken | Self::InvalidToken => 401,
            Self::Disabled | Self::Expired => 403,
            Self::RateLimited => 429,
        }
    }

    pub const fn code_str(&self) -> &'static str {
        match self {
            Self::MissingToken => "RESCUE_TOKEN_MISSING",
            Self::InvalidToken => "RESCUE_TOKEN_INVALID",
            Self::Disabled => "RESCUE_DISABLED",
            Self::Expired => "RESCUE_EXPIRED",
            Self::RateLimited => "RESCUE_RATE_LIMITED",
        }
    }
}

/// Explicit per-IP sliding-window rate limiter for rescue authentication failures.
/// Injected via server state (zero global mutable singletons).
pub struct RescueRateLimiter {
    max_attempts: usize,
    window: Duration,
    attempts: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl Default for RescueRateLimiter {
    fn default() -> Self {
        Self::new(RESCUE_MAX_ATTEMPTS_PER_MIN, RESCUE_RATE_WINDOW)
    }
}

impl RescueRateLimiter {
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts,
            window,
            attempts: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_allowed(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(mut map) = self.attempts.lock() else {
            return false;
        };
        if let Some(queue) = map.get_mut(&ip) {
            while queue
                .front()
                .is_some_and(|&ts| now.saturating_duration_since(ts) >= self.window)
            {
                queue.pop_front();
            }
            if queue.is_empty() {
                map.remove(&ip);
                return true;
            }
            return queue.len() < self.max_attempts;
        }
        true
    }

    pub fn record_failure(&self, ip: IpAddr, now: Instant) {
        let Ok(mut map) = self.attempts.lock() else {
            return;
        };
        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|&ts| now.saturating_duration_since(ts) >= self.window)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_IPS {
                map.clear();
            }
        }
        let queue = map.entry(ip).or_default();
        while queue
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) >= self.window)
        {
            queue.pop_front();
        }
        queue.push_back(now);
    }

    pub fn authenticate(
        &self,
        ip: IpAddr,
        now_inst: Instant,
        config: &RescueConfig,
        provided_token: Option<&str>,
        now_unix: u64,
    ) -> Result<(), RescueAuthError> {
        if !self.check_allowed(ip, now_inst) {
            return Err(RescueAuthError::RateLimited);
        }
        match verify_rescue_token(config, provided_token, now_unix) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.record_failure(ip, now_inst);
                Err(err)
            }
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Initialize `/etc/nodectl/rescue.json` (`0600`) with a freshly generated 32-byte CSPRNG token.
/// Stores ONLY `token_sha256` on disk and returns `(RescueConfig, one_time_plaintext_token)`.
pub fn init_rescue_config(
    config_path: &Path,
    ttl_hours: u64,
    listen: &str,
) -> Result<(RescueConfig, String), DomainError> {
    if ttl_hours == 0 || ttl_hours > MAX_TTL_HOURS {
        return Err(DomainError::validation(format!(
            "rescue TTL hours must be between 1 and {MAX_TTL_HOURS}"
        )));
    }
    let _: SocketAddr = listen.parse().map_err(|_| {
        DomainError::validation(format!("invalid rescue listen address `{listen}`"))
    })?;

    if let Some(parent) = config_path.parent() {
        private_dir(parent)?;
    }

    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let token_sha256 = digest_bytes(token.as_bytes());
    let expires_at = now_unix_secs().saturating_add(ttl_hours.saturating_mul(3600));

    let cfg = RescueConfig {
        enabled: true,
        token_sha256,
        expires_at,
        listen: listen.to_owned(),
    };
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "serialize rescue.json").with_source(e)
    })?;
    atomic_write(config_path, &bytes)?;
    check_private(config_path, false)?;
    Ok((cfg, token))
}

/// Load and strictly validate `/etc/nodectl/rescue.json` (`0600` non-symlink private file).
pub fn load_rescue_config(config_path: &Path) -> Result<RescueConfig, DomainError> {
    check_private(config_path, false)?;
    let raw = fs::read(config_path).map_err(|e| DomainError::io("read rescue.json", e))?;
    let cfg: RescueConfig = serde_json::from_slice(&raw).map_err(|e| {
        DomainError::new(ErrorCode::ValidationFailed, "invalid rescue.json").with_source(e)
    })?;
    if cfg.token_sha256.len() != 64 || !cfg.token_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::validation(
            "rescue.json token_sha256 must be a 64-character hex SHA-256 digest",
        ));
    }
    let _: SocketAddr = cfg.listen.parse().map_err(|_| {
        DomainError::validation(format!("invalid rescue listen address `{}`", cfg.listen))
    })?;
    Ok(cfg)
}

/// Remove `/etc/nodectl/rescue.json` if present.
pub fn disable_rescue_config(config_path: &Path) -> Result<bool, DomainError> {
    if !config_path.exists() {
        return Ok(false);
    }
    fs::remove_file(config_path).map_err(|e| DomainError::io("remove rescue.json", e))?;
    Ok(true)
}

/// Constant-time token verification enforcing `enabled == true`, `now < expires_at`,
/// and `digest_bytes(token.as_bytes()) == token_sha256`.
pub fn verify_rescue_token(
    config: &RescueConfig,
    provided_token: Option<&str>,
    now_secs: u64,
) -> Result<(), RescueAuthError> {
    if !config.enabled {
        return Err(RescueAuthError::Disabled);
    }
    if now_secs >= config.expires_at {
        return Err(RescueAuthError::Expired);
    }
    let Some(token) = provided_token.map(str::trim).filter(|t| !t.is_empty()) else {
        return Err(RescueAuthError::MissingToken);
    };
    let expected = config.token_sha256.to_ascii_lowercase();
    let actual = digest_bytes(token.as_bytes());
    if bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
        Ok(())
    } else {
        Err(RescueAuthError::InvalidToken)
    }
}

#[derive(Clone, Debug)]
pub struct RescueUnitSpec {
    pub nodectl_binary: String,
    pub config_dir: String,
    pub state_dir: String,
    pub rescue_config: String,
}

/// Render `nodectl-rescue.service` with `Type=notify`, `WatchdogSec=30s`,
/// `Restart=always`, `StartLimitIntervalSec=0`, and `MemoryMax=64M`.
pub fn render_rescue_service_unit(spec: &RescueUnitSpec) -> String {
    format!(
        r#"[Unit]
Description=nodectl Pre-Release Authenticated Break-Glass Rescue Plane
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=30s
ExecStart={bin} --config-dir {cfg} --state-dir {state} rescue-serve --config {rescue_cfg}
Restart=always
RestartSec=2
MemoryMax=64M

[Install]
WantedBy=multi-user.target
"#,
        bin = spec.nodectl_binary,
        cfg = spec.config_dir,
        state = spec.state_dir,
        rescue_cfg = spec.rescue_config,
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryRollbackReport {
    pub restored_binary: String,
    pub restored_webui: Option<String>,
    pub restored_admin_unit: bool,
    pub restored_console_conf: bool,
    pub restarted_units: Vec<String>,
}

fn find_latest_stage_file(stage_root: &Path, file_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(stage_root).ok()?;
    let mut candidates: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path().join(file_name);
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            candidates.push((mtime, candidate));
        }
    }
    candidates.sort_by_key(|(t, _)| *t);
    candidates.pop().map(|(_, p)| p)
}

fn copy_file_atomic_mode(src: &Path, dst: &Path, mode: u32) -> Result<(), DomainError> {
    let parent = dst
        .parent()
        .ok_or_else(|| DomainError::validation("missing destination parent dir"))?;
    fs::create_dir_all(parent).map_err(|e| DomainError::io("create rollback parent dir", e))?;
    let bytes = fs::read(src).map_err(|e| DomainError::io("read rollback source", e))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| DomainError::io("stage rollback file", e))?;
    tmp.write_all(&bytes)
        .map_err(|e| DomainError::io("write rollback file", e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| DomainError::io("sync rollback file", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| DomainError::io("chmod rollback file", e))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(dst)
        .map_err(|e| DomainError::io("persist rollback file", e.error))?;
    Ok(())
}

/// Restore the most recent backup binary from `/usr/local/lib/nodectl/versions/` along with
/// previous `webui/current`, `console.conf`, and `nodectl-admin.service` snapshots if present,
/// then reload systemd and restart `nodectl-admin`.
pub fn rollback_previous_binary(
    versions_dir: &Path,
    dest_binary: &Path,
    static_root: &Path,
    state_dir: &Path,
    systemd: Option<&dyn SystemdPort>,
) -> Result<BinaryRollbackReport, DomainError> {
    let current_sha = fs::read(dest_binary).ok().map(|bytes| digest_bytes(&bytes));

    let entries = fs::read_dir(versions_dir)
        .map_err(|e| DomainError::io("read nodectl backup versions dir", e))?;
    let mut backups: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if current_sha.as_deref() == Some(name) {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            backups.push((mtime, p));
        }
    }
    backups.sort_by_key(|(t, _)| *t);
    let (_, backup_path) = backups.pop().ok_or_else(|| {
        DomainError::new(
            ErrorCode::NotFound,
            "no previous backup binary found in /usr/local/lib/nodectl/versions",
        )
    })?;

    let backup_bytes =
        fs::read(&backup_path).map_err(|e| DomainError::io("read backup binary", e))?;
    if cfg!(target_os = "linux") {
        let elf_arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => {
                return Err(DomainError::new(
                    ErrorCode::RuntimeFailed,
                    "unsupported CPU architecture for binary rollback",
                ));
            }
        };
        validate_service_elf(&backup_bytes, elf_arch)?;
    }

    copy_file_atomic_mode(&backup_path, dest_binary, 0o755)?;

    let mut restored_webui = None;
    let current_link = static_root.join("current");
    let current_target = fs::read_link(&current_link).ok();
    let releases_dir = static_root.join("releases");
    if let Ok(rel_entries) = fs::read_dir(&releases_dir) {
        let mut rels: Vec<(SystemTime, PathBuf)> = Vec::new();
        for entry in rel_entries.flatten() {
            let p = entry.path();
            if p.is_dir() && current_target.as_ref() != Some(&p) {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(UNIX_EPOCH);
                rels.push((mtime, p));
            }
        }
        rels.sort_by_key(|(t, _)| *t);
        if let Some((_, prev_dir)) = rels.pop() {
            replace_link(&prev_dir, &current_link)?;
            restored_webui = Some(prev_dir.display().to_string());
        }
    }

    let stage_root = state_dir.join("admin/update-stage");
    let mut restored_admin_unit = false;
    let mut restored_console_conf = false;
    if cfg!(target_os = "linux") {
        if let Some(unit_bak) =
            find_latest_stage_file(&stage_root, "rollback-nodectl-admin.service")
        {
            copy_file_atomic_mode(
                &unit_bak,
                Path::new("/etc/systemd/system/nodectl-admin.service"),
                0o644,
            )?;
            restored_admin_unit = true;
        }
        if let Some(conf_bak) = find_latest_stage_file(&stage_root, "rollback-console.conf") {
            copy_file_atomic_mode(
                &conf_bak,
                Path::new("/etc/nodectl-admin/shared.d/console.conf"),
                0o644,
            )?;
            restored_console_conf = true;
        }
    }

    let mut restarted_units = Vec::new();
    if cfg!(target_os = "linux")
        && let Some(sd) = systemd
    {
        sd.daemon_reload()?;
        sd.restart("nodectl-admin")?;
        restarted_units.push("nodectl-admin".to_owned());
        if sd
            .status("nginx")
            .map(|s| s.active_state == "active")
            .unwrap_or(false)
        {
            // best-effort: reload nginx if restored console.conf changed CSP hashes.
            let _ = sd.reload("nginx");
            restarted_units.push("nginx".to_owned());
        }
    }

    Ok(BinaryRollbackReport {
        restored_binary: backup_path.display().to_string(),
        restored_webui,
        restored_admin_unit,
        restored_console_conf,
        restarted_units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rescue_token_verification_handles_valid_wrong_missing_expired_disabled_and_rate_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("rescue.json");
        let (cfg, token) = init_rescue_config(&cfg_path, 24, DEFAULT_RESCUE_LISTEN).unwrap();

        // Reload enforces private file + schema invariants.
        let loaded = load_rescue_config(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);
        assert_ne!(loaded.token_sha256, token);
        assert_eq!(loaded.token_sha256, digest_bytes(token.as_bytes()));

        let now = cfg.expires_at - 100;
        // Valid token succeeds.
        assert_eq!(verify_rescue_token(&loaded, Some(&token), now), Ok(()));

        // Wrong token fails with 401.
        let wrong = verify_rescue_token(&loaded, Some("deadbeef"), now);
        assert_eq!(wrong, Err(RescueAuthError::InvalidToken));
        assert_eq!(wrong.unwrap_err().http_status_code(), 401);

        // Missing or blank token fails with 401.
        let missing = verify_rescue_token(&loaded, None, now);
        assert_eq!(missing, Err(RescueAuthError::MissingToken));
        assert_eq!(missing.unwrap_err().http_status_code(), 401);
        assert_eq!(
            verify_rescue_token(&loaded, Some("   "), now),
            Err(RescueAuthError::MissingToken)
        );

        // Expired token fails with 403.
        let expired = verify_rescue_token(&loaded, Some(&token), cfg.expires_at);
        assert_eq!(expired, Err(RescueAuthError::Expired));
        assert_eq!(expired.unwrap_err().http_status_code(), 403);

        // Disabled config fails with 403.
        let mut disabled_cfg = loaded.clone();
        disabled_cfg.enabled = false;
        let disabled = verify_rescue_token(&disabled_cfg, Some(&token), now);
        assert_eq!(disabled, Err(RescueAuthError::Disabled));
        assert_eq!(disabled.unwrap_err().http_status_code(), 403);

        // Per-IP rate limiter blocks after 5 failed attempts within 60s.
        let limiter = RescueRateLimiter::new(5, Duration::from_secs(60));
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();
        for _ in 0..5 {
            let res = limiter.authenticate(ip, t0, &loaded, Some("wrong-token"), now);
            assert_eq!(res, Err(RescueAuthError::InvalidToken));
        }
        // 6th attempt is rate-limited even with a valid token.
        let blocked =
            limiter.authenticate(ip, t0 + Duration::from_secs(10), &loaded, Some(&token), now);
        assert_eq!(blocked, Err(RescueAuthError::RateLimited));
        assert_eq!(blocked.unwrap_err().http_status_code(), 429);

        // After the 60s window expires, valid token succeeds again.
        let unblocked =
            limiter.authenticate(ip, t0 + Duration::from_secs(61), &loaded, Some(&token), now);
        assert_eq!(unblocked, Ok(()));
    }

    #[test]
    fn rescue_service_unit_template_enforces_watchdog_memory_and_restart_policies() {
        let unit = render_rescue_service_unit(&RescueUnitSpec {
            nodectl_binary: "/usr/local/bin/nodectl".into(),
            config_dir: "/etc/dmit-node".into(),
            state_dir: "/var/lib/dmit-node".into(),
            rescue_config: DEFAULT_RESCUE_CONFIG_PATH.into(),
        });
        assert!(unit.contains("Type=notify"));
        assert!(unit.contains("NotifyAccess=main"));
        assert!(unit.contains("WatchdogSec=30s"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("StartLimitIntervalSec=0"));
        assert!(unit.contains("MemoryMax=64M"));
        assert!(unit.contains("rescue-serve --config /etc/nodectl/rescue.json"));
    }
}
