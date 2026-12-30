use crate::{
    artifacts::validate_service_elf,
    exec::{HostProcessRunner, linux_root},
};
use nodectl_contracts::{
    lifecycle::JobStepStatus,
    ports::{
        BinarySwapReceipt, CommandSpec, ProcessRunner, ReleaseSummary, SelfUpdatePort,
        StagedReleaseBundle, StepObserver, UpdateCheckReport,
    },
};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, private_dir},
    versions_lock,
};
use serde::Deserialize;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const REPOSITORY: &str = "reina0721/node-config-manager";
const OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
const CHECK_CACHE_TTL: Duration = Duration::from_secs(600);
const MAX_RELEASE_NOTES_CHARS: usize = 8192;

#[derive(Deserialize)]
struct GithubReleaseApiItem {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
}

/// Bare-metal self-update engine enforcing pinned Cosign OIDC verification,
/// SHA-256 digest matching, ELF/config validation, atomic binary swap, and
/// detached `systemd-run` restart with automatic rollback on startup failure.
pub struct HostSelfUpdater {
    runner: Arc<dyn ProcessRunner>,
    cache: Mutex<Option<(Instant, UpdateCheckReport)>>,
}

impl Default for HostSelfUpdater {
    fn default() -> Self {
        Self::new(Arc::new(HostProcessRunner))
    }
}

impl HostSelfUpdater {
    pub fn new(runner: Arc<dyn ProcessRunner>) -> Self {
        Self {
            runner,
            cache: Mutex::new(None),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn host_arch_spec() -> Result<(&'static str, &'static str, &'static str), DomainError> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(("x86_64", "amd64", "linux_amd64")),
            "aarch64" => Ok(("aarch64", "arm64", "linux_arm64")),
            _ => Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "unsupported CPU architecture for self-update",
            )),
        }
    }

    fn curl_download(&self, url: &str, dest: &Path, timeout_secs: u64) -> Result<(), DomainError> {
        let dest_s = dest
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 download path"))?;
        let mut spec = CommandSpec::new(
            "curl",
            [
                "--disable",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--fail",
                "--location",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "20",
                "--max-time",
                &timeout_secs.to_string(),
                "--retry",
                "2",
                "-o",
                dest_s,
                url,
            ],
        )
        .with_timeout(Duration::from_secs(timeout_secs + 15));
        spec.inherit_proxy_env = true;
        self.runner.run(&spec)?;
        Ok(())
    }

    fn query_github_api_releases(&self) -> Result<Vec<ReleaseSummary>, DomainError> {
        let url = format!("https://api.github.com/repos/{REPOSITORY}/releases?per_page=8");
        let ua = format!("nodectl/{}", env!("CARGO_PKG_VERSION"));
        let mut spec = CommandSpec::new(
            "curl",
            [
                "--disable",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--fail",
                "--location",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "10",
                "--max-time",
                "25",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                &format!("User-Agent: {ua}"),
                &url,
            ],
        )
        .with_timeout(Duration::from_secs(30));
        spec.inherit_proxy_env = true;
        let out = self.runner.run(&spec)?;
        parse_github_releases_json(&out.stdout)
    }

    fn query_latest_redirect_tag(&self) -> Result<String, DomainError> {
        let url = format!("https://github.com/{REPOSITORY}/releases/latest");
        let mut spec = CommandSpec::new(
            "curl",
            [
                "--disable",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--fail",
                "--location",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "10",
                "--max-time",
                "25",
                "-o",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
                "-w",
                "%{url_effective}",
                &url,
            ],
        )
        .with_timeout(Duration::from_secs(30));
        spec.inherit_proxy_env = true;
        let out = self.runner.run(&spec)?;
        let effective = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let prefix = format!("https://github.com/{REPOSITORY}/releases/tag/");
        let tag = effective.strip_prefix(&prefix).ok_or_else(|| {
            DomainError::new(
                ErrorCode::RuntimeFailed,
                "unexpected GitHub latest-release redirect URL",
            )
        })?;
        validate_release_tag(tag)?;
        Ok(tag.to_owned())
    }

    fn ensure_pinned_cosign(
        &self,
        state_dir: &Path,
        cosign_arch: &str,
    ) -> Result<PathBuf, DomainError> {
        let lock = versions_lock();
        let expected_sha = lock.string_field("cosign", &format!("linux_{cosign_arch}_sha256"))?;
        let url = lock.string_field("cosign", &format!("linux_{cosign_arch}_url"))?;

        let tools_dir = state_dir.join("admin/tools");
        private_dir(&tools_dir)?;
        let cached = tools_dir.join(format!("cosign-linux-{cosign_arch}"));

        for candidate in [PathBuf::from("/usr/local/bin/cosign"), cached.clone()] {
            if candidate.is_file()
                && !fs::symlink_metadata(&candidate)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(true)
                && let Ok(bytes) = fs::read(&candidate)
                && digest_bytes(&bytes) == expected_sha
            {
                return Ok(candidate);
            }
        }

        let mut tmp = tempfile::NamedTempFile::new_in(&tools_dir)
            .map_err(|e| DomainError::io("stage cosign binary", e))?;
        let tmp_path = tmp.path().to_path_buf();
        self.curl_download(url, &tmp_path, 300)?;
        let bytes = fs::read(&tmp_path).map_err(|e| DomainError::io("read staged cosign", e))?;
        if digest_bytes(&bytes) != expected_sha {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "official cosign SHA-256 digest mismatch",
            ));
        }
        tmp.as_file_mut()
            .sync_all()
            .map_err(|e| DomainError::io("sync staged cosign", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o700))
                .map_err(|e| DomainError::io("chmod staged cosign", e))?;
        }
        tmp.persist(&cached)
            .map_err(|e| DomainError::io("persist pinned cosign", e.error))?;
        Ok(cached)
    }
}

impl SelfUpdatePort for HostSelfUpdater {
    fn check_update(&self, force: bool) -> Result<UpdateCheckReport, DomainError> {
        if !force
            && let Ok(guard) = self.cache.lock()
            && let Some((ts, cached)) = guard.as_ref()
            && ts.elapsed() < CHECK_CACHE_TTL
        {
            return Ok(cached.clone());
        }

        let current_version = env!("CARGO_PKG_VERSION").to_owned();
        let checked_at = Self::now_secs();

        let report = match self.query_github_api_releases() {
            Ok(releases) if !releases.is_empty() => {
                let latest = &releases[0];
                let update_available = is_newer_semver(&current_version, &latest.version);
                UpdateCheckReport {
                    current_version,
                    latest_version: latest.version.clone(),
                    latest_tag: latest.tag.clone(),
                    update_available,
                    checked_at,
                    source: "github_api".into(),
                    release_url: latest.url.clone(),
                    published_at: latest.published_at.clone(),
                    notes: latest.notes.clone(),
                    recent_releases: releases.into_iter().take(5).collect(),
                }
            }
            _ => {
                let latest_tag = self.query_latest_redirect_tag()?;
                let latest_version = latest_tag.trim_start_matches('v').to_owned();
                let update_available = is_newer_semver(&current_version, &latest_version);
                let release_url =
                    format!("https://github.com/{REPOSITORY}/releases/tag/{latest_tag}");
                UpdateCheckReport {
                    current_version,
                    latest_version: latest_version.clone(),
                    latest_tag: latest_tag.clone(),
                    update_available,
                    checked_at,
                    source: "redirect_fallback".into(),
                    release_url: release_url.clone(),
                    published_at: None,
                    notes: None,
                    recent_releases: vec![ReleaseSummary {
                        tag: latest_tag,
                        version: latest_version,
                        published_at: None,
                        notes: None,
                        url: release_url,
                    }],
                }
            }
        };

        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((Instant::now(), report.clone()));
        }
        Ok(report)
    }

    fn verify_and_stage_release(
        &self,
        target_tag: &str,
        config_dir: &Path,
        state_dir: &Path,
        on_step: &StepObserver<'_>,
    ) -> Result<StagedReleaseBundle, DomainError> {
        self.verify_and_stage_release_with_options(
            target_tag, false, config_dir, state_dir, on_step,
        )
    }

    fn verify_and_stage_release_with_options(
        &self,
        target_tag: &str,
        allow_downgrade: bool,
        config_dir: &Path,
        state_dir: &Path,
        on_step: &StepObserver<'_>,
    ) -> Result<StagedReleaseBundle, DomainError> {
        on_step("preflight", JobStepStatus::Running, None);
        let preflight_res =
            (|| -> Result<(&'static str, &'static str, &'static str, String), DomainError> {
                linux_root()?;
                let target_ver_tuple = validate_release_tag(target_tag)?;
                let target_version = target_tag.trim_start_matches('v').to_owned();
                let current_version = env!("CARGO_PKG_VERSION");
                if allow_downgrade {
                    if parse_semver(current_version) == Some(target_ver_tuple) {
                        return Err(DomainError::validation(format!(
                            "target {target_tag} matches running version v{current_version}"
                        )));
                    }
                } else if !is_newer_semver(current_version, &target_version) {
                    return Err(DomainError::validation(format!(
                        "target {target_tag} must be newer than running version v{current_version}"
                    )));
                }
                check_no_active_transactions(state_dir)?;
                let (rust_arch, cosign_arch, elf_arch) = Self::host_arch_spec()?;
                Ok((rust_arch, cosign_arch, elf_arch, target_version))
            })();
        let (rust_arch, cosign_arch, elf_arch, target_version) = match preflight_res {
            Ok(v) => {
                on_step(
                    "preflight",
                    JobStepStatus::Done,
                    Some(&format!(
                        "v{} -> {target_tag} ({})",
                        env!("CARGO_PKG_VERSION"),
                        v.0
                    )),
                );
                v
            }
            Err(err) => {
                on_step("preflight", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };

        on_step("ensure_cosign", JobStepStatus::Running, None);
        let cosign_path = match self.ensure_pinned_cosign(state_dir, cosign_arch) {
            Ok(p) => {
                on_step(
                    "ensure_cosign",
                    JobStepStatus::Done,
                    Some("cosign v3.1.3 SHA-256 verified"),
                );
                p
            }
            Err(err) => {
                on_step("ensure_cosign", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let stage_root = state_dir.join("admin/update-stage");
        private_dir(&stage_root)?;
        let stage_dir = stage_root.join(format!("{target_tag}-{stamp}"));
        private_dir(&stage_dir)?;

        on_step("verify_signature", JobStepStatus::Running, None);
        let sums_path = stage_dir.join("SHA256SUMS");
        let bundle_path = stage_dir.join("SHA256SUMS.sigstore.json");
        let base_url = format!("https://github.com/{REPOSITORY}/releases/download/{target_tag}");
        let identity = format!(
            "https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/tags/{target_tag}"
        );

        let sig_res = (|| -> Result<String, DomainError> {
            self.curl_download(&format!("{base_url}/SHA256SUMS"), &sums_path, 60)?;
            self.curl_download(
                &format!("{base_url}/SHA256SUMS.sigstore.json"),
                &bundle_path,
                60,
            )?;
            let cosign_s = cosign_path
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 cosign path"))?;
            let bundle_s = bundle_path
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 bundle path"))?;
            let sums_s = sums_path
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 sums path"))?;
            self.runner
                .run(&CommandSpec::new(
                    cosign_s,
                    [
                        "verify-blob",
                        "--bundle",
                        bundle_s,
                        "--certificate-identity",
                        &identity,
                        "--certificate-oidc-issuer",
                        OIDC_ISSUER,
                        sums_s,
                    ],
                ))
                .map_err(|_| {
                    DomainError::new(
                        ErrorCode::PolicyViolation,
                        "release Cosign OIDC signature or workflow identity verification failed",
                    )
                })?;
            fs::read_to_string(&sums_path).map_err(|e| DomainError::io("read SHA256SUMS", e))
        })();
        let sums_raw = match sig_res {
            Ok(raw) => {
                on_step(
                    "verify_signature",
                    JobStepStatus::Done,
                    Some("GitHub OIDC signature verified"),
                );
                raw
            }
            Err(err) => {
                on_step("verify_signature", JobStepStatus::Failed, Some(&err.detail));
                let _ = fs::remove_dir_all(&stage_dir); // best-effort cleanup on signature verification failure.
                return Err(err);
            }
        };

        on_step("download_archive", JobStepStatus::Running, None);
        let asset_name = format!("nodectl-{target_tag}-{rust_arch}-unknown-linux-gnu.tar.gz");
        let archive_path = stage_dir.join(&asset_name);
        let dl_res = (|| -> Result<(), DomainError> {
            let expected_digest = parse_sha256sums_for_asset(&sums_raw, &asset_name)?;
            self.curl_download(&format!("{base_url}/{asset_name}"), &archive_path, 600)?;
            let archive_bytes = fs::read(&archive_path)
                .map_err(|e| DomainError::io("read downloaded archive", e))?;
            if digest_bytes(&archive_bytes) != expected_digest {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "release archive SHA-256 digest mismatch",
                ));
            }
            Ok(())
        })();
        match dl_res {
            Ok(()) => on_step("download_archive", JobStepStatus::Done, Some(&asset_name)),
            Err(err) => {
                on_step("download_archive", JobStepStatus::Failed, Some(&err.detail));
                let _ = fs::remove_dir_all(&stage_dir); // best-effort cleanup on archive digest failure.
                return Err(err);
            }
        }

        on_step("verify_binary", JobStepStatus::Running, None);
        let binary_path = stage_dir.join("nodectl");
        let bin_res = (|| -> Result<String, DomainError> {
            let archive_s = archive_path
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 archive path"))?;
            let stage_dir_s = stage_dir
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 stage dir path"))?;
            // Extract directly to disk rather than `-xOzf` stdout so binaries > 4 MiB
            // are never truncated by `HostProcessRunner`'s 4 MiB stdout capture cap.
            self.runner.run(&CommandSpec::new(
                "tar",
                ["-xzf", archive_s, "-C", stage_dir_s, "--", "nodectl"],
            ))?;
            let meta = fs::symlink_metadata(&binary_path)
                .map_err(|e| DomainError::io("stat extracted nodectl binary", e))?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "extracted nodectl archive member must be a regular file",
                ));
            }
            let bin_bytes = fs::read(&binary_path)
                .map_err(|e| DomainError::io("read extracted nodectl binary", e))?;
            validate_service_elf(&bin_bytes, elf_arch)?;
            let bin_sha = digest_bytes(&bin_bytes);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o700))
                    .map_err(|e| DomainError::io("chmod staged nodectl", e))?;
            }
            let bin_s = binary_path
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 staged binary path"))?;
            let ver_out = self.runner.run(&CommandSpec::new(bin_s, ["--version"]))?;
            let observed_ver = String::from_utf8_lossy(&ver_out.stdout).trim().to_owned();
            let expected_ver = format!("nodectl {target_version}");
            if observed_ver != expected_ver {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!(
                        "staged binary version mismatch: expected `{expected_ver}`, got `{observed_ver}`"
                    ),
                ));
            }
            if config_dir.join("node.toml").is_file() {
                let cfg_s = config_dir
                    .to_str()
                    .ok_or_else(|| DomainError::validation("non-UTF-8 config dir"))?;
                let st_s = state_dir
                    .to_str()
                    .ok_or_else(|| DomainError::validation("non-UTF-8 state dir"))?;
                self.runner.run(&CommandSpec::new(
                    bin_s,
                    ["--config-dir", cfg_s, "--state-dir", st_s, "validate"],
                ))?;
            }
            Ok(bin_sha)
        })();
        let binary_sha256 = match bin_res {
            Ok(sha) => {
                on_step(
                    "verify_binary",
                    JobStepStatus::Done,
                    Some(&format!("ELF + config validated ({})", &sha[..12])),
                );
                sha
            }
            Err(err) => {
                on_step("verify_binary", JobStepStatus::Failed, Some(&err.detail));
                let _ = fs::remove_dir_all(&stage_dir); // best-effort cleanup on binary validation failure.
                return Err(err);
            }
        };

        Ok(StagedReleaseBundle {
            target_tag: target_tag.to_owned(),
            target_version,
            stage_dir,
            archive_path,
            binary_path,
            binary_sha256,
        })
    }

    fn swap_binary_and_record_backup(
        &self,
        staged: &StagedReleaseBundle,
        static_root: &Path,
    ) -> Result<BinarySwapReceipt, DomainError> {
        let dest =
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nodectl"));
        let parent = dest
            .parent()
            .ok_or_else(|| DomainError::validation("missing destination binary parent dir"))?;

        let previous_webui_target = fs::read_link(static_root.join("current")).ok();

        // Atomically snapshot mutable admin unit + shared Nginx CSP fragment before the caller
        // updates them so an unhealthy self-update rollback restores all 4 artifacts consistently.
        let previous_admin_unit_backup = snapshot_file_atomic(
            Path::new("/etc/systemd/system/nodectl-admin.service"),
            &staged.stage_dir.join("rollback-nodectl-admin.service"),
        )?;
        let previous_console_conf_backup = snapshot_file_atomic(
            Path::new("/etc/nodectl-admin/shared.d/console.conf"),
            &staged.stage_dir.join("rollback-console.conf"),
        )?;

        let previous_binary_backup = if dest.exists() {
            let meta = fs::symlink_metadata(&dest)
                .map_err(|e| DomainError::io("inspect installed nodectl binary", e))?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "refusing to replace non-regular nodectl binary",
                ));
            }
            let old_bytes =
                fs::read(&dest).map_err(|e| DomainError::io("read current nodectl binary", e))?;
            let old_sha = digest_bytes(&old_bytes);
            let backup_dir = Path::new("/usr/local/lib/nodectl/versions");
            fs::create_dir_all(backup_dir)
                .map_err(|e| DomainError::io("create nodectl backup dir", e))?;
            let backup_path = backup_dir.join(&old_sha);
            if !backup_path.exists() {
                let mut tmp_bak = tempfile::NamedTempFile::new_in(backup_dir)
                    .map_err(|e| DomainError::io("stage backup binary", e))?;
                tmp_bak
                    .write_all(&old_bytes)
                    .map_err(|e| DomainError::io("write backup binary", e))?;
                tmp_bak
                    .as_file()
                    .sync_all()
                    .map_err(|e| DomainError::io("sync backup binary", e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    tmp_bak
                        .as_file()
                        .set_permissions(fs::Permissions::from_mode(0o755))
                        .map_err(|e| DomainError::io("chmod backup binary", e))?;
                }
                tmp_bak
                    .persist(&backup_path)
                    .map_err(|e| DomainError::io("persist backup binary", e.error))?;
            }
            Some(backup_path)
        } else {
            None
        };

        let new_bytes = fs::read(&staged.binary_path)
            .map_err(|e| DomainError::io("read verified staged binary", e))?;
        let mut staged_dest = tempfile::NamedTempFile::new_in(parent)
            .map_err(|e| DomainError::io("stage destination binary", e))?;
        staged_dest
            .write_all(&new_bytes)
            .map_err(|e| DomainError::io("write destination binary", e))?;
        staged_dest
            .as_file()
            .sync_all()
            .map_err(|e| DomainError::io("sync destination binary", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            staged_dest
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o755))
                .map_err(|e| DomainError::io("chmod destination binary", e))?;
        }
        staged_dest
            .persist(&dest)
            .map_err(|e| DomainError::io("atomically replace nodectl binary", e.error))?;

        Ok(BinarySwapReceipt {
            previous_binary_backup,
            installed_binary: dest,
            previous_webui_target,
            previous_admin_unit_backup,
            previous_console_conf_backup,
            from_version: env!("CARGO_PKG_VERSION").to_owned(),
            to_version: staged.target_version.clone(),
            target_tag: staged.target_tag.clone(),
        })
    }

    fn schedule_restart_with_rollback(
        &self,
        receipt: &BinarySwapReceipt,
        config_dir: &Path,
        state_dir: &Path,
        stage_dir: &Path,
        static_root: &Path,
    ) -> Result<(), DomainError> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let unit_name = format!("nodectl-self-update-{stamp}");

        let dest_s = receipt.installed_binary.display().to_string();
        let backup_s = receipt
            .previous_binary_backup
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let webui_current_s = static_root.join("current").display().to_string();
        let prev_webui_s = receipt
            .previous_webui_target
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let switch_file_s = state_dir
            .join("admin/version-switch.json")
            .display()
            .to_string();
        let stage_dir_s = stage_dir.display().to_string();
        let result_file_s = state_dir
            .join("admin/self-update-result.json")
            .display()
            .to_string();
        let config_dir_s = config_dir.display().to_string();
        let state_dir_s = state_dir.display().to_string();

        let script = build_restart_rollback_script();

        self.runner.run(&CommandSpec::new(
            "systemd-run",
            [
                "--unit",
                &unit_name,
                "--description",
                "nodectl verified self-update restart handoff",
                "--no-block",
                "/bin/sh",
                "-c",
                script,
                "_",
                &dest_s,
                &backup_s,
                &webui_current_s,
                &prev_webui_s,
                &switch_file_s,
                &stage_dir_s,
                &result_file_s,
                &config_dir_s,
                &state_dir_s,
                &receipt.from_version,
                &receipt.to_version,
                &receipt.target_tag,
            ],
        ))?;
        Ok(())
    }
}

pub fn snapshot_file_atomic(src: &Path, dst: &Path) -> Result<Option<PathBuf>, DomainError> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(None);
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Ok(None);
    }
    let bytes = fs::read(src).map_err(|e| DomainError::io("read rollback snapshot source", e))?;
    atomic_write(dst, &bytes)?;
    Ok(Some(dst.to_path_buf()))
}

pub fn build_restart_rollback_script() -> &'static str {
    // Positional arguments ($1..$12) eliminate any shell-interpolation injection risk.
    r#"DEST="$1"
BACKUP="$2"
WEBUI_CUR="$3"
PREV_WEBUI="$4"
SWITCH_FILE="$5"
STAGE_DIR="$6"
RESULT_FILE="$7"
CONFIG_DIR="$8"
STATE_DIR="$9"
shift 9
FROM_VER="$1"
TO_VER="$2"
TARGET_TAG="$3"

write_result() {
  OUTCOME="$1"
  OK_BOOL="$2"
  ROLLED_BOOL="$3"
  DOCTOR_BOOL="$4"
  REASON="$5"
  NOW_TS="$(date +%s 2>/dev/null || echo 0)"
  RES_DIR="$(dirname "$RESULT_FILE")"
  mkdir -p "$RES_DIR"
  cat > "${RESULT_FILE}.tmp" <<EOF
{
  "outcome": "${OUTCOME}",
  "ok": ${OK_BOOL},
  "rolled_back": ${ROLLED_BOOL},
  "doctor_ok": ${DOCTOR_BOOL},
  "from_version": "${FROM_VER}",
  "to_version": "${TO_VER}",
  "target_tag": "${TARGET_TAG}",
  "finished_at": ${NOW_TS},
  "reason": "${REASON}"
}
EOF
  chmod 0600 "${RESULT_FILE}.tmp" || true
  mv -f "${RESULT_FILE}.tmp" "$RESULT_FILE"
}

sleep 2
systemctl daemon-reload || true
if systemctl is-active --quiet nginx; then
  systemctl reload nginx || true
fi
systemctl restart nodectl-admin || true
for svc in nodectl-share nodectl-proxy-access; do
  if systemctl is-active --quiet "$svc"; then
    systemctl restart "$svc" || true
  fi
done

healthy=0
doctor_ok=0
has_doctor=0
if "$DEST" doctor --help >/dev/null 2>&1; then
  has_doctor=1
fi
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if systemctl is-active --quiet nodectl-admin; then
    if [ "$has_doctor" -eq 1 ]; then
      if "$DEST" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" doctor --profile post-update --json > "${STAGE_DIR}/doctor.json" 2>&1; then
        doctor_ok=1
        sleep 2
        if systemctl is-active --quiet nodectl-admin; then
          healthy=1
          break
        fi
      fi
    else
      sleep 3
      if systemctl is-active --quiet nodectl-admin; then
        healthy=1
        break
      fi
    fi
  fi
  sleep 1
done

if [ "$healthy" -ne 1 ]; then
  if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
    install -m 0755 "$BACKUP" "${DEST}.rollback"
    mv -f "${DEST}.rollback" "$DEST"
  fi
  if [ -n "$PREV_WEBUI" ] && [ -d "$PREV_WEBUI" ]; then
    ln -sfn "$PREV_WEBUI" "$WEBUI_CUR"
  fi
  if [ -f "${STAGE_DIR}/rollback-nodectl-admin.service" ]; then
    install -m 0644 "${STAGE_DIR}/rollback-nodectl-admin.service" "/etc/systemd/system/nodectl-admin.service.rollback"
    mv -f "/etc/systemd/system/nodectl-admin.service.rollback" "/etc/systemd/system/nodectl-admin.service"
  fi
  if [ -f "${STAGE_DIR}/rollback-console.conf" ]; then
    install -m 0644 "${STAGE_DIR}/rollback-console.conf" "/etc/nodectl-admin/shared.d/console.conf.rollback"
    mv -f "/etc/nodectl-admin/shared.d/console.conf.rollback" "/etc/nodectl-admin/shared.d/console.conf"
  fi
  systemctl daemon-reload || true
  systemctl restart nodectl-admin || true
  for svc in nodectl-share nodectl-proxy-access; do
    if systemctl is-active --quiet "$svc" || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
      systemctl restart "$svc" || true
    fi
  done
  if systemctl is-active --quiet nginx; then
    systemctl reload nginx || true
  fi
  write_result "rolled_back" "false" "true" "false" "post-update doctor or service health check failed; restored all 4 artifacts"
else
  if [ "$doctor_ok" -eq 1 ]; then
    write_result "succeeded" "true" "false" "true" "post-update doctor checks passed"
  else
    write_result "succeeded" "true" "false" "false" "service health check passed (target binary does not support doctor)"
  fi
fi

rm -f "$SWITCH_FILE"
rm -rf "$STAGE_DIR""#
}

pub fn validate_release_tag(tag: &str) -> Result<(u64, u64, u64), DomainError> {
    let Some(rest) = tag.strip_prefix('v') else {
        return Err(DomainError::validation(
            "release tag must start with `v` (e.g. v0.20.3)",
        ));
    };
    parse_semver(rest).ok_or_else(|| {
        DomainError::validation("release tag must be an exact stable semver (`vX.Y.Z`)")
    })
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_semver(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

pub fn parse_github_releases_json(raw: &[u8]) -> Result<Vec<ReleaseSummary>, DomainError> {
    let items: Vec<GithubReleaseApiItem> = serde_json::from_slice(raw).map_err(|e| {
        DomainError::new(ErrorCode::RuntimeFailed, "invalid GitHub releases JSON").with_source(e)
    })?;
    let mut out: Vec<((u64, u64, u64), ReleaseSummary)> = Vec::new();
    for item in items {
        if item.draft || item.prerelease {
            continue;
        }
        let Ok(ver) = validate_release_tag(&item.tag_name) else {
            continue;
        };
        let version = item.tag_name.trim_start_matches('v').to_owned();
        let url = item.html_url.filter(|u| !u.is_empty()).unwrap_or_else(|| {
            format!(
                "https://github.com/{REPOSITORY}/releases/tag/{}",
                item.tag_name
            )
        });
        let notes = item.body.and_then(|b| {
            let trimmed = b.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > MAX_RELEASE_NOTES_CHARS {
                Some(trimmed.chars().take(MAX_RELEASE_NOTES_CHARS).collect())
            } else {
                Some(trimmed.to_owned())
            }
        });
        out.push((
            ver,
            ReleaseSummary {
                tag: item.tag_name,
                version,
                published_at: item.published_at,
                notes,
                url,
            },
        ));
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0));
    Ok(out.into_iter().map(|(_, s)| s).collect())
}

pub fn parse_sha256sums_for_asset(sums: &str, asset_name: &str) -> Result<String, DomainError> {
    let mut matched = None;
    for line in sums.lines() {
        let mut cols = line.split_whitespace();
        let Some(hash) = cols.next() else { continue };
        let Some(name) = cols.next() else { continue };
        let clean_name = name.trim_start_matches("./");
        if clean_name == asset_name {
            if matched.is_some() {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "ambiguous duplicate asset entry in SHA256SUMS",
                ));
            }
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "invalid SHA-256 digest format in SHA256SUMS",
                ));
            }
            matched = Some(hash.to_ascii_lowercase());
        }
    }
    matched.ok_or_else(|| {
        DomainError::new(
            ErrorCode::PolicyViolation,
            format!("missing asset `{asset_name}` in verified SHA256SUMS"),
        )
    })
}

fn check_no_active_transactions(state_dir: &Path) -> Result<(), DomainError> {
    for marker in [
        "deployment.json",
        "transaction.json",
        "uninstall.json",
        "admin-input.json",
        "admin/shared-console.json",
    ] {
        if state_dir.join(marker).exists() {
            return Err(DomainError::new(
                ErrorCode::Busy,
                format!("interrupted lifecycle marker `{marker}` exists; recover before upgrading"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison_rejects_invalid_and_downgrades() {
        assert_eq!(parse_semver("0.20.3"), Some((0, 20, 3)));
        assert_eq!(parse_semver("v1.2.10"), Some((1, 2, 10)));
        assert_eq!(parse_semver("v1.2.3-rc1"), None);
        assert!(is_newer_semver("0.20.3", "0.20.4"));
        assert!(is_newer_semver("0.20.3", "0.21.0"));
        assert!(!is_newer_semver("0.20.3", "0.20.3"));
        assert!(!is_newer_semver("0.20.3", "0.20.2"));
    }

    #[test]
    fn parses_github_releases_filters_drafts_and_sorts_descending() {
        let json = br#"[
            {"tag_name":"v0.20.1","draft":false,"prerelease":false,"body":"old"},
            {"tag_name":"v0.21.0-beta.1","draft":false,"prerelease":true,"body":"pre"},
            {"tag_name":"v0.22.0","draft":true,"prerelease":false,"body":"draft"},
            {"tag_name":"v0.20.3","draft":false,"prerelease":false,"published_at":"2026-12-30T16:30:00Z","body":"latest notes"}
        ]"#;
        let parsed = parse_github_releases_json(json).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].tag, "v0.20.3");
        assert_eq!(parsed[0].notes.as_deref(), Some("latest notes"));
        assert_eq!(parsed[1].tag, "v0.20.1");
    }

    #[test]
    fn sha256sums_parser_enforces_exact_single_match() {
        let h = "a".repeat(64);
        let sums = format!("{h}  nodectl-v0.20.3-x86_64-unknown-linux-gnu.tar.gz\n");
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "nodectl-v0.20.3-x86_64-unknown-linux-gnu.tar.gz")
                .unwrap(),
            h
        );
        assert!(
            parse_sha256sums_for_asset(&sums, "nodectl-v0.20.3-aarch64-unknown-linux-gnu.tar.gz")
                .is_err()
        );
        let dup = format!("{sums}{sums}");
        assert!(
            parse_sha256sums_for_asset(&dup, "nodectl-v0.20.3-x86_64-unknown-linux-gnu.tar.gz")
                .is_err()
        );
    }

    #[test]
    fn transaction_marker_guard_blocks_upgrade_when_busy() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(check_no_active_transactions(tmp.path()).is_ok());
        fs::write(tmp.path().join("transaction.json"), b"{}").unwrap();
        let err = check_no_active_transactions(tmp.path()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
    }

    #[test]
    fn rollback_script_verifies_doctor_restores_four_artifacts_restarts_companions_and_writes_result()
     {
        let script = build_restart_rollback_script();
        assert!(script.contains("doctor --profile post-update --json"));
        assert!(script.contains("${DEST}.rollback"));
        assert!(script.contains("ln -sfn \"$PREV_WEBUI\" \"$WEBUI_CUR\""));
        assert!(script.contains("rollback-nodectl-admin.service"));
        assert!(script.contains("rollback-console.conf"));
        assert!(script.contains("nodectl-admin.service.rollback"));
        assert!(script.contains("console.conf.rollback"));
        // Verify companion units are restarted BOTH on upgrade AND on rollback.
        let companion_loops = script
            .matches("for svc in nodectl-share nodectl-proxy-access")
            .count();
        assert_eq!(companion_loops, 2);
        assert!(script.contains("write_result \"rolled_back\""));
        assert!(script.contains("write_result \"succeeded\""));
        // Verify downgrade-safe probe before invoking `doctor`, with `sleep 3` crash-loop fallback.
        assert!(script.contains("\"$DEST\" doctor --help >/dev/null 2>&1"));
        assert!(script.contains("sleep 3"));
    }

    #[test]
    fn snapshot_file_atomic_copies_regular_file_and_skips_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let dst_missing = tmp.path().join("out-missing");
        assert!(
            snapshot_file_atomic(&missing, &dst_missing)
                .unwrap()
                .is_none()
        );

        let src = tmp.path().join("console.conf");
        let dst = tmp.path().join("rollback-console.conf");
        fs::write(
            &src,
            b"add_header Content-Security-Policy \"default-src 'none'\";",
        )
        .unwrap();
        let saved = snapshot_file_atomic(&src, &dst).unwrap().unwrap();
        assert_eq!(saved, dst);
        assert_eq!(fs::read(&dst).unwrap(), fs::read(&src).unwrap());
    }
}
