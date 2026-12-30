use crate::{artifacts, exec::HostProcessRunner, static_pub, web_provision};
use base64::Engine;
use nodectl_contracts::{
    Config,
    ports::{CommandSpec, HostProvisionerPort, ProcessRunner},
};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir},
    versions_lock,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const NGINX_OFFICIAL_KEY_FINGERPRINT: &str = "573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62";

/// RAII Debian `policy-rc.d` guard suppressing automatic daemon startup during `apt-get install`.
///
/// Prevents `nginx.postinst` from starting a pre-cutover `/etc/systemd/system/nginx.service`
/// while bootstrap `nodectl-admin` still holds port 443. Only installs when `/usr/sbin/policy-rc.d`
/// does not already exist and unconditionally removes it on drop.
struct PolicyRcGuard {
    created: bool,
}

impl PolicyRcGuard {
    fn acquire() -> Self {
        #[cfg(target_os = "linux")]
        {
            let path = Path::new("/usr/sbin/policy-rc.d");
            if path.exists() {
                return Self { created: false };
            }
            if fs::write(path, b"#!/bin/sh\nexit 101\n").is_ok() {
                use std::os::unix::fs::PermissionsExt;
                // best-effort: mark temporary policy-rc.d executable for invoke-rc.d.
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
                return Self { created: true };
            }
        }
        Self { created: false }
    }
}

impl Drop for PolicyRcGuard {
    fn drop(&mut self) {
        if self.created {
            // best-effort: restore host policy-rc.d state after apt-get install finishes.
            let _ = fs::remove_file("/usr/sbin/policy-rc.d");
        }
    }
}

/// Privileged Q1 host provisioner implementing `HostProvisionerPort`.
///
/// Centralizes port availability checks, self-signed bootstrap & IP TLS certificate generation,
/// pinned Xray & official nginx.org (HTTP/3) installation, runtime user/directory preparation,
/// atomic host config file writes, pre-cutover config validation, systemd unit writes, and
/// detached port-443 cutover handoff cleanly below `domains/*`.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostProvisioner {
    runner: HostProcessRunner,
}

impl HostProvisioner {
    pub const fn new() -> Self {
        Self {
            runner: HostProcessRunner,
        }
    }

    fn arch_key() -> Result<&'static str, DomainError> {
        match std::env::consts::ARCH {
            "x86_64" => Ok("amd64"),
            "aarch64" => Ok("arm64"),
            _ => Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "unsupported CPU architecture",
            )),
        }
    }

    fn nginx_supports_h3(&self, nginx_binary: &Path) -> bool {
        let Some(bin) = nginx_binary.to_str() else {
            return false;
        };
        if !nginx_binary.is_file() {
            return false;
        }
        let Ok(out) = self.runner.run(&CommandSpec::new(bin, ["-V"])) else {
            return false;
        };
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        combined.contains("http_v2_module") && combined.contains("http_v3_module")
    }

    fn parse_os_release() -> Option<(String, String)> {
        let raw = fs::read_to_string("/etc/os-release").ok()?;
        parse_os_release_str(&raw)
    }

    fn ensure_apt_packages(&self, packages: &[&str]) -> Result<(), DomainError> {
        let mut upd =
            CommandSpec::new("apt-get", ["update"]).with_timeout(Duration::from_secs(120));
        upd.env
            .push(("DEBIAN_FRONTEND".into(), "noninteractive".into()));
        // best-effort: refresh apt index before installing dependencies.
        let _ = self.runner.run(&upd);

        let mut args = vec![
            "install",
            "-y",
            "--no-install-recommends",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ];
        args.extend_from_slice(packages);
        let mut inst = CommandSpec::new("apt-get", args).with_timeout(Duration::from_secs(240));
        inst.env
            .push(("DEBIAN_FRONTEND".into(), "noninteractive".into()));
        self.runner.run(&inst)?;
        Ok(())
    }

    fn configure_official_nginx_repo(&self) -> Result<(), DomainError> {
        let Some((os_id, codename)) = Self::parse_os_release() else {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                "cannot detect Debian/Ubuntu codename from /etc/os-release for official nginx.org repo",
            ));
        };
        if !matches!(os_id.as_str(), "debian" | "ubuntu") {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                format!(
                    "automatic official nginx.org repo requires debian or ubuntu (found `{os_id}`)"
                ),
            ));
        }

        if self
            .runner
            .run(&CommandSpec::new("gpg", ["--version"]))
            .is_err()
            || self
                .runner
                .run(&CommandSpec::new("curl", ["--version"]))
                .is_err()
        {
            self.ensure_apt_packages(&["ca-certificates", "curl", "gnupg"])?;
        }

        let tmp =
            tempfile::tempdir().map_err(|e| DomainError::io("create nginx key tempdir", e))?;
        let key_path = tmp.path().join("nginx_signing.key");
        let key_s = key_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 nginx key path"))?;

        let mut curl = CommandSpec::new(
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
                "60",
                "-o",
                key_s,
                "https://nginx.org/keys/nginx_signing.key",
            ],
        )
        .with_timeout(Duration::from_secs(70));
        curl.inherit_proxy_env = true;
        self.runner.run(&curl)?;

        let fp_out = self.runner.run(&CommandSpec::new(
            "gpg",
            ["--show-keys", "--with-colons", key_s],
        ))?;
        let fp_text = String::from_utf8_lossy(&fp_out.stdout);
        if !fp_text.contains(NGINX_OFFICIAL_KEY_FINGERPRINT) {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "official nginx.org signing key fingerprint mismatch",
            ));
        }

        let keyring_dir = Path::new("/usr/share/keyrings");
        fs::create_dir_all(keyring_dir)
            .map_err(|e| DomainError::io("create /usr/share/keyrings", e))?;
        let keyring_path = keyring_dir.join("nginx-archive-keyring.gpg");
        let keyring_s = keyring_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 keyring path"))?;
        self.runner.run(&CommandSpec::new(
            "gpg",
            ["--batch", "--yes", "--dearmor", "-o", keyring_s, key_s],
        ))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keyring_path, fs::Permissions::from_mode(0o644))
                .map_err(|e| DomainError::io("chmod nginx keyring", e))?;
        }

        let repo_line = format!(
            "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://nginx.org/packages/{os_id} {codename} nginx\n"
        );
        self.install_host_file(
            Path::new("/etc/apt/sources.list.d/nginx.list"),
            repo_line.as_bytes(),
            0o644,
        )?;
        let pin_pref =
            "Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n";
        self.install_host_file(
            Path::new("/etc/apt/preferences.d/99nginx"),
            pin_pref.as_bytes(),
            0o644,
        )?;
        Ok(())
    }

    fn ensure_xray_geodata(&self) {
        let geo_dir = Path::new("/usr/local/share/xray");
        for (asset_key, filename) in [("geoip", "geoip.dat"), ("geosite", "geosite.dat")] {
            let dest = geo_dir.join(filename);
            if !dest.is_file()
                && let Ok(bytes) = crate::artifacts::fetch_locked_asset("geodata", asset_key)
            {
                // best-effort: geodata assets are optional unless routing rules match geoip/geosite.
                let _ = self.install_host_file(&dest, &bytes, 0o644);
            }
        }
    }

    fn ensure_dir_mode(path: &Path, mode: u32) -> Result<(), DomainError> {
        fs::create_dir_all(path)
            .map_err(|e| DomainError::io(format!("create {}", path.display()), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|e| DomainError::io(format!("chmod {}", path.display()), e))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(())
    }

    fn ensure_go_toolchain(&self) -> Result<String, DomainError> {
        let ver_num = versions_lock().version("go")?;
        let version = format!("go{ver_num}");
        let parse_ver = |v: &str| -> Option<Vec<u32>> {
            v.strip_prefix("go")
                .unwrap_or(v)
                .split('.')
                .map(|p| p.parse::<u32>().ok())
                .collect()
        };
        let min_ver = parse_ver(&version)
            .ok_or_else(|| DomainError::new(ErrorCode::Internal, "invalid locked Go version"))?;
        for candidate in ["/usr/local/go/bin/go", "/usr/bin/go"] {
            if let Ok(out) = self
                .runner
                .run(&CommandSpec::new(candidate, ["version"]).with_allow_non_zero(true))
                && out.exit_code == 0
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if text
                    .split_whitespace()
                    .filter_map(parse_ver)
                    .any(|v| v >= min_ver)
                {
                    return Ok(candidate.to_owned());
                }
            }
        }
        let arch = Self::arch_key()?;
        let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create go tempdir", e))?;
        let meta_path = tmp.path().join("go-releases.json");
        let meta_s = meta_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 Go metadata path"))?;
        let mut meta_cmd = CommandSpec::new(
            "curl",
            [
                "--disable",
                "--proto",
                "=https",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "30",
                "-o",
                meta_s,
                "https://go.dev/dl/?mode=json&include=all",
            ],
        )
        .with_timeout(Duration::from_secs(40));
        meta_cmd.inherit_proxy_env = true;
        self.runner.run(&meta_cmd)?;
        let meta_bytes =
            fs::read(&meta_path).map_err(|e| DomainError::io("read go.dev metadata file", e))?;
        let releases: Vec<Value> = serde_json::from_slice(&meta_bytes).map_err(|e| {
            DomainError::new(ErrorCode::RuntimeFailed, "parse go.dev release metadata")
                .with_source(e)
        })?;
        let release = releases
            .iter()
            .find(|r| r["version"] == version)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::DependencyMissing,
                    format!("locked Go release {version} absent from official metadata"),
                )
            })?;
        let artifact = release["files"]
            .as_array()
            .and_then(|files| {
                files
                    .iter()
                    .find(|f| f["os"] == "linux" && f["arch"] == arch && f["kind"] == "archive")
            })
            .ok_or_else(|| {
                DomainError::new(ErrorCode::DependencyMissing, "locked Go archive missing")
            })?;
        let filename = artifact["filename"]
            .as_str()
            .ok_or_else(|| DomainError::new(ErrorCode::Internal, "Go archive filename missing"))?;
        let expected_sha = artifact["sha256"]
            .as_str()
            .ok_or_else(|| DomainError::new(ErrorCode::Internal, "Go archive sha256 missing"))?;
        if filename != format!("{version}.linux-{arch}.tar.gz") {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "unexpected Go archive filename",
            ));
        }

        let archive = tmp.path().join(filename);
        let archive_s = archive
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 Go archive path"))?;
        let mut dl = CommandSpec::new(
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
                "600",
                "-o",
                archive_s,
                &format!("https://go.dev/dl/{filename}"),
            ],
        )
        .with_timeout(Duration::from_secs(620));
        dl.inherit_proxy_env = true;
        self.runner.run(&dl)?;
        let bytes = fs::read(&archive).map_err(|e| DomainError::io("read Go archive", e))?;
        if digest_bytes(&bytes) != expected_sha {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "downloaded Go archive SHA-256 mismatch",
            ));
        }
        if Path::new("/usr/local/go").exists() {
            fs::remove_dir_all("/usr/local/go")
                .map_err(|e| DomainError::io("remove previous /usr/local/go", e))?;
        }
        self.runner.run(
            &CommandSpec::new("tar", ["-xzf", archive_s, "-C", "/usr/local"])
                .with_timeout(Duration::from_secs(120)),
        )?;
        Ok("/usr/local/go/bin/go".into())
    }

    fn ensure_usque_binary(&self, target_path: &Path) -> Result<(), DomainError> {
        if target_path.is_file() {
            return Ok(());
        }
        let lock = versions_lock();
        let arch = Self::arch_key()?;

        // Prefer official SHA-256-pinned prebuilt release archive (fast, zero compiler memory pressure).
        if let (Ok(url), Ok(expected_sha)) = (
            lock.string_field("usque", &format!("linux_{arch}_url")),
            lock.string_field("usque", &format!("linux_{arch}_archive_sha256")),
        ) {
            let tmp =
                tempfile::tempdir().map_err(|e| DomainError::io("create usque tempdir", e))?;
            let zip_path = tmp.path().join("usque.zip");
            let zip_s = zip_path
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 usque zip path"))?;
            let mut curl = CommandSpec::new(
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
                    "300",
                    "-o",
                    zip_s,
                    url,
                ],
            )
            .with_timeout(Duration::from_secs(320));
            curl.inherit_proxy_env = true;
            self.runner.run(&curl)?;

            let archive_bytes =
                fs::read(&zip_path).map_err(|e| DomainError::io("read usque zip", e))?;
            if digest_bytes(&archive_bytes) != expected_sha {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "downloaded usque archive SHA-256 mismatch",
                ));
            }
            if self.runner.run(&CommandSpec::new("unzip", ["-v"])).is_err() {
                self.ensure_apt_packages(&["unzip"])?;
            }
            let extract_dir = tmp.path().join("usque-extract");
            fs::create_dir_all(&extract_dir)
                .map_err(|e| DomainError::io("create usque extract dir", e))?;
            let extract_s = extract_dir
                .to_str()
                .ok_or_else(|| DomainError::validation("non-UTF-8 usque extract dir"))?;
            self.runner.run(&CommandSpec::new(
                "unzip",
                ["-q", "-o", zip_s, "usque", "-d", extract_s],
            ))?;
            let binary = fs::read(extract_dir.join("usque"))
                .map_err(|e| DomainError::io("read extracted usque binary", e))?;
            artifacts::validate_service_elf(&binary, &format!("linux_{arch}"))?;
            return self.install_host_file(target_path, &binary, 0o755);
        }

        if self
            .runner
            .run(&CommandSpec::new("git", ["--version"]).with_allow_non_zero(true))
            .map(|o| o.exit_code != 0)
            .unwrap_or(true)
        {
            self.ensure_apt_packages(&["git", "ca-certificates", "curl"])?;
        }
        let go_bin = self.ensure_go_toolchain()?;
        let repo = lock.string_field("usque", "repository")?;
        let git_ref = lock.string_field("usque", "ref")?;
        let commit = lock.string_field("usque", "source_commit")?;

        let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create usque tempdir", e))?;
        let src = tmp.path().join("usque-source");
        let src_s = src
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 usque source path"))?;
        let mut clone = CommandSpec::new(
            "git",
            ["clone", "--depth", "1", "--branch", git_ref, repo, src_s],
        )
        .with_timeout(Duration::from_secs(180));
        clone.inherit_proxy_env = true;
        self.runner.run(&clone)?;

        let head_out = self
            .runner
            .run(&CommandSpec::new("git", ["-C", src_s, "rev-parse", "HEAD"]))?;
        if String::from_utf8_lossy(&head_out.stdout).trim() != commit {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "locked usque source commit mismatch",
            ));
        }

        let mut verify = CommandSpec::new(&go_bin, ["-C", src_s, "mod", "verify"])
            .with_timeout(Duration::from_secs(120));
        verify.env.push(("GOTOOLCHAIN".into(), "local".into()));
        verify.env.push(("HOME".into(), "/root".into()));
        verify.inherit_proxy_env = true;
        self.runner.run(&verify)?;

        let built = tmp.path().join("usque");
        let built_s = built
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 usque build path"))?;
        let mut build = CommandSpec::new(
            &go_bin,
            [
                "-C",
                src_s,
                "build",
                "-trimpath",
                "-ldflags=-s -w",
                "-o",
                built_s,
                ".",
            ],
        )
        .with_timeout(Duration::from_secs(300));
        build.env.push(("CGO_ENABLED".into(), "0".into()));
        build.env.push(("GOTOOLCHAIN".into(), "local".into()));
        build.env.push(("GOMAXPROCS".into(), "2".into()));
        build.env.push(("HOME".into(), "/root".into()));
        build.inherit_proxy_env = true;
        self.runner.run(&build)?;

        let binary = fs::read(&built).map_err(|e| DomainError::io("read built usque binary", e))?;
        let arch = Self::arch_key()?;
        artifacts::validate_service_elf(&binary, &format!("linux_{arch}"))?;
        self.install_host_file(target_path, &binary, 0o755)
    }

    fn verify_distinct_cn_credentials(config: &Config) -> Result<(), DomainError> {
        let Some(cn) = config.cn_warp.as_ref().filter(|c| c.enabled) else {
            return Ok(());
        };
        let read_cred = |p: &Path| -> Result<Value, DomainError> {
            check_private(p, false)?;
            let raw = fs::read(p).map_err(|e| DomainError::io("read WARP credential", e))?;
            serde_json::from_slice(&raw)
                .map_err(|e| DomainError::validation("invalid WARP credential JSON").with_source(e))
        };
        let decode_key = |v: &Value| -> Result<Vec<u8>, DomainError> {
            let enc = v["private_key"]
                .as_str()
                .ok_or_else(|| DomainError::validation("WARP private_key missing"))?;
            let clean = enc.replace(['\r', '\n'], "");
            let key = base64::engine::general_purpose::STANDARD
                .decode(clean)
                .map_err(|_| DomainError::validation("invalid WARP private_key encoding"))?;
            if key.is_empty() {
                return Err(DomainError::validation("empty WARP private_key"));
            }
            Ok(key)
        };
        let cn_val = read_cred(Path::new(&cn.config_file))?;
        let cn_key = decode_key(&cn_val)?;
        if cn_val["id"].as_str().is_none_or(str::is_empty)
            || cn_val["access_token"].as_str().is_none_or(str::is_empty)
        {
            return Err(DomainError::validation(
                "CN WARP device identity is incomplete",
            ));
        }
        let primary_path = Path::new(&config.warp.config_file);
        if primary_path.is_file() {
            let orig = read_cred(primary_path)?;
            if orig["private_key"].is_string() {
                let orig_key = decode_key(&orig)?;
                if orig_key == cn_key
                    || orig["id"] == cn_val["id"]
                    || orig["access_token"] == cn_val["access_token"]
                {
                    return Err(DomainError::new(
                        ErrorCode::PolicyViolation,
                        "CN WARP must use separately registered credentials distinct from primary WARP",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn parse_os_release_str(raw: &str) -> Option<(String, String)> {
    let mut id = None;
    let mut codename = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ID=") {
            id = Some(v.trim_matches('"').trim_matches('\'').to_ascii_lowercase());
        } else if let Some(v) = trimmed.strip_prefix("VERSION_CODENAME=") {
            codename = Some(v.trim_matches('"').trim_matches('\'').to_ascii_lowercase());
        }
    }
    Some((id?, codename?))
}

impl HostProvisionerPort for HostProvisioner {
    fn is_port_available(&self, port: u16) -> bool {
        TcpListener::bind(("0.0.0.0", port)).is_ok()
    }

    fn ensure_bootstrap_tls_cert(
        &self,
        state_dir: &Path,
        san_ip: Option<&str>,
    ) -> Result<(PathBuf, PathBuf), DomainError> {
        let admin_dir = state_dir.join("admin");
        private_dir(&admin_dir)?;
        let cert_path = admin_dir.join("bootstrap.crt");
        let key_path = admin_dir.join("bootstrap.key");
        if cert_path.is_file() && key_path.is_file() {
            return Ok((cert_path, key_path));
        }
        let cert_s = cert_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 bootstrap cert path"))?;
        let key_s = key_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 bootstrap key path"))?;
        let cn = san_ip.unwrap_or("127.0.0.1");
        let san = format!("subjectAltName=IP:{cn},IP:127.0.0.1,DNS:localhost");
        self.runner.run(&CommandSpec::new(
            "openssl",
            [
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "30",
                "-subj",
                &format!("/CN={cn}"),
                "-addext",
                &san,
                "-keyout",
                key_s,
                "-out",
                cert_s,
            ],
        ))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| DomainError::io("chmod bootstrap key", e))?;
            fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644))
                .map_err(|e| DomainError::io("chmod bootstrap cert", e))?;
        }
        Ok((cert_path, key_path))
    }

    fn ensure_xray_binary(&self, target_path: &Path) -> Result<(), DomainError> {
        let expected_ver = versions_lock().version("xray")?;
        if target_path.is_file()
            && let Some(bin) = target_path.to_str()
            && let Ok(out) = self.runner.run(&CommandSpec::new(bin, ["version"]))
            && String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .any(|tok| tok == expected_ver)
        {
            if cfg!(target_os = "linux") {
                self.ensure_xray_geodata();
            }
            return Ok(());
        }
        if !cfg!(target_os = "linux") {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                format!("locked Xray {expected_ver} installation requires Linux"),
            ));
        }

        let arch = Self::arch_key()?;
        let url = versions_lock().string_field("xray", &format!("linux_{arch}_url"))?;
        let expected_sha =
            versions_lock().string_field("xray", &format!("linux_{arch}_archive_sha256"))?;
        let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create xray tempdir", e))?;
        let zip_path = tmp.path().join("xray.zip");
        let zip_s = zip_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 tempdir path"))?;
        let mut curl = CommandSpec::new(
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
                "600",
                "-o",
                zip_s,
                url,
            ],
        )
        .with_timeout(Duration::from_secs(610));
        curl.inherit_proxy_env = true;
        self.runner.run(&curl)?;

        let archive_bytes = fs::read(&zip_path).map_err(|e| DomainError::io("read xray zip", e))?;
        if digest_bytes(&archive_bytes) != expected_sha {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "downloaded Xray archive SHA-256 mismatch",
            ));
        }

        if self.runner.run(&CommandSpec::new("unzip", ["-v"])).is_err() {
            self.ensure_apt_packages(&["unzip"])?;
        }

        let extract_dir = tmp.path().join("xray-extract");
        fs::create_dir_all(&extract_dir)
            .map_err(|e| DomainError::io("create xray extract dir", e))?;
        let extract_s = extract_dir
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 extract dir"))?;
        self.runner.run(&CommandSpec::new(
            "unzip",
            ["-q", "-o", zip_s, "xray", "-d", extract_s],
        ))?;
        let xray_bytes = fs::read(extract_dir.join("xray"))
            .map_err(|e| DomainError::io("read extracted xray binary", e))?;
        crate::artifacts::validate_service_elf(&xray_bytes, &format!("linux_{arch}"))?;
        self.install_host_file(target_path, &xray_bytes, 0o755)?;
        self.ensure_xray_geodata();
        Ok(())
    }

    fn ensure_nginx_with_h3(&self, nginx_binary: &Path) -> Result<(), DomainError> {
        if self.nginx_supports_h3(nginx_binary) {
            return Ok(());
        }
        if cfg!(target_os = "linux") {
            self.configure_official_nginx_repo()?;
            let _policy_guard = PolicyRcGuard::acquire();
            self.ensure_apt_packages(&["nginx"])?;
            drop(_policy_guard);
            if self.nginx_supports_h3(nginx_binary) {
                return Ok(());
            }
        }
        Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "nginx with TLSv1.3, HTTP/2, and HTTP/3 (http_v3_module) is required; official nginx.org package installation did not yield http_v3_module",
        ))
    }

    fn test_nginx_config(&self, nginx_binary: &Path, conf_path: &Path) -> Result<(), DomainError> {
        let bin = nginx_binary
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 nginx path"))?;
        let conf = conf_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 nginx conf path"))?;
        self.runner
            .run(&CommandSpec::new(bin, ["-t", "-c", conf]))?;
        Ok(())
    }

    fn test_xray_config(&self, xray_binary: &Path, conf_path: &Path) -> Result<(), DomainError> {
        let bin = xray_binary
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 xray path"))?;
        let conf = conf_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 xray conf path"))?;
        let cn_assets = Path::new("/var/lib/nodectl-cn-assets/current");
        let asset_dir =
            if cn_assets.join("geoip.dat").is_file() && cn_assets.join("geosite.dat").is_file() {
                "/var/lib/nodectl-cn-assets/current"
            } else {
                "/usr/local/share/xray"
            };
        let mut spec = CommandSpec::new(bin, ["run", "-test", "-config", conf]);
        spec.env
            .push(("XRAY_LOCATION_ASSET".into(), asset_dir.into()));
        self.runner.run(&spec)?;
        Ok(())
    }

    fn write_systemd_unit(&self, unit_name: &str, content: &str) -> Result<(), DomainError> {
        if unit_name.contains('/') || unit_name.contains("..") || !unit_name.ends_with(".service") {
            return Err(DomainError::validation("invalid systemd unit filename"));
        }
        let path = PathBuf::from("/etc/systemd/system").join(unit_name);
        self.install_host_file(&path, content.as_bytes(), 0o644)
    }

    fn remove_systemd_unit(&self, unit_name: &str) -> Result<(), DomainError> {
        if unit_name.contains('/') || unit_name.contains("..") || !unit_name.ends_with(".service") {
            return Err(DomainError::validation("invalid systemd unit filename"));
        }
        let path = PathBuf::from("/etc/systemd/system").join(unit_name);
        self.remove_host_file(&path)
    }

    fn read_host_file(&self, path: &Path) -> Option<Vec<u8>> {
        fs::read(path).ok()
    }

    fn remove_host_file(&self, path: &Path) -> Result<(), DomainError> {
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| DomainError::io(format!("remove {}", path.display()), e))?;
        }
        Ok(())
    }

    fn ensure_runtime_prerequisites(&self, config: &Config) -> Result<(), DomainError> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        let xray_user = config.runtime.xray_user.trim();
        let nginx_user = config.runtime.nginx_user.trim();

        if self
            .runner
            .run(&CommandSpec::new("id", [xray_user]).with_allow_non_zero(true))
            .map(|o| o.exit_code != 0)
            .unwrap_or(true)
        {
            self.runner.run(&CommandSpec::new(
                "useradd",
                [
                    "--system",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    xray_user,
                ],
            ))?;
        }

        if self
            .runner
            .run(&CommandSpec::new("getent", ["group", nginx_user]).with_allow_non_zero(true))
            .map(|o| o.exit_code != 0)
            .unwrap_or(true)
        {
            self.runner
                .run(&CommandSpec::new("groupadd", ["--system", nginx_user]))?;
        }
        if self
            .runner
            .run(&CommandSpec::new("id", [nginx_user]).with_allow_non_zero(true))
            .map(|o| o.exit_code != 0)
            .unwrap_or(true)
        {
            // best-effort: create nginx system user if absent on minimal Linux images.
            let _ = self.runner.run(
                &CommandSpec::new(
                    "useradd",
                    [
                        "--system",
                        "--no-create-home",
                        "--gid",
                        nginx_user,
                        "--shell",
                        "/usr/sbin/nologin",
                        nginx_user,
                    ],
                )
                .with_allow_non_zero(true),
            );
        }

        Self::ensure_dir_mode(Path::new("/etc/nginx"), 0o755)?;
        Self::ensure_dir_mode(Path::new("/etc/xray"), 0o750)?;
        Self::ensure_dir_mode(Path::new("/etc/nodectl-admin/shared.d"), 0o755)?;
        Self::ensure_dir_mode(Path::new("/usr/local/share/xray"), 0o755)?;
        Self::ensure_dir_mode(Path::new("/usr/local/share/nodectl-admin"), 0o755)?;
        Self::ensure_dir_mode(Path::new("/var/www/acme"), 0o755)?;

        private_dir(Path::new(&config.tls.domain_cert_dir))?;
        private_dir(Path::new(&config.tls.ip_cert_dir))?;

        let web_root = Path::new(&config.website.root);
        Self::ensure_dir_mode(web_root, 0o755)?;
        let index_html = web_root.join("index.html");
        if !index_html.is_file() {
            self.install_host_file(
                &index_html,
                b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><h1>Welcome</h1></body></html>\n",
                0o644,
            )?;
        }

        let log_root = Path::new(&config.runtime.log_root);
        let xray_log = log_root.join("xray");
        let nginx_log = log_root.join("nginx");
        Self::ensure_dir_mode(&xray_log, 0o750)?;
        Self::ensure_dir_mode(&nginx_log, 0o755)?;

        let xray_owner = format!("{xray_user}:{nginx_user}");
        self.runner.run(&CommandSpec::new(
            "chown",
            ["-R", &xray_owner, &xray_log.display().to_string()],
        ))?;
        let nginx_owner = format!("{nginx_user}:{nginx_user}");
        // best-effort: nginx master opens error_log as root, workers write temp/cache as nginx_user.
        let _ = self.runner.run(
            &CommandSpec::new(
                "chown",
                ["-R", &nginx_owner, &nginx_log.display().to_string()],
            )
            .with_allow_non_zero(true),
        );
        let nginx_cache = Path::new("/var/cache/nginx");
        if nginx_cache.is_dir() {
            // best-effort: nginx.org package creates /var/cache/nginx owned by `nginx`; align with nginx_user.
            // best-effort: create nginx system user if absent on minimal Linux images.
            let _ = self.runner.run(
                &CommandSpec::new("chown", ["-R", &nginx_owner, "/var/cache/nginx"])
                    .with_allow_non_zero(true),
            );
        }
        Ok(())
    }

    fn ensure_ip_tls_cert(&self, config: &Config) -> Result<(), DomainError> {
        let ip_dir = Path::new(&config.tls.ip_cert_dir);
        let cert_path = ip_dir.join("fullchain.pem");
        let key_path = ip_dir.join("privkey.pem");
        if cert_path.is_file() && key_path.is_file() {
            return Ok(());
        }
        private_dir(ip_dir)?;
        let cert_s = cert_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 IP cert path"))?;
        let key_s = key_path
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 IP key path"))?;

        let cn = if config.node.ipv4.trim().is_empty() {
            "127.0.0.1"
        } else {
            config.node.ipv4.trim()
        };
        let mut sans = vec![format!("IP:{cn}"), "IP:127.0.0.1".to_owned()];
        let v6 = config.node.ipv6.trim();
        if !v6.is_empty() {
            sans.push(format!("IP:{v6}"));
        }
        let san_ext = format!("subjectAltName={}", sans.join(","));
        self.runner.run(&CommandSpec::new(
            "openssl",
            [
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "365",
                "-subj",
                &format!("/CN={cn}"),
                "-addext",
                &san_ext,
                "-keyout",
                key_s,
                "-out",
                cert_s,
            ],
        ))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| DomainError::io("chmod IP key", e))?;
            fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644))
                .map_err(|e| DomainError::io("chmod IP cert", e))?;
        }
        Ok(())
    }

    fn install_host_file(&self, path: &Path, content: &[u8], mode: u32) -> Result<(), DomainError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| DomainError::io(format!("create {}", parent.display()), e))?;
        }
        atomic_write(path, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|e| DomainError::io(format!("chmod {}", path.display()), e))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(())
    }

    fn schedule_port_cutover(
        &self,
        backup_unit_content: &str,
        new_admin_unit: &str,
    ) -> Result<(), DomainError> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        let backup_path = Path::new("/etc/systemd/system/nodectl-admin.service.pre-cutover.bak");
        self.install_host_file(backup_path, backup_unit_content.as_bytes(), 0o644)?;
        self.write_systemd_unit("nodectl-admin.service", new_admin_unit)?;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let unit_name = format!("nodectl-cutover-{stamp}");
        let script = r#"sleep 3
systemctl daemon-reload
systemctl restart nodectl-admin
systemctl reset-failed nginx >/dev/null 2>&1 || true
systemctl enable nginx >/dev/null 2>&1 || true
if ! systemctl restart nginx; then
  cp -f /etc/systemd/system/nodectl-admin.service.pre-cutover.bak /etc/systemd/system/nodectl-admin.service
  systemctl daemon-reload
  systemctl restart nodectl-admin || true
  exit 1
fi
rm -f /etc/systemd/system/nodectl-admin.service.pre-cutover.bak"#;

        self.runner.run(&CommandSpec::new(
            "systemd-run",
            [
                "--unit",
                &unit_name,
                "--description",
                "nodectl bootstrap-to-nginx port cutover",
                "--no-block",
                "/bin/sh",
                "-c",
                script,
            ],
        ))?;
        Ok(())
    }

    fn provision_web_services(
        &self,
        config: &Config,
        release_dir: &Path,
        release_id: &str,
    ) -> Result<(), DomainError> {
        web_provision::provision_web_services(&self.runner, config, release_dir, release_id)
    }

    fn initialize_web_services_post_start(&self, config: &Config) -> Result<(), DomainError> {
        web_provision::initialize_web_services_post_start(&self.runner, config)
    }

    fn provision_warp_and_cn(&self, config: &Config) -> Result<(), DomainError> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        if !config.warp.enabled && !config.routes_cn() {
            return Ok(());
        }
        if !Path::new("/dev/net/tun").exists() {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                "WARP / CN WARP requires /dev/net/tun device on the host",
            ));
        }
        if config.routes_cn() {
            let uname = self.runner.run(&CommandSpec::new("uname", ["-r"]))?;
            let rel = String::from_utf8_lossy(&uname.stdout);
            let parts: Vec<u32> = rel
                .trim()
                .split('.')
                .take(2)
                .filter_map(|p| p.parse::<u32>().ok())
                .collect();
            if parts.len() < 2 || (parts[0], parts[1]) < (5, 17) {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "CN WARP with minimal CAP_NET_RAW requires Linux kernel 5.17 or later",
                ));
            }
        }

        let usque_path = Path::new(&config.runtime.usque_binary);
        self.ensure_usque_binary(usque_path)?;

        let mut targets = Vec::new();
        if config.warp.enabled {
            targets.push(config.warp.config_file.as_str());
        }
        if let Some(cn) = config.cn_warp.as_ref().filter(|c| c.enabled) {
            targets.push(cn.config_file.as_str());
        }

        for cfg_path_str in targets {
            let cfg_path = Path::new(cfg_path_str);
            if cfg_path.is_file() {
                check_private(cfg_path, false)?;
                continue;
            }
            if let Some(parent) = cfg_path.parent() {
                private_dir(parent)?;
            }
            let mut reg = CommandSpec::new(
                &config.runtime.usque_binary,
                ["-c", cfg_path_str, "register", "--accept-tos"],
            )
            .with_timeout(Duration::from_secs(60));
            reg.inherit_proxy_env = true;
            self.runner.run(&reg)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(cfg_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| DomainError::io("chmod WARP credential", e))?;
            }
            check_private(cfg_path, false)?;
        }

        Self::verify_distinct_cn_credentials(config)?;
        Ok(())
    }

    fn provision_cn_geodata(
        &self,
        config: &Config,
        _release_dir: &Path,
    ) -> Result<(), DomainError> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        let Some(cn) = config.cn_warp.as_ref().filter(|c| c.enabled) else {
            return Ok(());
        };
        let lock = versions_lock();
        let geodata_dir = Path::new(&cn.geodata_dir);
        private_dir(geodata_dir)?;

        let mut bundle = BTreeMap::new();
        let mut digest_material = String::new();
        for (asset_key, filename) in [("geoip", "geoip.dat"), ("geosite", "geosite.dat")] {
            let expected = lock.string_field("geodata", &format!("{asset_key}_sha256"))?;
            let target = geodata_dir.join(filename);
            let bytes = if target.is_file() {
                let existing = fs::read(&target)
                    .map_err(|e| DomainError::io(format!("read {filename}"), e))?;
                if digest_bytes(&existing) == expected {
                    existing
                } else {
                    let fetched = artifacts::fetch_locked_asset("geodata", asset_key)?;
                    atomic_write(&target, &fetched)?;
                    fetched
                }
            } else {
                let fetched = artifacts::fetch_locked_asset("geodata", asset_key)?;
                atomic_write(&target, &fetched)?;
                fetched
            };
            digest_material.push_str(expected);
            bundle.insert(filename.to_owned(), bytes.clone());

            let shared_xray = Path::new("/usr/local/share/xray").join(filename);
            if !shared_xray.is_file() {
                // best-effort: keep default xray asset directory populated alongside CN assets.
                let _ = self.install_host_file(&shared_xray, &bytes, 0o644);
            }
        }

        let rel_id = digest_bytes(digest_material.as_bytes())[..32].to_owned();
        let cn_assets_root = Path::new("/var/lib/nodectl-cn-assets");
        Self::ensure_dir_mode(cn_assets_root, 0o755)?;
        static_pub::publish_nonsecret_assets(
            &cn_assets_root.join("releases"),
            &rel_id,
            &cn_assets_root.join("current"),
            &bundle,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_debian_and_ubuntu_os_release() {
        let deb = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_CODENAME=bookworm\n";
        assert_eq!(
            parse_os_release_str(deb),
            Some(("debian".into(), "bookworm".into()))
        );
        let ubu = "ID=\"ubuntu\"\nVERSION_CODENAME=\"noble\"\n";
        assert_eq!(
            parse_os_release_str(ubu),
            Some(("ubuntu".into(), "noble".into()))
        );
    }
}
