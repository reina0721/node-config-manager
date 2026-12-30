use crate::exec::HostProcessRunner;
use nodectl_contracts::ports::{CommandSpec, HostProvisionerPort, ProcessRunner};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, private_dir},
    versions_lock,
};
use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    time::Duration,
};

/// Privileged Q1 host provisioner implementing `HostProvisionerPort`.
///
/// Centralizes port availability checks, self-signed bootstrap TLS certificate generation,
/// pinned Xray/Nginx verification & installation, pre-cutover config validation, and atomic
/// systemd unit writes cleanly below `domains/*`.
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
            let mut upd =
                CommandSpec::new("apt-get", ["update"]).with_timeout(Duration::from_secs(120));
            upd.env
                .push(("DEBIAN_FRONTEND".into(), "noninteractive".into()));
            let _ = self.runner.run(&upd);
            let mut inst = CommandSpec::new(
                "apt-get",
                ["install", "-y", "--no-install-recommends", "unzip"],
            )
            .with_timeout(Duration::from_secs(180));
            inst.env
                .push(("DEBIAN_FRONTEND".into(), "noninteractive".into()));
            self.runner.run(&inst)?;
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
        atomic_write(target_path, &xray_bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(target_path, fs::Permissions::from_mode(0o755))
                .map_err(|e| DomainError::io("chmod xray binary", e))?;
        }
        // Best-effort ensure locked geoip.dat & geosite.dat exist alongside Xray.
        let geo_dir = Path::new("/usr/local/share/xray");
        for (asset_key, filename) in [("geoip", "geoip.dat"), ("geosite", "geosite.dat")] {
            let dest = geo_dir.join(filename);
            if !dest.is_file()
                && let Ok(bytes) = crate::artifacts::fetch_locked_asset("geodata", asset_key)
            {
                let _ = fs::create_dir_all(geo_dir);
                let _ = atomic_write(&dest, &bytes);
            }
        }
        Ok(())
    }

    fn ensure_nginx_with_h3(&self, nginx_binary: &Path) -> Result<(), DomainError> {
        if self.nginx_supports_h3(nginx_binary) {
            return Ok(());
        }
        if cfg!(target_os = "linux") {
            let mut upd =
                CommandSpec::new("apt-get", ["update"]).with_timeout(Duration::from_secs(120));
            upd.env
                .push(("DEBIAN_FRONTEND".into(), "noninteractive".into()));
            let _ = self.runner.run(&upd);
            let mut inst = CommandSpec::new(
                "apt-get",
                ["install", "-y", "--no-install-recommends", "nginx"],
            )
            .with_timeout(Duration::from_secs(240));
            inst.env
                .push(("DEBIAN_FRONTEND".into(), "noninteractive".into()));
            self.runner.run(&inst)?;
            if self.nginx_supports_h3(nginx_binary) {
                return Ok(());
            }
        }
        Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "nginx with TLSv1.3, HTTP/2, and HTTP/3 (http_v3_module) is required; install official nginx package first",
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
        self.runner
            .run(&CommandSpec::new(bin, ["run", "-test", "-config", conf]))?;
        Ok(())
    }

    fn write_systemd_unit(&self, unit_name: &str, content: &str) -> Result<(), DomainError> {
        if unit_name.contains('/') || unit_name.contains("..") || !unit_name.ends_with(".service") {
            return Err(DomainError::validation("invalid systemd unit filename"));
        }
        let path = PathBuf::from("/etc/systemd/system").join(unit_name);
        atomic_write(&path, content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
                .map_err(|e| DomainError::io("chmod systemd unit", e))?;
        }
        Ok(())
    }
}
