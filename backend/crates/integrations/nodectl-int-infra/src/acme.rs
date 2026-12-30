use crate::cloudflare::{CloudflareClient, DnsRecordSpec};
use nodectl_contracts::{
    api_dto::{DnsPreflightCheck, DnsVerifyResponse, TlsCertInfo},
    lifecycle::JobStepStatus,
    ports::{CommandOutput, CommandSpec, DnsTlsProvisionPort, ProcessRunner, StepObserver},
};
use nodectl_kernel::{DomainError, ErrorCode, digest_bytes, fs_atomic::private_dir, versions_lock};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

fn truncate_chars(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in input.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn summarize_command_failure(out: &CommandOutput, secret: Option<&str>) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let redacted = match secret.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tok) => combined.replace(tok, "[REDACTED]"),
        None => combined,
    };
    let tail: Vec<&str> = redacted
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let joined = tail.join(" | ");
    if joined.is_empty() {
        format!("exit code {}", out.exit_code)
    } else {
        truncate_chars(&joined, 260)
    }
}

/// Verifies an installed X.509 PEM certificate chain and minimum 24h validity using OpenSSL.
pub fn verify_certificate_chain(
    runner: &dyn ProcessRunner,
    cert_dir: &Path,
) -> Result<String, DomainError> {
    let fullchain = cert_dir.join("fullchain.pem");
    let fullchain_s = fullchain
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 certificate path"))?;
    let out = runner.run(&CommandSpec::new(
        "openssl",
        [
            "x509",
            "-in",
            fullchain_s,
            "-noout",
            "-dates",
            "-ext",
            "subjectAltName",
            "-issuer",
        ],
    ))?;
    runner.run(&CommandSpec::new(
        "openssl",
        ["x509", "-in", fullchain_s, "-noout", "-checkend", "86400"],
    ))?;
    String::from_utf8(out.stdout)
        .map_err(|_| DomainError::new(ErrorCode::RuntimeFailed, "non-UTF-8 openssl output"))
}

/// Parses installed `fullchain.pem` metadata (Subject, Issuer, SANs, validity dates) via OpenSSL.
pub fn inspect_certificate_file(
    runner: &dyn ProcessRunner,
    cert_dir: &Path,
) -> Option<TlsCertInfo> {
    let fullchain = cert_dir.join("fullchain.pem");
    if !fullchain.is_file() {
        return None;
    }
    let fullchain_s = fullchain.to_str()?;
    let out = runner
        .run(
            &CommandSpec::new(
                "openssl",
                [
                    "x509",
                    "-in",
                    fullchain_s,
                    "-noout",
                    "-subject",
                    "-issuer",
                    "-dates",
                    "-ext",
                    "subjectAltName",
                ],
            )
            .with_allow_non_zero(true),
        )
        .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut subject = String::new();
    let mut issuer = String::new();
    let mut not_before = String::new();
    let mut not_after = String::new();
    let mut sans = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("subject=") {
            subject = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("issuer=") {
            issuer = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("notBefore=") {
            not_before = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("notAfter=") {
            not_after = rest.trim().to_owned();
        } else if trimmed.contains("DNS:") || trimmed.contains("IP Address:") {
            for item in trimmed.split(',') {
                let s = item.trim();
                if let Some(dns) = s.strip_prefix("DNS:") {
                    sans.push(dns.trim().to_owned());
                } else if let Some(ip) = s.strip_prefix("IP Address:") {
                    sans.push(ip.trim().to_owned());
                }
            }
        }
    }
    Some(TlsCertInfo {
        subject,
        issuer,
        not_before,
        not_after,
        days_remaining: None,
        sans,
    })
}

/// Deterministic, SHA-256 verified `acme.sh` installation inside `acme_home` (under `state_dir/acme`),
/// bypassing `get.acme.sh`, `git`, `cron`, and `/root` (fully compatible with `ProtectSystem=strict`).
fn ensure_acme_sh(
    runner: &dyn ProcessRunner,
    acme_home: &Path,
    email: Option<&str>,
) -> Result<PathBuf, DomainError> {
    let acme_bin = acme_home.join("acme.sh");
    let clean_email = email.map(str::trim).filter(|s| !s.is_empty());
    if acme_bin.is_file() {
        if let (Some(em), Some(bin_s), Some(home_s)) =
            (clean_email, acme_bin.to_str(), acme_home.to_str())
        {
            let mut upd = CommandSpec::new(
                bin_s,
                [
                    "--home",
                    home_s,
                    "--update-account",
                    "--accountemail",
                    em,
                    "--server",
                    "letsencrypt",
                ],
            )
            .with_timeout(Duration::from_secs(30))
            .with_allow_non_zero(true);
            upd.env.push(("HOME".into(), home_s.into()));
            upd.inherit_proxy_env = true;
            // best-effort: align ACME contact email when operator updates it later.
            let _ = runner.run(&upd);
        }
        return Ok(acme_bin);
    }
    if !cfg!(target_os = "linux") {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "acme.sh certificate provisioning requires Linux",
        ));
    }

    let lock = versions_lock();
    let version = lock.version("acme").unwrap_or("3.1.8");
    let archive_url = lock.string_field("acme", "archive_url")?;
    let expected_sha = lock.string_field("acme", "archive_sha256")?;

    private_dir(acme_home)?;
    let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create acme tempdir", e))?;
    let tarball = tmp.path().join("acme.tar.gz");
    let tarball_s = tarball
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme tarball path"))?;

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
            "180",
            "-o",
            tarball_s,
            archive_url,
        ],
    )
    .with_timeout(Duration::from_secs(190))
    .with_allow_non_zero(true);
    curl.inherit_proxy_env = true;
    let curl_out = runner.run(&curl)?;
    if curl_out.exit_code != 0 {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "download acme.sh {version} failed (curl exit {}): {}",
                curl_out.exit_code,
                summarize_command_failure(&curl_out, None)
            ),
        ));
    }

    let bytes = fs::read(&tarball).map_err(|e| DomainError::io("read acme tarball", e))?;
    if digest_bytes(&bytes) != expected_sha {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("acme.sh {version} tarball SHA-256 mismatch"),
        ));
    }

    let extract_dir = tmp.path().join("src");
    fs::create_dir_all(&extract_dir).map_err(|e| DomainError::io("create acme extract dir", e))?;
    let extract_s = extract_dir
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme extract dir"))?;
    let tar_out = runner.run(
        &CommandSpec::new("tar", ["-xzf", tarball_s, "-C", extract_s]).with_allow_non_zero(true),
    )?;
    if tar_out.exit_code != 0 {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "extract acme.sh {version} failed: {}",
                summarize_command_failure(&tar_out, None)
            ),
        ));
    }

    let extracted_root = extract_dir.join(format!("acme.sh-{version}"));
    let installer = extracted_root.join("acme.sh");
    let installer_s = installer
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme installer path"))?;
    let acme_home_s = acme_home
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme home path"))?;
    let mut install_args: Vec<&str> = vec![
        installer_s,
        "--install",
        "--nocron",
        "--noprofile",
        "--home",
        acme_home_s,
    ];
    if let Some(em) = clean_email {
        install_args.push("--accountemail");
        install_args.push(em);
    }

    let mut install_cmd = CommandSpec::new("sh", install_args)
        .with_timeout(Duration::from_secs(90))
        .with_allow_non_zero(true);
    install_cmd.cwd = Some(extracted_root);
    install_cmd.env.push(("HOME".into(), acme_home_s.into()));
    install_cmd.inherit_proxy_env = true;
    let inst_out = runner.run(&install_cmd)?;
    if inst_out.exit_code != 0 || !acme_bin.is_file() {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "acme.sh {version} install into {acme_home_s} failed (exit {}): {}",
                inst_out.exit_code,
                summarize_command_failure(&inst_out, None)
            ),
        ));
    }
    Ok(acme_bin)
}

/// Concrete `DnsTlsProvisionPort` combining `CloudflareClient` DNS upsert + pinned `acme.sh` TLS issuance.
pub struct InfraDnsTlsProvisioner {
    runner: Arc<dyn ProcessRunner>,
    acme_home: PathBuf,
}

impl InfraDnsTlsProvisioner {
    pub fn new(runner: Arc<dyn ProcessRunner>, acme_home: PathBuf) -> Self {
        Self { runner, acme_home }
    }

    fn probe_tool(&self, name: &str, args: &[&str]) -> DnsPreflightCheck {
        match self
            .runner
            .run(&CommandSpec::new(name, args.iter().copied()).with_allow_non_zero(true))
        {
            Ok(out) if out.exit_code == 0 => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let first_line = stdout
                    .lines()
                    .next()
                    .or_else(|| stderr.lines().next())
                    .map(|s| truncate_chars(s.trim(), 80));
                DnsPreflightCheck {
                    name: name.to_owned(),
                    ok: true,
                    detail: first_line,
                }
            }
            Ok(out) => DnsPreflightCheck {
                name: name.to_owned(),
                ok: false,
                detail: Some(format!("exit {}", out.exit_code)),
            },
            Err(err) => DnsPreflightCheck {
                name: name.to_owned(),
                ok: false,
                detail: Some(err.detail),
            },
        }
    }
    fn probe_nginx_h3(&self) -> DnsPreflightCheck {
        let bin = if Path::new("/usr/sbin/nginx").is_file() {
            "/usr/sbin/nginx"
        } else {
            "nginx"
        };
        match self
            .runner
            .run(&CommandSpec::new(bin, ["-V"]).with_allow_non_zero(true))
        {
            Ok(out) if out.exit_code == 0 => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if combined.contains("http_v2_module") && combined.contains("http_v3_module") {
                    DnsPreflightCheck {
                        name: "nginx".into(),
                        ok: true,
                        detail: Some("HTTP/2 + HTTP/3 ready".into()),
                    }
                } else {
                    DnsPreflightCheck {
                        name: "nginx".into(),
                        ok: false,
                        detail: Some("missing http_v3_module (auto-upgrade via nginx.org)".into()),
                    }
                }
            }
            _ => DnsPreflightCheck {
                name: "nginx".into(),
                ok: false,
                detail: Some("auto-install official nginx.org (HTTP/3)".into()),
            },
        }
    }

    fn probe_xray(&self) -> DnsPreflightCheck {
        let xray_bin = Path::new("/usr/local/bin/xray");
        if xray_bin.is_file()
            && let Ok(out) = self.runner.run(
                &CommandSpec::new("/usr/local/bin/xray", ["version"]).with_allow_non_zero(true),
            )
            && out.exit_code == 0
        {
            let first_line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(|s| truncate_chars(s.trim(), 80));
            return DnsPreflightCheck {
                name: "xray".into(),
                ok: true,
                detail: first_line,
            };
        }
        DnsPreflightCheck {
            name: "xray".into(),
            ok: false,
            detail: Some(format!(
                "auto-install locked xray {}",
                versions_lock().version("xray").unwrap_or("pinned")
            )),
        }
    }
}

impl DnsTlsProvisionPort for InfraDnsTlsProvisioner {
    fn verify_cloudflare_token(
        &self,
        cloudflare_token: &str,
        domains: &[String],
    ) -> Result<DnsVerifyResponse, DomainError> {
        let cf = CloudflareClient::new(self.runner.as_ref(), cloudflare_token.to_owned())?;
        cf.verify_token(domains)
    }

    fn inspect_certificate(&self, cert_dir: &Path) -> Option<TlsCertInfo> {
        inspect_certificate_file(self.runner.as_ref(), cert_dir)
    }

    fn preflight_checks(&self) -> Vec<DnsPreflightCheck> {
        let acme_bin = self.acme_home.join("acme.sh");
        vec![
            self.probe_tool("curl", &["--version"]),
            self.probe_tool("tar", &["--version"]),
            self.probe_tool("openssl", &["version"]),
            self.probe_nginx_h3(),
            self.probe_xray(),
            DnsPreflightCheck {
                name: "acme.sh".into(),
                ok: acme_bin.is_file(),
                detail: Some(if acme_bin.is_file() {
                    acme_bin.display().to_string()
                } else {
                    format!("auto-install pinned 3.1.8 to {}", self.acme_home.display())
                }),
            },
        ]
    }

    fn provision_cloudflare(
        &self,
        domain: &str,
        reality_domain: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        cert_dir: &Path,
        cloudflare_token: &str,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError> {
        let noop = |_: &str, _: JobStepStatus, _: Option<&str>| {};
        self.provision_cloudflare_stepwise(
            domain,
            reality_domain,
            ipv4,
            ipv6,
            cert_dir,
            cloudflare_token,
            acme_email,
            &noop,
        )
    }

    fn provision_cloudflare_stepwise(
        &self,
        domain: &str,
        reality_domain: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        cert_dir: &Path,
        cloudflare_token: &str,
        acme_email: Option<&str>,
        on_step: &StepObserver<'_>,
    ) -> Result<String, DomainError> {
        let mut target_hosts = Vec::new();
        for raw in [domain, reality_domain] {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !target_hosts.iter().any(|h| h == trimmed) {
                target_hosts.push(trimmed.to_owned());
            }
        }

        // Step 1: Verify Cloudflare token & per-host zone access
        on_step("verify_token", JobStepStatus::Running, None);
        let cf = CloudflareClient::new(self.runner.as_ref(), cloudflare_token.to_owned())?;
        let check = cf.verify_token(&target_hosts)?;
        if !check.valid {
            let reason = check
                .domains
                .iter()
                .find(|d| !d.accessible)
                .and_then(|d| d.detail.clone())
                .or(check.detail)
                .unwrap_or_else(|| format!("Cloudflare token status: {}", check.token_status));
            let code = if check.token_status == "invalid" {
                ErrorCode::Unauthorized
            } else {
                ErrorCode::Forbidden
            };
            on_step("verify_token", JobStepStatus::Failed, Some(&reason));
            return Err(DomainError::new(code, reason));
        }
        on_step("verify_token", JobStepStatus::Done, Some("active"));

        // Step 2: Sync A / AAAA records (resolving zone per hostname)
        on_step("sync_dns", JobStepStatus::Running, None);
        for host in &target_hosts {
            let zone = match cf.discover_zone(host) {
                Ok(z) => z,
                Err(err) => {
                    on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                    return Err(err);
                }
            };
            if !ipv4.trim().is_empty()
                && let Err(err) = cf.upsert_record(
                    &zone,
                    &DnsRecordSpec {
                        name: host.clone(),
                        record_type: "A".into(),
                        content: ipv4.trim().to_owned(),
                    },
                )
            {
                on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
            if let Some(v6) = ipv6.map(str::trim).filter(|s| !s.is_empty())
                && let Err(err) = cf.upsert_record(
                    &zone,
                    &DnsRecordSpec {
                        name: host.clone(),
                        record_type: "AAAA".into(),
                        content: v6.to_owned(),
                    },
                )
            {
                on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        }
        on_step(
            "sync_dns",
            JobStepStatus::Done,
            Some(&target_hosts.join(", ")),
        );

        // Step 3: Ensure SHA-256 verified pinned acme.sh in state_dir/acme
        on_step("install_acme", JobStepStatus::Running, None);
        let acme_bin = match ensure_acme_sh(self.runner.as_ref(), &self.acme_home, acme_email) {
            Ok(p) => p,
            Err(err) => {
                on_step("install_acme", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };
        let acme_bin_s = acme_bin
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme.sh path"))?;
        let acme_home_s = self
            .acme_home
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme home path"))?;
        on_step("install_acme", JobStepStatus::Done, Some(acme_bin_s));

        // Step 4: Issue multi-SAN EC-384 certificate via Cloudflare DNS-01
        on_step("issue_cert", JobStepStatus::Running, None);
        if let Err(err) = private_dir(cert_dir) {
            on_step("issue_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        let fullchain = cert_dir.join("fullchain.pem");
        let privkey = cert_dir.join("privkey.pem");
        let fullchain_s = fullchain
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 fullchain path"))?;
        let privkey_s = privkey
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 privkey path"))?;

        let mut issue_args: Vec<String> = vec![
            "--home".into(),
            acme_home_s.into(),
            "--issue".into(),
            "--dns".into(),
            "dns_cf".into(),
            "--dnssleep".into(),
            "30".into(),
            "--keylength".into(),
            "ec-384".into(),
            "--server".into(),
            "letsencrypt".into(),
        ];
        for host in &target_hosts {
            issue_args.push("-d".into());
            issue_args.push(host.clone());
        }
        let mut issue = CommandSpec::new(acme_bin_s, issue_args)
            .with_timeout(Duration::from_secs(240))
            .with_allow_non_zero(true);
        issue.env.push(("HOME".into(), acme_home_s.into()));
        issue
            .env
            .push(("CF_Token".into(), cloudflare_token.trim().to_owned()));
        issue.inherit_proxy_env = true;
        let issue_out = self.runner.run(&issue)?;
        if issue_out.exit_code != 0 && issue_out.exit_code != 2 {
            let msg = format!(
                "acme.sh DNS-01 issuance failed (exit {}): {}",
                issue_out.exit_code,
                summarize_command_failure(&issue_out, Some(cloudflare_token))
            );
            on_step("issue_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step(
            "issue_cert",
            JobStepStatus::Done,
            Some(if issue_out.exit_code == 2 {
                "existing certificate valid"
            } else {
                "issued"
            }),
        );

        // Step 5: Install certificate & configure renew-hook
        on_step("install_cert", JobStepStatus::Running, None);
        let mut install = CommandSpec::new(
            acme_bin_s,
            [
                "--home",
                acme_home_s,
                "--install-cert",
                "-d",
                domain,
                "--ecc",
                "--fullchain-file",
                fullchain_s,
                "--key-file",
                privkey_s,
                "--reloadcmd",
                "/usr/local/bin/nodectl renew-hook",
            ],
        )
        .with_timeout(Duration::from_secs(60))
        .with_allow_non_zero(true);
        install.env.push(("HOME".into(), acme_home_s.into()));
        install.inherit_proxy_env = true;
        let install_out = self.runner.run(&install)?;
        if install_out.exit_code != 0 {
            let msg = format!(
                "acme.sh install-cert failed (exit {}): {}",
                install_out.exit_code,
                summarize_command_failure(&install_out, Some(cloudflare_token))
            );
            on_step("install_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step("install_cert", JobStepStatus::Done, Some(fullchain_s));

        // Step 6: Verify installed X.509 certificate chain
        on_step("verify_cert", JobStepStatus::Running, None);
        if let Err(err) = verify_certificate_chain(self.runner.as_ref(), cert_dir) {
            on_step("verify_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        on_step("verify_cert", JobStepStatus::Done, Some("verified >= 24h"));

        Ok(format!("Cloudflare DNS synced + TLS issued for {domain}"))
    }

    fn provision_http01(
        &self,
        domain: &str,
        cert_dir: &Path,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError> {
        let noop = |_: &str, _: JobStepStatus, _: Option<&str>| {};
        self.provision_http01_stepwise(domain, cert_dir, acme_email, &noop)
    }

    fn provision_http01_stepwise(
        &self,
        domain: &str,
        cert_dir: &Path,
        acme_email: Option<&str>,
        on_step: &StepObserver<'_>,
    ) -> Result<String, DomainError> {
        on_step("verify_token", JobStepStatus::Skipped, Some("HTTP-01 mode"));
        on_step("sync_dns", JobStepStatus::Skipped, Some("HTTP-01 mode"));
        on_step("install_acme", JobStepStatus::Running, None);
        let acme_bin = match ensure_acme_sh(self.runner.as_ref(), &self.acme_home, acme_email) {
            Ok(p) => p,
            Err(err) => {
                on_step("install_acme", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };
        let acme_bin_s = acme_bin
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme.sh path"))?;
        let acme_home_s = self
            .acme_home
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme home path"))?;
        on_step("install_acme", JobStepStatus::Done, Some(acme_bin_s));

        on_step("issue_cert", JobStepStatus::Running, None);
        if let Err(err) = private_dir(cert_dir) {
            on_step("issue_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        let fullchain = cert_dir.join("fullchain.pem");
        let privkey = cert_dir.join("privkey.pem");
        let fullchain_s = fullchain
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 fullchain path"))?;
        let privkey_s = privkey
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 privkey path"))?;

        let webroot = Path::new("/var/www/acme");
        let use_webroot = webroot.is_dir();
        let mut issue_args: Vec<String> =
            vec!["--home".into(), acme_home_s.into(), "--issue".into()];
        if use_webroot {
            issue_args.push("-w".into());
            issue_args.push(webroot.display().to_string());
        } else {
            issue_args.push("--standalone".into());
        }
        issue_args.extend([
            "-d".into(),
            domain.into(),
            "--keylength".into(),
            "ec-384".into(),
            "--server".into(),
            "letsencrypt".into(),
        ]);
        let mut issue = CommandSpec::new(acme_bin_s, issue_args)
            .with_timeout(Duration::from_secs(180))
            .with_allow_non_zero(true);
        issue.env.push(("HOME".into(), acme_home_s.into()));
        issue.inherit_proxy_env = true;
        let issue_out = self.runner.run(&issue)?;
        if issue_out.exit_code != 0 && issue_out.exit_code != 2 {
            let msg = format!(
                "acme.sh HTTP-01 issuance failed (exit {}): {}",
                issue_out.exit_code,
                summarize_command_failure(&issue_out, None)
            );
            on_step("issue_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step("issue_cert", JobStepStatus::Done, Some("issued"));

        on_step("install_cert", JobStepStatus::Running, None);
        let mut install = CommandSpec::new(
            acme_bin_s,
            [
                "--home",
                acme_home_s,
                "--install-cert",
                "-d",
                domain,
                "--ecc",
                "--fullchain-file",
                fullchain_s,
                "--key-file",
                privkey_s,
                "--reloadcmd",
                "/usr/local/bin/nodectl renew-hook",
            ],
        )
        .with_timeout(Duration::from_secs(60))
        .with_allow_non_zero(true);
        install.env.push(("HOME".into(), acme_home_s.into()));
        install.inherit_proxy_env = true;
        let install_out = self.runner.run(&install)?;
        if install_out.exit_code != 0 {
            let msg = format!(
                "acme.sh install-cert failed (exit {}): {}",
                install_out.exit_code,
                summarize_command_failure(&install_out, None)
            );
            on_step("install_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step("install_cert", JobStepStatus::Done, Some(fullchain_s));

        on_step("verify_cert", JobStepStatus::Running, None);
        if let Err(err) = verify_certificate_chain(self.runner.as_ref(), cert_dir) {
            on_step("verify_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        on_step("verify_cert", JobStepStatus::Done, Some("verified >= 24h"));
        Ok(format!("HTTP-01 TLS issued for {domain}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeRunner {
        nginx_v: String,
    }

    impl ProcessRunner for FakeRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            if spec.program.ends_with("nginx") {
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: self.nginx_v.as_bytes().to_vec(),
                });
            }
            Ok(CommandOutput {
                exit_code: 0,
                stdout: b"ok 1.0\n".to_vec(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn preflight_detects_missing_http3_and_includes_xray() {
        let tmp = tempfile::tempdir().unwrap();
        let prov = InfraDnsTlsProvisioner::new(
            Arc::new(FakeRunner {
                nginx_v: "nginx version: nginx/1.22.1\nconfigure arguments: --with-http_v2_module"
                    .into(),
            }),
            tmp.path().join("acme"),
        );
        let checks = prov.preflight_checks();
        let nginx = checks.iter().find(|c| c.name == "nginx").unwrap();
        assert!(!nginx.ok);
        assert!(
            nginx
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("http_v3_module")
        );
        assert!(checks.iter().any(|c| c.name == "xray"));
    }

    #[test]
    fn preflight_passes_nginx_when_h2_and_h3_modules_present() {
        let tmp = tempfile::tempdir().unwrap();
        let prov = InfraDnsTlsProvisioner::new(
            Arc::new(FakeRunner {
                nginx_v: "nginx version: nginx/1.28.0\nconfigure arguments: --with-http_v2_module --with-http_v3_module".into(),
            }),
            tmp.path().join("acme"),
        );
        let checks = prov.preflight_checks();
        let nginx = checks.iter().find(|c| c.name == "nginx").unwrap();
        assert!(nginx.ok);
    }

    #[test]
    fn http01_reports_issue_cert_failed_when_cert_dir_is_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let acme_home = tmp.path().join("acme");
        fs::create_dir_all(&acme_home).unwrap();
        fs::write(acme_home.join("acme.sh"), b"#!/bin/sh\n").unwrap();
        let blocking_file = tmp.path().join("not-a-dir");
        fs::write(&blocking_file, b"x").unwrap();

        let prov = InfraDnsTlsProvisioner::new(
            Arc::new(FakeRunner {
                nginx_v: String::new(),
            }),
            acme_home,
        );
        let steps: Mutex<Vec<(String, JobStepStatus)>> = Mutex::new(Vec::new());
        let observer = |id: &str, st: JobStepStatus, _detail: Option<&str>| {
            steps.lock().unwrap().push((id.to_owned(), st));
        };
        let err = prov
            .provision_http01_stepwise("node.example.com", &blocking_file, None, &observer)
            .unwrap_err();
        assert!(matches!(
            err.code,
            ErrorCode::IoError | ErrorCode::PolicyViolation
        ));
        assert!(
            steps
                .lock()
                .unwrap()
                .iter()
                .any(|(id, st)| id == "issue_cert" && *st == JobStepStatus::Failed)
        );
    }

    #[test]
    fn http01_uses_ec384_keylength_for_acme_sh_3_1_8_compatibility() {
        struct CaptureRunner {
            calls: Mutex<Vec<Vec<String>>>,
        }
        impl ProcessRunner for CaptureRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
                self.calls.lock().unwrap().push(spec.args.clone());
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                })
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let acme_home = tmp.path().join("acme");
        let cert_dir = tmp.path().join("cert");
        fs::create_dir_all(&acme_home).unwrap();
        fs::write(acme_home.join("acme.sh"), b"#!/bin/sh\n").unwrap();

        let runner = Arc::new(CaptureRunner {
            calls: Mutex::new(Vec::new()),
        });
        let prov = InfraDnsTlsProvisioner::new(runner.clone(), acme_home);
        let _ = prov.provision_http01("node.example.com", &cert_dir, None);

        let calls = runner.calls.lock().unwrap();
        let issue_call = calls
            .iter()
            .find(|args| args.iter().any(|a| a == "--issue"))
            .expect("expected --issue invocation");
        assert!(
            issue_call
                .windows(2)
                .any(|w| w == ["--keylength", "ec-384"])
        );
        assert!(!issue_call.iter().any(|a| a == "ec-256"));
    }
}
