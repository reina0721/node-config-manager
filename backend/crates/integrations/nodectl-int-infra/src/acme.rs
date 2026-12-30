use crate::cloudflare::{CloudflareClient, DnsRecordSpec};
use nodectl_contracts::{
    api_dto::DnsVerifyResponse,
    ports::{CommandOutput, CommandSpec, DnsTlsProvisionPort, ProcessRunner},
};
use nodectl_kernel::{DomainError, ErrorCode, fs_atomic::private_dir};
use std::{path::Path, sync::Arc, time::Duration};

const ACME_HOME: &str = "/root/.acme.sh";
const ACME_SH_BIN: &str = "/root/.acme.sh/acme.sh";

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
    } else if joined.len() > 260 {
        format!("{}...", &joined[..260])
    } else {
        joined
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

fn ensure_acme_sh(runner: &dyn ProcessRunner, email: Option<&str>) -> Result<(), DomainError> {
    if Path::new(ACME_SH_BIN).is_file() {
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "acme.sh certificate provisioning requires Linux",
        ));
    }
    let email_arg = email
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\''))
        .unwrap_or("admin@localhost");
    let cmd = format!(
        "set -e; tmp=/tmp/nodectl-get-acme.sh; curl -fsSL https://get.acme.sh -o \"$tmp\"; sh \"$tmp\" email='{email_arg}' --nocron --home {ACME_HOME}; rm -f \"$tmp\""
    );
    let mut spec = CommandSpec::new("sh", ["-c", &cmd])
        .with_timeout(Duration::from_secs(180))
        .with_allow_non_zero(true);
    spec.env.push(("HOME".into(), "/root".into()));
    spec.env.push(("USER".into(), "root".into()));
    spec.inherit_proxy_env = true;
    let out = runner.run(&spec)?;
    if out.exit_code != 0 {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "acme.sh installer failed (exit {}): {}",
                out.exit_code,
                summarize_command_failure(&out, None)
            ),
        ));
    }
    if !Path::new(ACME_SH_BIN).is_file() {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "acme.sh installation did not produce {ACME_SH_BIN}: {}",
                summarize_command_failure(&out, None)
            ),
        ));
    }
    Ok(())
}

/// Concrete `DnsTlsProvisionPort` combining `CloudflareClient` DNS upsert + `acme.sh` TLS issuance.
pub struct InfraDnsTlsProvisioner {
    runner: Arc<dyn ProcessRunner>,
}

impl InfraDnsTlsProvisioner {
    pub fn new(runner: Arc<dyn ProcessRunner>) -> Self {
        Self { runner }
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
        let cf = CloudflareClient::new(self.runner.as_ref(), cloudflare_token.to_owned())?;
        let check = cf.verify_token(&[domain.to_owned(), reality_domain.to_owned()])?;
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
            return Err(DomainError::new(code, reason));
        }

        let zone = cf.discover_zone(domain)?;
        for host in [domain, reality_domain] {
            if !ipv4.trim().is_empty() {
                cf.upsert_record(
                    &zone,
                    &DnsRecordSpec {
                        name: host.to_owned(),
                        record_type: "A".into(),
                        content: ipv4.trim().to_owned(),
                    },
                )?;
            }
            if let Some(v6) = ipv6.map(str::trim).filter(|s| !s.is_empty()) {
                cf.upsert_record(
                    &zone,
                    &DnsRecordSpec {
                        name: host.to_owned(),
                        record_type: "AAAA".into(),
                        content: v6.to_owned(),
                    },
                )?;
            }
        }

        ensure_acme_sh(self.runner.as_ref(), acme_email)?;
        private_dir(cert_dir)?;
        let fullchain = cert_dir.join("fullchain.pem");
        let privkey = cert_dir.join("privkey.pem");
        let fullchain_s = fullchain
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 fullchain path"))?;
        let privkey_s = privkey
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 privkey path"))?;

        let mut issue = CommandSpec::new(
            ACME_SH_BIN,
            [
                "--home",
                ACME_HOME,
                "--issue",
                "--dns",
                "dns_cf",
                "-d",
                domain,
                "--keylength",
                "ec-256",
                "--server",
                "letsencrypt",
            ],
        )
        .with_timeout(Duration::from_secs(240))
        .with_allow_non_zero(true);
        issue.env.push(("HOME".into(), "/root".into()));
        issue.env.push(("USER".into(), "root".into()));
        issue
            .env
            .push(("CF_Token".into(), cloudflare_token.trim().to_owned()));
        issue.inherit_proxy_env = true;
        // acme.sh returns 2 if cert is already valid and skipped renewal; fail fast on any other non-zero exit.
        let issue_out = self.runner.run(&issue)?;
        if issue_out.exit_code != 0 && issue_out.exit_code != 2 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "acme.sh DNS-01 issuance failed (exit {}): {}",
                    issue_out.exit_code,
                    summarize_command_failure(&issue_out, Some(cloudflare_token))
                ),
            ));
        }

        let mut install = CommandSpec::new(
            ACME_SH_BIN,
            [
                "--home",
                ACME_HOME,
                "--install-cert",
                "-d",
                domain,
                "--ecc",
                "--fullchain-file",
                fullchain_s,
                "--key-file",
                privkey_s,
            ],
        )
        .with_timeout(Duration::from_secs(60))
        .with_allow_non_zero(true);
        install.env.push(("HOME".into(), "/root".into()));
        install.env.push(("USER".into(), "root".into()));
        install.inherit_proxy_env = true;
        let install_out = self.runner.run(&install)?;
        if install_out.exit_code != 0 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "acme.sh install-cert failed (exit {}): {}",
                    install_out.exit_code,
                    summarize_command_failure(&install_out, Some(cloudflare_token))
                ),
            ));
        }
        verify_certificate_chain(self.runner.as_ref(), cert_dir)?;
        Ok(format!("Cloudflare DNS synced + TLS issued for {domain}"))
    }

    fn provision_http01(
        &self,
        domain: &str,
        cert_dir: &Path,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError> {
        ensure_acme_sh(self.runner.as_ref(), acme_email)?;
        private_dir(cert_dir)?;
        let fullchain = cert_dir.join("fullchain.pem");
        let privkey = cert_dir.join("privkey.pem");
        let fullchain_s = fullchain
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 fullchain path"))?;
        let privkey_s = privkey
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 privkey path"))?;

        let mut issue = CommandSpec::new(
            ACME_SH_BIN,
            [
                "--home",
                ACME_HOME,
                "--issue",
                "--standalone",
                "-d",
                domain,
                "--keylength",
                "ec-256",
                "--server",
                "letsencrypt",
            ],
        )
        .with_timeout(Duration::from_secs(180))
        .with_allow_non_zero(true);
        issue.env.push(("HOME".into(), "/root".into()));
        issue.env.push(("USER".into(), "root".into()));
        issue.inherit_proxy_env = true;
        let issue_out = self.runner.run(&issue)?;
        if issue_out.exit_code != 0 && issue_out.exit_code != 2 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "acme.sh HTTP-01 issuance failed (exit {}): {}",
                    issue_out.exit_code,
                    summarize_command_failure(&issue_out, None)
                ),
            ));
        }

        let mut install = CommandSpec::new(
            ACME_SH_BIN,
            [
                "--home",
                ACME_HOME,
                "--install-cert",
                "-d",
                domain,
                "--ecc",
                "--fullchain-file",
                fullchain_s,
                "--key-file",
                privkey_s,
            ],
        )
        .with_timeout(Duration::from_secs(60))
        .with_allow_non_zero(true);
        install.env.push(("HOME".into(), "/root".into()));
        install.env.push(("USER".into(), "root".into()));
        install.inherit_proxy_env = true;
        let install_out = self.runner.run(&install)?;
        if install_out.exit_code != 0 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "acme.sh install-cert failed (exit {}): {}",
                    install_out.exit_code,
                    summarize_command_failure(&install_out, None)
                ),
            ));
        }
        verify_certificate_chain(self.runner.as_ref(), cert_dir)?;
        Ok(format!("HTTP-01 TLS issued for {domain}"))
    }
}
