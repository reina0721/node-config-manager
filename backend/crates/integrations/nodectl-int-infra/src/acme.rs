use crate::cloudflare::{CloudflareClient, DnsRecordSpec};
use nodectl_contracts::ports::{CommandSpec, DnsTlsProvisionPort, ProcessRunner};
use nodectl_kernel::{DomainError, ErrorCode, fs_atomic::private_dir};
use std::{path::Path, sync::Arc, time::Duration};

const ACME_SH_BIN: &str = "/root/.acme.sh/acme.sh";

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
    let email_arg = email.unwrap_or("admin@localhost");
    let cmd = format!(
        "curl -fsSL https://get.acme.sh | sh -s -- email={email_arg} --nocron >/dev/null 2>&1"
    );
    let mut spec = CommandSpec::new("sh", ["-c", &cmd]).with_timeout(Duration::from_secs(180));
    spec.inherit_proxy_env = true;
    runner.run(&spec)?;
    if !Path::new(ACME_SH_BIN).is_file() {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "acme.sh installation did not produce /root/.acme.sh/acme.sh",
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
        .with_timeout(Duration::from_secs(240));
        issue
            .env
            .push(("CF_Token".into(), cloudflare_token.trim().to_owned()));
        issue.inherit_proxy_env = true;
        // acme.sh returns 2 if cert is already valid and skipped renewal; tolerate by verifying install below.
        let _ = self.runner.run(&issue);

        let mut install = CommandSpec::new(
            ACME_SH_BIN,
            [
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
        .with_timeout(Duration::from_secs(60));
        install.inherit_proxy_env = true;
        self.runner.run(&install)?;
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
        .with_timeout(Duration::from_secs(180));
        issue.inherit_proxy_env = true;
        let _ = self.runner.run(&issue);

        let mut install = CommandSpec::new(
            ACME_SH_BIN,
            [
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
        .with_timeout(Duration::from_secs(60));
        install.inherit_proxy_env = true;
        self.runner.run(&install)?;
        verify_certificate_chain(self.runner.as_ref(), cert_dir)?;
        Ok(format!("HTTP-01 TLS issued for {domain}"))
    }
}
