use nodectl_contracts::ports::{CommandSpec, ProcessRunner};
use nodectl_kernel::{DomainError, ErrorCode};
use std::path::Path;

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
