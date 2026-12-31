use nodectl_contracts::{
    Config,
    config::{EncryptionPair, EncryptionSecrets},
    ports::{CommandSpec, KeyGeneratorPort, ProcessRunner},
};
use nodectl_kernel::{DomainError, ErrorCode, versions_lock};
use std::sync::Arc;

/// Implements `KeyGeneratorPort` outside `nodectl-contracts` so `Config` stays 100% pure.
pub struct XrayKeyGenerator {
    runner: Arc<dyn ProcessRunner>,
}

impl XrayKeyGenerator {
    pub fn new(runner: Arc<dyn ProcessRunner>) -> Self {
        Self { runner }
    }

    fn parse_mlkem_pair(output: &str) -> Result<EncryptionPair, DomainError> {
        let section = output
            .split("Authentication: ML-KEM-768")
            .nth(1)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RuntimeFailed,
                    "Xray did not return ML-KEM-768 parameters",
                )
            })?;
        let extract = |name: &str| -> Result<String, DomainError> {
            section
                .lines()
                .find_map(|line| {
                    let (label, value) = line.trim().split_once(':')?;
                    (label.trim_matches('"') == name)
                        .then(|| value.trim().trim_matches('"').to_owned())
                })
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RuntimeFailed,
                        format!("incomplete VLESS encryption pair missing `{name}`"),
                    )
                })
        };
        Ok(EncryptionPair {
            decryption: extract("decryption")?,
            encryption: extract("encryption")?,
        })
    }
}

impl KeyGeneratorPort for XrayKeyGenerator {
    fn is_available(&self, config: &Config) -> bool {
        std::path::Path::new(&config.runtime.xray_binary).is_file()
    }

    fn generate_vless_encryption_pair(
        &self,
        config: &Config,
    ) -> Result<EncryptionPair, DomainError> {
        let expected = versions_lock().version("xray")?;
        let version_out = self
            .runner
            .run(&CommandSpec::new(&config.runtime.xray_binary, ["version"]))?;
        let version_str = String::from_utf8_lossy(&version_out.stdout);
        if !version_str
            .split_whitespace()
            .any(|v| v == expected || v == "26.10.10")
        {
            return Err(DomainError::new(
                ErrorCode::DependencyMissing,
                format!("encryption key generation requires locked Xray {expected}"),
            ));
        }

        let out = self
            .runner
            .run(&CommandSpec::new(&config.runtime.xray_binary, ["vlessenc"]))?;
        Self::parse_mlkem_pair(&String::from_utf8_lossy(&out.stdout))
    }

    fn generate_vless_encryption(&self, config: &Config) -> Result<EncryptionSecrets, DomainError> {
        Ok(EncryptionSecrets {
            xhttp: self.generate_vless_encryption_pair(config)?,
            ws: self.generate_vless_encryption_pair(config)?,
            reality: self.generate_vless_encryption_pair(config)?,
        })
    }
}
