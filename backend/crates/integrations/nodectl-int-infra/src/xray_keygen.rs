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

    fn extract_labeled_field(output: &str, name: &str) -> Result<String, DomainError> {
        output
            .lines()
            .find_map(|line| {
                let (label, value) = line.trim().split_once(':')?;
                (label.trim().trim_matches('"') == name).then(|| {
                    let clean = value.trim().trim_matches('"');
                    (!clean.is_empty()).then(|| clean.to_owned())
                })?
            })
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RuntimeFailed,
                    format!("Xray keygen output missing `{name}`"),
                )
            })
    }

    fn parse_mldsa65(output: &str) -> Result<(String, String), DomainError> {
        let seed = Self::extract_labeled_field(output, "Seed")?;
        let verify = Self::extract_labeled_field(output, "Verify")?;
        Ok((seed, verify))
    }

    fn extract_ech_field(output: &str, labels: &[&str]) -> Option<String> {
        const KNOWN_LABELS: &[&str] = &[
            "ech server keys",
            "echserverkeys",
            "ech config list",
            "echconfiglist",
        ];
        let lines: Vec<&str> = output.lines().collect();
        for (idx, raw_line) in lines.iter().enumerate() {
            let Some((raw_label, raw_val)) = raw_line.trim().split_once(':') else {
                continue;
            };
            let label = raw_label.trim().trim_matches('"');
            if !labels.iter().any(|cand| label.eq_ignore_ascii_case(cand)) {
                continue;
            }
            let inline = raw_val.trim().trim_matches('"');
            if !inline.is_empty() {
                return Some(inline.to_owned());
            }
            if let Some(next) = lines[idx + 1..]
                .iter()
                .map(|l| l.trim())
                .find(|l| !l.is_empty())
            {
                let is_another_label = next.split_once(':').is_some_and(|(lhs, _)| {
                    let norm = lhs.trim().trim_matches('"');
                    KNOWN_LABELS.iter().any(|k| norm.eq_ignore_ascii_case(k))
                });
                if !is_another_label {
                    let clean = next.trim_matches('"');
                    if !clean.is_empty() {
                        return Some(clean.to_owned());
                    }
                }
            }
        }
        None
    }

    fn parse_ech(output: &str) -> Result<(String, String), DomainError> {
        let server_keys = Self::extract_ech_field(output, &["ECHServerKeys", "ECH server keys"])
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RuntimeFailed,
                    "Xray keygen output missing `ECHServerKeys`",
                )
            })?;
        let config_list = Self::extract_ech_field(output, &["ECHConfigList", "ECH config list"])
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::RuntimeFailed,
                    "Xray keygen output missing `ECHConfigList`",
                )
            })?;
        Ok((server_keys, config_list))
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

    fn generate_mldsa65(&self, config: &Config) -> Result<(String, String), DomainError> {
        let out = self
            .runner
            .run(&CommandSpec::new(&config.runtime.xray_binary, ["mldsa65"]))?;
        Self::parse_mldsa65(&String::from_utf8_lossy(&out.stdout))
    }

    fn generate_ech(
        &self,
        config: &Config,
        server_name: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        let mut args: Vec<String> = vec!["tls".into(), "ech".into()];
        if let Some(sn) = server_name.map(str::trim).filter(|s| !s.is_empty()) {
            if !nodectl_contracts::config::domain(sn) {
                return Err(DomainError::validation(
                    "invalid ECH server_name: must be a lowercase DNS domain",
                ));
            }
            args.push("--serverName".into());
            args.push(sn.to_owned());
        }
        let out = self
            .runner
            .run(&CommandSpec::new(&config.runtime.xray_binary, args))?;
        Self::parse_ech(&String::from_utf8_lossy(&out.stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mldsa65_extracts_seed_and_verify() {
        let sample =
            "Seed: ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef_\nVerify: VERIFY_PUBKEY_BASE64URL\n";
        let (seed, verify) = XrayKeyGenerator::parse_mldsa65(sample).unwrap();
        assert_eq!(seed, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef_");
        assert_eq!(verify, "VERIFY_PUBKEY_BASE64URL");

        assert!(XrayKeyGenerator::parse_mldsa65("Seed: only-seed\n").is_err());
        assert!(XrayKeyGenerator::parse_mldsa65("Seed: \nVerify: v\n").is_err());
    }

    #[test]
    fn parse_ech_extracts_server_keys_and_config_list() {
        let sample = "ECHServerKeys: AAAA_SERVER_KEY_DATA\nECHConfigList: BBBB_CONFIG_LIST_DATA\n";
        let (keys, list) = XrayKeyGenerator::parse_ech(sample).unwrap();
        assert_eq!(keys, "AAAA_SERVER_KEY_DATA");
        assert_eq!(list, "BBBB_CONFIG_LIST_DATA");

        assert!(XrayKeyGenerator::parse_ech("ECHServerKeys: only-keys\n").is_err());
        assert!(XrayKeyGenerator::parse_ech("ECHServerKeys: k\nECHConfigList: \n").is_err());
    }

    #[test]
    fn parse_ech_supports_xray_v26_12_22_two_line_format() {
        // Verbatim stdout format from XTLS/Xray-core v26.12.22 (main/commands/all/tls/ech.go:96-97)
        let sample = "ECH config list: \nAEn+DQBFkwAgACAB2e3f4g5h6i7j8k9l0m1n2o3p4q5r6s7t8u9v0w1x2y3zAAQAAQABAAAAAA==\nECH server keys: \nACAAIQA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/\n";
        let (keys, list) = XrayKeyGenerator::parse_ech(sample).unwrap();
        assert_eq!(
            keys,
            "ACAAIQA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/"
        );
        assert_eq!(
            list,
            "AEn+DQBFkwAgACAB2e3f4g5h6i7j8k9l0m1n2o3p4q5r6s7t8u9v0w1x2y3zAAQAAQABAAAAAA=="
        );

        // Missing value before next label must fail rather than misreading the next label as value.
        let missing_list = "ECH config list: \nECH server keys: \nONLY_KEYS_VALUE\n";
        assert!(XrayKeyGenerator::parse_ech(missing_list).is_err());
    }
}
