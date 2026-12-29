use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Authoritative node lifecycle phase derived deterministically from store & transaction state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodePhase {
    /// Fresh host: no `node.toml` yet; bootstrap setup UI is active.
    Uninitialized,
    /// Asynchronous setup/provisioning job is currently running.
    Provisioning,
    /// Live production deployment active behind Nginx 443; admin listens on loopback only.
    Active,
    /// Interrupted transaction/deployment journal present; mutations blocked until `nodectl recover`.
    RecoveryRequired,
}

/// Typed HTTP `Origin` validation policy replacing stringly-typed `"auto"` checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginPolicy {
    /// Strict exact origin match (e.g. `https://speedtest.example.com`).
    Exact(String),
    /// Bootstrap mode: `Origin` must strictly match `https://<Host>` (or `http://<Host>` when allowed).
    SameHost { allow_http: bool },
}

impl OriginPolicy {
    pub fn parse(raw: &str, allow_http: bool) -> Self {
        if raw.trim().eq_ignore_ascii_case("same-host") || raw.trim().eq_ignore_ascii_case("auto") {
            Self::SameHost { allow_http }
        } else {
            Self::Exact(raw.trim().to_owned())
        }
    }

    pub fn verify(&self, origin: &str, host: &str) -> bool {
        if origin.is_empty() {
            return false;
        }
        match self {
            Self::Exact(expected) => origin == expected,
            Self::SameHost { allow_http } => {
                if host.is_empty() {
                    return false;
                }
                let https_host = host.strip_suffix(":443").unwrap_or(host);
                let http_host = host.strip_suffix(":80").unwrap_or(host);
                origin == format!("https://{host}")
                    || origin == format!("https://{https_host}")
                    || (*allow_http
                        && (origin == format!("http://{host}")
                            || origin == format!("http://{http_host}")))
            }
        }
    }
}

/// DNS & TLS provisioning strategy chosen during initial node setup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TlsBootstrapMode {
    /// Automatic Cloudflare DNS A/AAAA upsert + Let's Encrypt certificate issuance.
    CloudflareAuto,
    /// Operator pointed DNS manually; verify public resolution & issue/reuse certificates.
    ManualHttp01,
    /// Write & render verified configuration snapshot only without mutating host services.
    #[default]
    ConfigOnly,
}

/// Status of an individual step inside a multi-step provisioning or apply job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobStepStatus {
    Pending,
    Running,
    Done,
    Failed,
    Skipped,
}

/// Structured progress step exposed by `JobStatusResponse` for real-time console feedback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JobStep {
    pub id: String,
    pub status: JobStepStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Typed specification for rendering `nodectl-admin.service` (replaces multi-arg string builders).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminUnitSpec {
    pub nodectl_binary: String,
    pub config_dir: String,
    pub state_dir: String,
    pub static_dir: String,
    pub listen: String,
    pub origin_arg: String,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_policy_verifies_exact_and_same_host_strictly() {
        let exact = OriginPolicy::Exact("https://node.example.com".into());
        assert!(exact.verify("https://node.example.com", "node.example.com"));
        assert!(!exact.verify("https://evil.example.com", "node.example.com"));

        let same_https = OriginPolicy::SameHost { allow_http: false };
        assert!(same_https.verify("https://203.0.113.10:9443", "203.0.113.10:9443"));
        assert!(same_https.verify("https://203.0.113.10", "203.0.113.10:443"));
        assert!(!same_https.verify("http://203.0.113.10:9443", "203.0.113.10:9443"));
        assert!(!same_https.verify("https://evil.com", "203.0.113.10:9443"));

        let same_dev = OriginPolicy::SameHost { allow_http: true };
        assert!(same_dev.verify("http://127.0.0.1:9080", "127.0.0.1:9080"));
    }
}
