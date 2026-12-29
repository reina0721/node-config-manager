use crate::config::{Config, EncryptionSecrets};
use nodectl_kernel::DomainError;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration};

#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub cwd: Option<PathBuf>,
    pub timeout: Duration,
    pub inherit_proxy_env: bool,
}

impl CommandSpec {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            stdin: None,
            cwd: None,
            timeout: Duration::from_secs(45),
            inherit_proxy_env: false,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin = Some(bytes);
        self
    }
}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Narrow OS subprocess execution port implemented by `nodectl-sys-host`.
pub trait ProcessRunner: Send + Sync {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitStatus {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
}

/// Narrow systemd lifecycle port implemented by `nodectl-sys-host`.
pub trait SystemdPort: Send + Sync {
    fn daemon_reload(&self) -> Result<(), DomainError>;
    fn status(&self, unit: &str) -> Result<UnitStatus, DomainError>;
    fn restart(&self, unit: &str) -> Result<(), DomainError>;
    fn reload(&self, unit: &str) -> Result<(), DomainError>;
    fn stop(&self, unit: &str) -> Result<(), DomainError>;
    fn enable(&self, unit: &str) -> Result<(), DomainError>;
    fn disable(&self, unit: &str) -> Result<(), DomainError>;
}

/// Interactive terminal prompt port implemented ONLY by `crates/app/nodectl`.
///
/// Prevents domain/integration crates (`dom-deploy`, `int-infra`) from touching TTYs directly.
pub trait PromptPort: Send + Sync {
    fn text(&self, label: &str, default: Option<&str>) -> Result<String, DomainError>;
    fn secret(&self, label: &str) -> Result<String, DomainError>;
    fn confirm(&self, label: &str, default: bool) -> Result<bool, DomainError>;
}

/// Cryptographic key generator port implemented by `nodectl-int-infra` (Xray `vlessenc` / `x25519`).
pub trait KeyGeneratorPort: Send + Sync {
    /// Returns `true` when the underlying key generator binary/runtime is currently present on the host.
    fn is_available(&self, _config: &Config) -> bool {
        true
    }

    fn generate_vless_encryption(&self, config: &Config) -> Result<EncryptionSecrets, DomainError>;
}

/// Narrow cross-leaf port decoupling `dom-share` from `dom-proxy-access` enrollment internals.
pub trait EnrollmentPort: Send + Sync {
    fn claim_browser(
        &self,
        claim_key: &str,
        request_id: uuid::Uuid,
        user_agent: Option<&str>,
    ) -> Result<serde_json::Value, DomainError>;

    fn claim_install(
        &self,
        claim_key: &str,
        request_id: uuid::Uuid,
        client_name: &str,
    ) -> Result<serde_json::Value, DomainError>;

    fn claim_status(&self, bearer_token: &str) -> Result<serde_json::Value, DomainError>;
}

/// Narrow cross-leaf port decoupling `dom-proxy-access` from `dom-deploy` upgrade internals.
pub trait UpgradeStatusPort: Send + Sync {
    fn upgrade_pending(&self) -> bool;
}

/// Narrow cross-leaf port for multi-node peer forwarding (`dom-admin` -> `dom-fleet`).
pub trait FleetForwardPort: Send + Sync {
    fn forward(
        &self,
        peer_id: uuid::Uuid,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), DomainError>;
}

/// Global unicast IP addresses discovered on non-virtual host interfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedHostIps {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

/// Narrow OS network discovery port implemented by `nodectl-sys-host`.
pub trait HostNetworkPort: Send + Sync {
    fn detect_public_ips(&self) -> Result<DetectedHostIps, DomainError>;
}

/// Narrow cross-leaf port decoupling `dom-admin` from `dom-deploy` minimal setup initialization.
pub trait SetupPort: Send + Sync {
    fn setup_status(&self) -> Result<crate::api_dto::SetupStatusResponse, DomainError>;
    fn initialize_minimal(
        &self,
        req: &crate::api_dto::SetupInitRequest,
    ) -> Result<crate::api_dto::SetupInitResponse, DomainError>;
}
