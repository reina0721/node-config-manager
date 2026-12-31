use crate::config::{Config, EncryptionSecrets};
use nodectl_kernel::DomainError;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub cwd: Option<PathBuf>,
    pub timeout: Duration,
    pub inherit_proxy_env: bool,
    pub allow_non_zero: bool,
    pub env: Vec<(String, String)>,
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
            allow_non_zero: false,
            env: Vec::new(),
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

    pub fn with_allow_non_zero(mut self, allow: bool) -> Self {
        self.allow_non_zero = allow;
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
    #[serde(default)]
    pub enabled: bool,
}

/// Narrow systemd lifecycle port implemented by `nodectl-sys-host`.
pub trait SystemdPort: Send + Sync {
    fn daemon_reload(&self) -> Result<(), DomainError>;
    fn status(&self, unit: &str) -> Result<UnitStatus, DomainError>;
    fn start(&self, unit: &str) -> Result<(), DomainError> {
        self.restart(unit)
    }
    fn restart(&self, unit: &str) -> Result<(), DomainError>;
    fn reload(&self, unit: &str) -> Result<(), DomainError>;
    fn stop(&self, unit: &str) -> Result<(), DomainError>;
    fn enable(&self, unit: &str) -> Result<(), DomainError>;
    fn disable(&self, unit: &str) -> Result<(), DomainError>;
    fn reset_failed(&self, _unit: &str) -> Result<(), DomainError> {
        Ok(())
    }
    fn journal_tail(&self, _unit: &str, _lines: usize) -> Result<Vec<String>, DomainError> {
        Ok(Vec::new())
    }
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

    /// Generate a single ML-KEM-768 VLESS encryption/decryption pair (for 1-click inbound keygen).
    fn generate_vless_encryption_pair(
        &self,
        config: &Config,
    ) -> Result<crate::config::EncryptionPair, DomainError> {
        self.generate_vless_encryption(config).map(|s| s.xhttp)
    }

    /// Generate a post-quantum ML-DSA-65 `(seed, verify)` keypair via `xray mldsa65`.
    fn generate_mldsa65(&self, _config: &Config) -> Result<(String, String), DomainError> {
        Err(DomainError::new(
            nodectl_kernel::ErrorCode::DependencyMissing,
            "ML-DSA-65 key generator is unavailable",
        ))
    }

    /// Generate a TLS ECH `(server_keys, config_list)` pair via `xray tls ech`.
    fn generate_ech(
        &self,
        _config: &Config,
        _server_name: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        Err(DomainError::new(
            nodectl_kernel::ErrorCode::DependencyMissing,
            "TLS ECH key generator is unavailable",
        ))
    }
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

    fn claim_authenticate(
        &self,
        _request_id: uuid::Uuid,
        _username: &str,
        _password: &str,
    ) -> Result<serde_json::Value, DomainError> {
        Err(DomainError::new(
            nodectl_kernel::ErrorCode::DependencyMissing,
            "proxy-access enrollment authentication is unavailable",
        ))
    }
}

/// Narrow cross-leaf port decoupling `dom-proxy-access` from `dom-deploy` upgrade internals.
pub trait UpgradeStatusPort: Send + Sync {
    fn upgrade_pending(&self) -> bool;
}

/// Authentication mode for a `proxy-access` account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyAuthMode {
    /// Direct multi-protocol client authenticated directly by UUID/password + secret `sub_id`.
    #[default]
    Direct,
    /// Legacy browser-authenticated device-claim workflow.
    DeviceClaim,
}

/// Automatic per-account traffic counter reset cadence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClientResetCycle {
    #[default]
    None,
    Daily,
    Weekly,
    Monthly,
}

/// Read-only view of a `proxy-access` account for direct `/nodes/sub/{sub_id}` subscription export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SubscriptionClientView {
    pub account_id: uuid::Uuid,
    pub name: String,
    pub auth_mode: ProxyAuthMode,
    pub uuid: uuid::Uuid,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    pub sub_id: String,
    pub enabled: bool,
    pub active: bool,
    #[serde(default)]
    pub groups: Vec<uuid::Uuid>,
    #[serde(default)]
    pub inbounds: Vec<uuid::Uuid>,
    #[serde(default)]
    pub used_up_bytes: u64,
    #[serde(default)]
    pub used_down_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_links: Vec<String>,
}

/// Read-only view of an enrolled proxy-access device for share-link synthesis and subscription export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EnrolledClientView {
    pub device_id: uuid::Uuid,
    pub account_id: uuid::Uuid,
    pub username: String,
    pub label: String,
    pub transit_uuid: uuid::Uuid,
    pub active: bool,
    pub groups: Vec<uuid::Uuid>,
    #[serde(default)]
    pub used_up_bytes: u64,
    #[serde(default)]
    pub used_down_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// Narrow read-only port decoupling `dom-catalogue` and `dom-share` from `dom-proxy-access` storage internals.
pub trait ProxyClientLookupPort: Send + Sync {
    fn list_active_clients(&self) -> Result<Vec<EnrolledClientView>, DomainError>;
    fn get_client(&self, device_id: uuid::Uuid) -> Result<Option<EnrolledClientView>, DomainError>;

    fn get_client_by_sub_id(
        &self,
        _sub_id: &str,
    ) -> Result<Option<SubscriptionClientView>, DomainError> {
        Ok(None)
    }

    fn get_account_client(
        &self,
        _account_id: uuid::Uuid,
    ) -> Result<Option<SubscriptionClientView>, DomainError> {
        Ok(None)
    }
}

/// Per-inbound or per-outbound cumulative traffic counters exposed through `TrafficMeterPort`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCounterEntry {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub updated_at: u64,
}

/// Per-device cumulative traffic and online presence exposed through `TrafficMeterPort`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTrafficEntry {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub last_active_at: Option<u64>,
    pub online: bool,
}

/// Read-only snapshot of the persisted traffic ledger returned by `TrafficMeterPort`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLedgerView {
    pub inbounds: BTreeMap<String, TrafficCounterEntry>,
    pub outbounds: BTreeMap<String, TrafficCounterEntry>,
    pub devices: BTreeMap<String, DeviceTrafficEntry>,
    pub reset_period: String,
    pub last_reset_at: u64,
}

/// Narrow cross-leaf port decoupling `dom-proxy-access` and `dom-admin` from `nodectl-sys-host::xray_stats`
/// and `admin/traffic-stats.json` storage internals.
pub trait TrafficMeterPort: Send + Sync {
    fn snapshot(&self, now_unix: u64) -> TrafficLedgerView;

    fn device_traffic(&self, device_id: &str, now_unix: u64) -> DeviceTrafficEntry {
        self.snapshot(now_unix)
            .devices
            .remove(device_id)
            .unwrap_or_default()
    }

    fn reset_devices(&self, device_ids: &[String]) -> Result<(), DomainError>;

    fn reset_stats(
        &self,
        scope: Option<&str>,
        reset_period: Option<&str>,
        device_ids: Option<&[String]>,
        now_unix: u64,
    ) -> Result<TrafficLedgerView, DomainError>;

    fn collect_once(&self) -> Result<TrafficLedgerView, DomainError>;
}

/// Narrow cross-leaf port decoupling `dom-admin`'s background stats poller from
/// `dom-proxy-access` eligibility evaluation and `dom-deploy` Xray config re-render + reload.
///
/// Statically wired by `nodectl-assemble` when both `dom-proxy-access` and `dom-deploy` are
/// enabled; omitted (`None`) when either leaf is disabled via Cargo feature flags.
pub trait PolicyReconcilerPort: Send + Sync {
    /// Deterministic SHA-256 fingerprint of the currently eligible active `transit_uuid` set,
    /// computed via the single `is_account_eligible` predicate against current `TrafficMeterPort`
    /// usage and `now_unix`.
    fn eligible_active_fingerprint(&self, now_unix: u64) -> Result<String, DomainError>;

    /// Trigger a coalesced Xray config re-render and reload to evict newly ineligible accounts
    /// or devices from the live data plane.
    ///
    /// Returns `Ok(true)` when the data plane was reconciled (or already matched the desired
    /// eligible set), and `Ok(false)` when skipped cleanly (e.g., a transaction/deploy lock is
    /// busy or the node is not yet active) so the caller retries on the next tick.
    fn reconcile_policy_evictions(&self) -> Result<bool, DomainError>;
}

/// Authorization scope granted to a paired fleet peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PeerScope {
    Read,
    Manage,
}

/// Narrow cross-leaf port for verifying incoming peer Bearer tokens (`nodectl-http` -> `dom-fleet`).
pub trait FleetAuthPort: Send + Sync {
    fn authenticate_bearer(&self, token: &str) -> Result<PeerScope, DomainError>;
}

/// Narrow cross-leaf port for multi-node peer forwarding (`nodectl-http` / `dom-admin` -> `dom-fleet`).
pub trait FleetForwardPort: Send + Sync {
    fn forward(
        &self,
        peer_id: uuid::Uuid,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), DomainError>;

    fn forward_with_query(
        &self,
        peer_id: uuid::Uuid,
        method: &str,
        path: &str,
        query: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), DomainError> {
        let full_path = match query.filter(|q| !q.is_empty()) {
            Some(q) => format!("{path}?{q}"),
            None => path.to_owned(),
        };
        self.forward(peer_id, method, &full_path, body)
    }
}

/// Narrow port exposing the dynamic allowlist of managed systemd units aggregated
/// exclusively from enabled `DomainModule` descriptors.
pub trait ManagedUnitsPort: Send + Sync {
    fn managed_units(&self) -> Vec<String>;
    fn is_managed(&self, unit: &str) -> bool {
        self.managed_units().iter().any(|u| u == unit)
    }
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

/// Narrow OS provisioning port implemented by `nodectl-sys-host`.
///
/// Isolates privileged host actions (bootstrap TLS cert, port availability, locked Xray/Nginx
/// installation, pre-cutover config validation, and systemd unit writes) cleanly in Q1.
pub trait HostProvisionerPort: Send + Sync {
    fn is_port_available(&self, port: u16) -> bool;

    fn ensure_bootstrap_tls_cert(
        &self,
        state_dir: &std::path::Path,
        san_ip: Option<&str>,
    ) -> Result<(PathBuf, PathBuf), DomainError>;

    fn ensure_xray_binary(&self, target_path: &std::path::Path) -> Result<(), DomainError>;

    fn ensure_nginx_with_h3(&self, nginx_binary: &std::path::Path) -> Result<(), DomainError>;

    fn test_nginx_config(
        &self,
        nginx_binary: &std::path::Path,
        conf_path: &std::path::Path,
    ) -> Result<(), DomainError>;

    fn test_xray_config(
        &self,
        xray_binary: &std::path::Path,
        conf_path: &std::path::Path,
    ) -> Result<(), DomainError>;

    fn write_systemd_unit(&self, unit_name: &str, content: &str) -> Result<(), DomainError>;

    /// Remove an orphan managed systemd unit file (`/etc/systemd/system/<unit_name>`) cleanly.
    fn remove_systemd_unit(&self, _unit_name: &str) -> Result<(), DomainError> {
        Ok(())
    }

    /// Read an installed host file if present (enabling unified host reconciliation across OS and test fakes).
    fn read_host_file(&self, path: &std::path::Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    /// Remove a stale managed host configuration file if present.
    fn remove_host_file(&self, _path: &std::path::Path) -> Result<(), DomainError> {
        Ok(())
    }

    /// Ensure host runtime user (`xray_user`), group (`nginx_user`), log/web/config directories,
    /// and default landing page exist with required ownership and permissions.
    fn ensure_runtime_prerequisites(&self, _config: &Config) -> Result<(), DomainError> {
        Ok(())
    }

    /// Ensure a catch-all IP TLS certificate (`fullchain.pem` + `privkey.pem`) exists in
    /// `config.tls.ip_cert_dir` so Nginx `default_server` always passes `nginx -t`.
    fn ensure_ip_tls_cert(&self, _config: &Config) -> Result<(), DomainError> {
        Ok(())
    }

    /// Atomically install a host configuration file (creating parent directories if needed)
    /// and apply the requested Unix permission mode (e.g. `0o644` for Nginx, `0o600` for Xray).
    fn install_host_file(
        &self,
        _path: &std::path::Path,
        _content: &[u8],
        _mode: u32,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Schedule a detached `systemd-run` port-443 cutover transitioning `nodectl-admin` from
    /// bootstrap HTTPS to loopback (`127.0.0.1:9080`) and activating Nginx, with automatic
    /// rollback to `backup_unit_content` if Nginx fails to start.
    fn schedule_port_cutover(
        &self,
        _backup_unit_content: &str,
        _new_admin_unit: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Provision locked LibreSpeed + OpenList binaries, dedicated system accounts,
    /// `/var/www/nodectl-services/current` camouflage static bundle, `/downloads/test.bin`,
    /// `/etc/nodectl-services/librespeed.toml`, and OpenList loopback configuration.
    fn provision_web_services(
        &self,
        _config: &Config,
        _release_dir: &std::path::Path,
        _release_id: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Wait for OpenList loopback readiness and mount its local storage directory idempotently.
    fn initialize_web_services_post_start(&self, _config: &Config) -> Result<(), DomainError> {
        Ok(())
    }

    /// Provision locked `usque` binary and register independent primary WARP / CN WARP credentials.
    fn provision_warp_and_cn(&self, _config: &Config) -> Result<(), DomainError> {
        Ok(())
    }

    /// Provision locked `geoip.dat` + `geosite.dat` and publish read-only copies to
    /// `/var/lib/nodectl-cn-assets/current` for Xray CN routing.
    fn provision_cn_geodata(
        &self,
        _config: &Config,
        _release_dir: &std::path::Path,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Narrow integration port for DNS record synchronization (Cloudflare) and ACME TLS issuance.
pub trait DnsTlsProvisionPort: Send + Sync {
    fn verify_cloudflare_token(
        &self,
        cloudflare_token: &str,
        domains: &[String],
    ) -> Result<crate::api_dto::DnsVerifyResponse, DomainError>;

    fn inspect_certificate(
        &self,
        _cert_dir: &std::path::Path,
    ) -> Option<crate::api_dto::TlsCertInfo> {
        None
    }

    fn preflight_checks(&self) -> Vec<crate::api_dto::DnsPreflightCheck> {
        Vec::new()
    }

    #[allow(clippy::too_many_arguments)]
    fn provision_cloudflare(
        &self,
        domain: &str,
        reality_domain: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        cert_dir: &std::path::Path,
        cloudflare_token: &str,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError>;

    #[allow(clippy::too_many_arguments)]
    fn provision_cloudflare_stepwise(
        &self,
        domain: &str,
        reality_domain: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        cert_dir: &std::path::Path,
        cloudflare_token: &str,
        acme_email: Option<&str>,
        _on_step: &StepObserver<'_>,
    ) -> Result<String, DomainError> {
        self.provision_cloudflare(
            domain,
            reality_domain,
            ipv4,
            ipv6,
            cert_dir,
            cloudflare_token,
            acme_email,
        )
    }

    fn provision_http01(
        &self,
        domain: &str,
        cert_dir: &std::path::Path,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError>;

    fn provision_http01_stepwise(
        &self,
        domain: &str,
        cert_dir: &std::path::Path,
        acme_email: Option<&str>,
        _on_step: &StepObserver<'_>,
    ) -> Result<String, DomainError> {
        self.provision_http01(domain, cert_dir, acme_email)
    }
}

/// Progress callback invoked by multi-step setup/apply pipelines.
pub type StepObserver<'a> =
    dyn Fn(&str, crate::lifecycle::JobStepStatus, Option<&str>) + Send + Sync + 'a;

/// Narrow cross-leaf port decoupling `dom-admin` from `dom-deploy` lifecycle & minimal setup.
pub trait SetupPort: Send + Sync {
    fn node_phase(&self) -> crate::lifecycle::NodePhase;
    fn setup_status(&self) -> Result<crate::api_dto::SetupStatusResponse, DomainError>;
    fn initialize_minimal(
        &self,
        req: &crate::api_dto::SetupInitRequest,
    ) -> Result<crate::api_dto::SetupInitResponse, DomainError>;
    fn execute_setup_stepwise(
        &self,
        req: &crate::api_dto::SetupInitRequest,
        on_step: &StepObserver<'_>,
    ) -> Result<crate::api_dto::SetupInitResponse, DomainError>;
}

/// Summary of one published stable release discovered from GitHub Releases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSummary {
    pub tag: String,
    pub version: String,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub url: String,
}

/// Result of checking upstream GitHub Releases against the running `nodectl` version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckReport {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub checked_at: u64,
    pub source: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub recent_releases: Vec<ReleaseSummary>,
}

/// Verified and staged release archive + binary ready for atomic WebUI publish and swap.
#[derive(Clone, Debug)]
pub struct StagedReleaseBundle {
    pub target_tag: String,
    pub target_version: String,
    pub stage_dir: PathBuf,
    pub archive_path: PathBuf,
    pub binary_path: PathBuf,
    pub binary_sha256: String,
}

/// Receipt recorded after backing up the previous binary and atomically installing the new one.
#[derive(Clone, Debug)]
pub struct BinarySwapReceipt {
    pub previous_binary_backup: Option<PathBuf>,
    pub installed_binary: PathBuf,
    pub previous_webui_target: Option<PathBuf>,
    pub previous_admin_unit_backup: Option<PathBuf>,
    pub previous_console_conf_backup: Option<PathBuf>,
    pub from_version: String,
    pub to_version: String,
    pub target_tag: String,
}

/// Narrow OS/supply-chain port for cryptographically verified online self-updates.
pub trait SelfUpdatePort: Send + Sync {
    fn check_update(&self, force: bool) -> Result<UpdateCheckReport, DomainError>;

    fn verify_and_stage_release(
        &self,
        target_tag: &str,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        on_step: &StepObserver<'_>,
    ) -> Result<StagedReleaseBundle, DomainError>;

    fn verify_and_stage_release_with_options(
        &self,
        target_tag: &str,
        _allow_downgrade: bool,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        on_step: &StepObserver<'_>,
    ) -> Result<StagedReleaseBundle, DomainError> {
        self.verify_and_stage_release(target_tag, config_dir, state_dir, on_step)
    }

    fn swap_binary_and_record_backup(
        &self,
        staged: &StagedReleaseBundle,
        static_root: &std::path::Path,
    ) -> Result<BinarySwapReceipt, DomainError>;

    fn schedule_restart_with_rollback(
        &self,
        receipt: &BinarySwapReceipt,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        stage_dir: &std::path::Path,
        static_root: &std::path::Path,
    ) -> Result<(), DomainError>;
}

/// Allowlisted bare-metal diagnostic probe kinds (zero arbitrary shell execution).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticProbeKind {
    HostInfo,
    Listeners,
    Routes,
    SystemdUnits,
    UnitFiles,
    AptRepos,
    TlsCerts,
    ConfigTest,
    LiveHandshake,
    FullSmoke,
}

impl DiagnosticProbeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostInfo => "host_info",
            Self::Listeners => "listeners",
            Self::Routes => "routes",
            Self::SystemdUnits => "systemd_units",
            Self::UnitFiles => "unit_files",
            Self::AptRepos => "apt_repos",
            Self::TlsCerts => "tls_certs",
            Self::ConfigTest => "config_test",
            Self::LiveHandshake => "live_handshake",
            Self::FullSmoke => "full_smoke",
        }
    }
}

/// Typed, allowlisted administrative recovery & inspection actions executed strictly via argv.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafeAdminAction {
    NginxTestAndReload,
    XrayConfigTest,
    DumpNftRules,
    InspectWarpRouting,
    VerifyAcmeCert,
    FlushShareCache,
}

impl SafeAdminAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NginxTestAndReload => "nginx_test_and_reload",
            Self::XrayConfigTest => "xray_config_test",
            Self::DumpNftRules => "dump_nft_rules",
            Self::InspectWarpRouting => "inspect_warp_routing",
            Self::VerifyAcmeCert => "verify_acme_cert",
            Self::FlushShareCache => "flush_share_cache",
        }
    }
}

/// Structured result of executing a typed `SafeAdminAction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SafeAdminActionResult {
    pub action: SafeAdminAction,
    pub ok: bool,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub summary: String,
    pub stdout: String,
    pub stderr: String,
    pub ran_at: u64,
}

/// Result of a single allowlisted diagnostic probe with redacted, bounded output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DiagnosticProbeResult {
    pub probe: String,
    pub ok: bool,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub summary: String,
    pub stdout: String,
    pub stderr: String,
}

/// Aggregated result returned by `POST /diagnostics/run` and `POST /diagnostics/probe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DiagnosticSuiteReport {
    pub probe: DiagnosticProbeKind,
    pub ok: bool,
    pub ran_at: u64,
    pub results: Vec<DiagnosticProbeResult>,
}

/// Bounded, redacted log tail returned by `GET /diagnostics/logs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DiagnosticLogReport {
    pub source: String,
    pub lines: Vec<String>,
    pub available_sources: Vec<String>,
}

/// Single Server-Sent Event payload emitted by `GET /diagnostics/logs/stream`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DiagnosticLogEvent {
    pub source: String,
    pub line: String,
    pub seq: u64,
    pub timestamp: u64,
}

/// Double-redacted diagnostic support bundle containing doctor summary, config, services, and logs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DiagnosticBundleReport {
    pub version: String,
    pub generated_at: u64,
    pub doctor_summary: DiagnosticSuiteReport,
    pub redacted_config: String,
    pub services_summary: String,
    pub logs: Vec<DiagnosticLogReport>,
}

/// Narrow OS observability & diagnostics port implemented strictly by `nodectl-sys-host`.
pub trait HostDiagnosticsPort: Send + Sync {
    fn read_logs(
        &self,
        source: &str,
        lines: usize,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        managed_units: &[String],
    ) -> Result<DiagnosticLogReport, DomainError>;

    fn run_probe(
        &self,
        probe: DiagnosticProbeKind,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        managed_units: &[String],
    ) -> Result<DiagnosticSuiteReport, DomainError>;

    fn run_safe_action(
        &self,
        action: SafeAdminAction,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
    ) -> Result<SafeAdminActionResult, DomainError>;

    fn build_bundle(
        &self,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        managed_units: &[String],
    ) -> Result<DiagnosticBundleReport, DomainError>;

    fn build_bundle_tar(&self, bundle: &DiagnosticBundleReport) -> Result<Vec<u8>, DomainError>;

    fn redact_lines(
        &self,
        lines: Vec<String>,
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
    ) -> Vec<String>;
}
