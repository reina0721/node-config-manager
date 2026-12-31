#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: multi-user / per-device browser-authenticated proxy access.
//!
//! Sole owner of `proxy-access/access.json` and `/proxy-access/*` HTTP routes. Zero direct
//! dependencies on `dom-share`, `dom-deploy`, or `dom-admin`; collaborates strictly through
//! `EnrollmentPort`, `UpgradeStatusPort`, `RenderContributor`, `LifecycleContributor`, and
//! `DowngradeFloorContributor`.

pub mod dto;
pub mod http;

pub use http::{ProxyAccessApiDoc, ProxyAccessHttpContributor};

use crate::dto::{
    BatchAccountInput, ProxyAccessActionResult, ProxyAccessData, ProxyAccountSummary,
    ProxyDeviceSummary,
};
use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, DowngradeFloorContributor, HealthCheck,
    HealthContributor, LifecycleContributor, RenderContributor, ValidatedConfig,
    catalogue::{
        Catalogue, Protocol, adapt_legacy_v1_to_catalogue, derive_ss2022_user_key,
        resolve_inbound_ss_method, seed_inbound_uuid,
    },
    ports::{
        ClientResetCycle, EnrolledClientView, EnrollmentPort, ProxyAuthMode, ProxyClientLookupPort,
        SubscriptionClientView, TrafficLedgerView, TrafficMeterPort, UpgradeStatusPort,
    },
    spi::RenderContext,
};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use nodectl_sys_store::ReleaseStore;
use rand::RngCore;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const PBKDF2_ITERATIONS: u32 = 120_000;
const MAX_BATCH_IMPORT: usize = 50;
const MIN_TTL_SECONDS: u64 = 60;
const MAX_TTL_SECONDS: u64 = 90 * 86_400;
const DEFAULT_TTL_SECONDS: u64 = 7 * 86_400;
const CLAIM_TTL_SECONDS: u64 = 600;
const MAX_EXTERNAL_LINKS: usize = 64;
const MAX_EXTERNAL_LINK_LEN: usize = 4096;
const URL_SAFE_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn generate_url_safe_token(len: usize) -> String {
    let mut raw = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    raw.into_iter()
        .map(|b| URL_SAFE_ALPHABET[(b & 0x3f) as usize] as char)
        .collect()
}

fn generate_sub_id() -> String {
    generate_url_safe_token(20)
}

fn generate_client_password() -> String {
    generate_url_safe_token(24)
}

fn generate_unique_sub_id(db: &ProxyAccessDb) -> String {
    loop {
        let candidate = generate_sub_id();
        if !db.accounts.values().any(|a| a.sub_id == candidate) {
            return candidate;
        }
    }
}

fn validate_sub_id(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if !(8..=64).contains(&trimmed.len())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(DomainError::validation(
            "sub_id must be 8..=64 URL-safe ASCII characters (A-Z, a-z, 0-9, -, _)",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_client_password(raw: &str) -> Result<String, DomainError> {
    if raw.is_empty() || raw.len() > 128 || raw.chars().any(char::is_control) {
        return Err(DomainError::validation(
            "client password must be 1..=128 characters without control characters",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_flow(raw: Option<&str>) -> Result<Option<String>, DomainError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if matches!(trimmed, "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
        return Ok(Some(trimmed.to_owned()));
    }
    Err(DomainError::validation(format!(
        "unsupported VLESS flow `{trimmed}`"
    )))
}

fn validate_external_links(links: &[String]) -> Result<Vec<String>, DomainError> {
    if links.len() > MAX_EXTERNAL_LINKS {
        return Err(DomainError::validation(format!(
            "external_links cannot exceed {MAX_EXTERNAL_LINKS} entries"
        )));
    }
    let mut out = Vec::with_capacity(links.len());
    for link in links {
        if link.chars().any(char::is_control) {
            return Err(DomainError::validation(
                "external_links must not contain control characters",
            ));
        }
        let trimmed = link.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_EXTERNAL_LINK_LEN {
            return Err(DomainError::validation(
                "external_links entries must be non-empty and <= 4096 characters",
            ));
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn deterministic_legacy_uuid(account_id: Uuid) -> Uuid {
    let hex_digest =
        digest_bytes(format!("nodectl:legacy-account-uuid:v1:{account_id}").as_bytes());
    let mut bytes = [0u8; 16];
    let _ = hex::decode_to_slice(&hex_digest[..32], &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn deterministic_legacy_password(account_id: Uuid) -> String {
    let hex_digest =
        digest_bytes(format!("nodectl:legacy-account-password:v1:{account_id}").as_bytes());
    hex_digest[..24].to_owned()
}

fn deterministic_legacy_sub_id(account_id: Uuid, salt: u32) -> String {
    let hex_digest =
        digest_bytes(format!("nodectl:legacy-account-sub:v1:{account_id}:{salt}").as_bytes());
    hex_digest[..20].to_owned()
}

fn default_legacy_auth_mode() -> ProxyAuthMode {
    ProxyAuthMode::DeviceClaim
}

fn default_device_limit() -> u32 {
    2
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAccount {
    pub id: Uuid,
    pub username: String,
    #[serde(default = "default_legacy_auth_mode")]
    pub auth_mode: ProxyAuthMode,
    #[serde(default)]
    pub password_salt: String,
    #[serde(default)]
    pub password_hash: String,
    #[serde(default = "default_pbkdf2_iterations")]
    pub iterations: u32,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_device_limit")]
    pub device_limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub uuid: Uuid,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub sub_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_ip: Option<u32>,
    #[serde(default)]
    pub start_after_first_use: bool,
    #[serde(default)]
    pub reset_cycle: ClientResetCycle,
    #[serde(default)]
    pub inbounds: BTreeSet<Uuid>,
    #[serde(default)]
    pub groups: BTreeSet<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_links: Vec<String>,
}

fn default_pbkdf2_iterations() -> u32 {
    600_000
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDevice {
    pub id: Uuid,
    pub account_id: Uuid,
    #[serde(default)]
    pub label: String,
    pub transit_uuid: Uuid,
    pub portal_uuid: Uuid,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSession {
    pub device_id: Uuid,
    pub account_id: Uuid,
    pub token_digest: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingClaim {
    pub request_id: Uuid,
    pub claim_key_digest: String,
    pub expires_at: u64,
    #[serde(default)]
    pub device_id: Option<Uuid>,
    #[serde(default)]
    pub bearer_digest: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyAccessDb {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub accounts: BTreeMap<Uuid, ProxyAccount>,
    pub devices: BTreeMap<Uuid, ProxyDevice>,
    #[serde(default)]
    pub sessions: BTreeMap<Uuid, DeviceSession>,
    #[serde(default)]
    pub claims: BTreeMap<Uuid, PendingClaim>,
}

/// Single pure eligibility predicate shared by Xray rendering, enrollment authentication,
/// session status checks, and client lookup.
///
/// An account is eligible iff it is not disabled, has not expired (`expires_at <= now_unix`),
/// and has not reached or exceeded a positive `quota_bytes` limit (`used_bytes >= quota_bytes`).
pub fn is_account_eligible(acct: &ProxyAccount, used_bytes: u64, now_unix: u64) -> bool {
    if acct.disabled {
        return false;
    }
    if acct.expires_at.is_some_and(|exp| exp <= now_unix) {
        return false;
    }
    if acct
        .quota_bytes
        .is_some_and(|quota| quota > 0 && used_bytes >= quota)
    {
        return false;
    }
    true
}

fn aggregate_account_usage(
    db: &ProxyAccessDb,
    ledger: &TrafficLedgerView,
) -> BTreeMap<Uuid, (u64, u64)> {
    let mut usage: BTreeMap<Uuid, (u64, u64)> = BTreeMap::new();
    for acct in db.accounts.values() {
        let client_key = format!("client:{}", acct.uuid);
        if let Some(counter) = ledger.devices.get(&client_key) {
            let entry = usage.entry(acct.id).or_default();
            entry.0 = entry.0.saturating_add(counter.up_bytes);
            entry.1 = entry.1.saturating_add(counter.down_bytes);
        }
    }
    for dev in db.devices.values() {
        if let Some(counter) = ledger.devices.get(&dev.id.to_string()) {
            let entry = usage.entry(dev.account_id).or_default();
            entry.0 = entry.0.saturating_add(counter.up_bytes);
            entry.1 = entry.1.saturating_add(counter.down_bytes);
        }
    }
    usage
}

pub struct ProxyAccessDomain {
    store: ReleaseStore,
    upgrade_status: Option<Arc<dyn UpgradeStatusPort>>,
    traffic_meter: Option<Arc<dyn TrafficMeterPort>>,
}

impl ProxyAccessDomain {
    pub fn new(store: ReleaseStore, upgrade_status: Option<Arc<dyn UpgradeStatusPort>>) -> Self {
        Self {
            store,
            upgrade_status,
            traffic_meter: None,
        }
    }

    pub fn with_traffic_meter(mut self, meter: Option<Arc<dyn TrafficMeterPort>>) -> Self {
        self.traffic_meter = meter;
        self
    }

    fn traffic_snapshot(&self, now: u64) -> TrafficLedgerView {
        self.traffic_meter
            .as_ref()
            .map(|m| m.snapshot(now))
            .unwrap_or_default()
    }

    /// Deterministic SHA-256 fingerprint of the currently eligible active client/device set
    /// evaluated at `now_unix` using the single `is_account_eligible` predicate and current
    /// `TrafficMeterPort` usage.
    pub fn eligible_active_fingerprint_at(&self, now_unix: u64) -> Result<String, DomainError> {
        let db = self.load()?;
        let ledger = self.traffic_snapshot(now_unix);
        let account_usage = aggregate_account_usage(&db, &ledger);
        let mut eligible_uuids = BTreeSet::new();

        for acct in db.accounts.values() {
            if acct.auth_mode != ProxyAuthMode::Direct {
                continue;
            }
            let (up, down) = account_usage.get(&acct.id).copied().unwrap_or((0, 0));
            if is_account_eligible(acct, up.saturating_add(down), now_unix) {
                eligible_uuids.insert(format!("client:{}", acct.uuid));
            }
        }

        if db.enabled {
            for dev in db.devices.values() {
                if !dev.active {
                    continue;
                }
                let Some(acct) = db.accounts.get(&dev.account_id) else {
                    continue;
                };
                let (up, down) = account_usage.get(&acct.id).copied().unwrap_or((0, 0));
                if is_account_eligible(acct, up.saturating_add(down), now_unix) {
                    eligible_uuids.insert(dev.transit_uuid.to_string());
                }
            }
        }

        if !db.enabled && eligible_uuids.is_empty() {
            return Ok(digest_bytes(b"proxy-access:disabled"));
        }

        let mut payload = String::from("proxy-access:enabled\n");
        for uuid in eligible_uuids {
            payload.push_str(&uuid);
            payload.push('\n');
        }
        Ok(digest_bytes(payload.as_bytes()))
    }

    fn db_path(&self) -> PathBuf {
        self.store.state_dir.join("proxy-access/access.json")
    }

    pub fn load(&self) -> Result<ProxyAccessDb, DomainError> {
        let path = self.db_path();
        if !path.exists() {
            return Ok(ProxyAccessDb {
                enabled: false,
                ttl_seconds: DEFAULT_TTL_SECONDS,
                ..Default::default()
            });
        }
        check_private(&path, false)?;
        let bytes = fs::read(&path).map_err(|e| DomainError::io("read access.json", e))?;
        let mut db: ProxyAccessDb = serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "corrupt proxy-access db").with_source(e)
        })?;
        if db.ttl_seconds == 0 {
            db.ttl_seconds = DEFAULT_TTL_SECONDS;
        }
        let mut seen_sub_ids = BTreeSet::new();
        for acct in db.accounts.values_mut() {
            if acct.uuid.is_nil() {
                acct.uuid = deterministic_legacy_uuid(acct.id);
            }
            if acct.password.is_empty() {
                acct.password = deterministic_legacy_password(acct.id);
            }
            if acct.auth_mode == ProxyAuthMode::DeviceClaim {
                if !acct.sub_id.is_empty() && !seen_sub_ids.insert(acct.sub_id.clone()) {
                    acct.sub_id.clear();
                }
            } else if acct.sub_id.is_empty() || !seen_sub_ids.insert(acct.sub_id.clone()) {
                let mut salt = 0u32;
                let mut candidate = deterministic_legacy_sub_id(acct.id, salt);
                while !seen_sub_ids.insert(candidate.clone()) {
                    salt = salt.saturating_add(1);
                    candidate = deterministic_legacy_sub_id(acct.id, salt);
                }
                acct.sub_id = candidate;
            }
        }
        Ok(db)
    }

    pub fn save(&self, db: &ProxyAccessDb) -> Result<(), DomainError> {
        if self
            .upgrade_status
            .as_ref()
            .is_some_and(|u| u.upgrade_pending())
        {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "proxy-access mutation blocked while release upgrade is pending",
            ));
        }
        private_dir(&self.store.state_dir.join("proxy-access"))?;
        let bytes = serde_json::to_vec_pretty(db).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode access.json").with_source(e)
        })?;
        atomic_write(&self.db_path(), &bytes)
    }

    fn hash_password(password: &str) -> (String, String, u32) {
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let mut derived = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(PBKDF2_ITERATIONS).expect("nonzero pbkdf2 iterations"),
            &salt,
            password.as_bytes(),
            &mut derived,
        );
        (hex::encode(salt), hex::encode(derived), PBKDF2_ITERATIONS)
    }

    #[cfg(test)]
    pub(crate) fn create_account(
        &self,
        username: &str,
        password: &str,
        device_limit: u32,
        quota_bytes: Option<u64>,
    ) -> Result<Uuid, DomainError> {
        let mut db = self.load()?;
        let clean = username.trim();
        if clean.is_empty()
            || clean.len() > 64
            || password.len() < 6
            || db.accounts.values().any(|a| a.username == clean)
        {
            return Err(DomainError::validation(
                "invalid or duplicate proxy-access username/password",
            ));
        }
        let (password_salt, password_hash, iterations) = Self::hash_password(password);
        let id = Uuid::new_v4();
        let sub_id = generate_unique_sub_id(&db);
        db.accounts.insert(
            id,
            ProxyAccount {
                id,
                username: clean.to_owned(),
                auth_mode: ProxyAuthMode::Direct,
                password_salt,
                password_hash,
                iterations,
                disabled: false,
                device_limit: device_limit.max(1),
                quota_bytes,
                expires_at: None,
                uuid: Uuid::new_v4(),
                password: validate_client_password(password)
                    .unwrap_or_else(|_| generate_client_password()),
                sub_id,
                flow: None,
                limit_ip: None,
                start_after_first_use: false,
                reset_cycle: ClientResetCycle::None,
                inbounds: BTreeSet::new(),
                groups: BTreeSet::new(),
                external_links: Vec::new(),
            },
        );
        self.save(&db)?;
        Ok(id)
    }

    pub fn register_device(&self, account_id: Uuid, label: &str) -> Result<Uuid, DomainError> {
        let mut db = self.load()?;
        if !db.accounts.contains_key(&account_id) {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                "proxy-access account not found",
            ));
        }
        let id = Uuid::new_v4();
        let clean_label = if label.trim().is_empty() {
            format!("device-{}", &id.simple().to_string()[..6])
        } else {
            label.trim().chars().take(64).collect()
        };
        db.devices.insert(
            id,
            ProxyDevice {
                id,
                account_id,
                label: clean_label,
                transit_uuid: Uuid::new_v4(),
                portal_uuid: Uuid::new_v4(),
                active: true,
            },
        );
        self.save(&db)?;
        Ok(id)
    }

    pub fn revoke_device(&self, device_id: Uuid) -> Result<(), DomainError> {
        let mut db = self.load()?;
        let device = db.devices.get_mut(&device_id).ok_or_else(|| {
            DomainError::new(ErrorCode::NotFound, "proxy-access device not found")
        })?;
        device.active = false;
        db.sessions.remove(&device_id);
        self.save(&db)
    }

    pub fn verify_password(account: &ProxyAccount, password: &str) -> bool {
        let Ok(salt) = hex::decode(&account.password_salt) else {
            return false;
        };
        let Ok(expected) = hex::decode(&account.password_hash) else {
            return false;
        };
        let iters = NonZeroU32::new(account.iterations.max(10_000))
            .unwrap_or_else(|| NonZeroU32::new(PBKDF2_ITERATIONS).unwrap());
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            password.as_bytes(),
            &expected,
        )
        .is_ok()
    }

    pub fn snapshot(&self) -> Result<ProxyAccessData, DomainError> {
        let db = self.load()?;
        let now = now_secs();
        let ledger = self.traffic_snapshot(now);
        let cfg_base_url = self
            .store
            .load_raw_inputs()
            .ok()
            .and_then(|(c, _)| {
                let has_override = c
                    .distribution
                    .as_ref()
                    .and_then(|d| d.public_base_url.as_deref())
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                if has_override || !c.node.domain.trim().is_empty() {
                    Some(c.public_subscription_base_url())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let active_sessions: BTreeMap<Uuid, &DeviceSession> = db
            .sessions
            .iter()
            .filter(|(_, s)| s.expires_at > now)
            .map(|(k, v)| (*k, v))
            .collect();

        let accounts = db
            .accounts
            .values()
            .map(|a| {
                let mut device_count = 0usize;
                let mut used_up_bytes = 0u64;
                let mut used_down_bytes = 0u64;
                let mut online_devices = 0u32;
                let client_key = format!("client:{}", a.uuid);
                if let Some(counter) = ledger.devices.get(&client_key) {
                    used_up_bytes = used_up_bytes.saturating_add(counter.up_bytes);
                    used_down_bytes = used_down_bytes.saturating_add(counter.down_bytes);
                    if counter.online {
                        online_devices = online_devices.saturating_add(1);
                    }
                }
                for d in db.devices.values().filter(|d| d.account_id == a.id) {
                    if d.active {
                        device_count += 1;
                    }
                    if let Some(counter) = ledger.devices.get(&d.id.to_string()) {
                        used_up_bytes = used_up_bytes.saturating_add(counter.up_bytes);
                        used_down_bytes = used_down_bytes.saturating_add(counter.down_bytes);
                        if counter.online {
                            online_devices = online_devices.saturating_add(1);
                        }
                    }
                }
                let acct_sessions = active_sessions
                    .values()
                    .filter(|s| s.account_id == a.id)
                    .count();
                let used_total = used_up_bytes.saturating_add(used_down_bytes);
                let effective_status = if a.disabled {
                    "disabled"
                } else if a.expires_at.is_some_and(|exp| exp <= now) {
                    "expired"
                } else if a.quota_bytes.is_some_and(|q| q > 0 && used_total >= q) {
                    "quota_exceeded"
                } else {
                    "active"
                }
                .to_owned();
                let sub_url = if a.sub_id.is_empty() {
                    None
                } else if cfg_base_url.trim().is_empty() {
                    Some(format!("/nodes/sub/{}", a.sub_id))
                } else {
                    Some(format!("{cfg_base_url}/nodes/sub/{}", a.sub_id))
                };
                ProxyAccountSummary {
                    id: a.id,
                    username: a.username.clone(),
                    auth_mode: a.auth_mode,
                    uuid: a.uuid,
                    password: a.password.clone(),
                    sub_id: a.sub_id.clone(),
                    sub_url,
                    flow: a.flow.clone(),
                    limit_ip: a.limit_ip,
                    start_after_first_use: a.start_after_first_use,
                    reset_cycle: a.reset_cycle,
                    disabled: a.disabled,
                    device_limit: a.device_limit,
                    quota_bytes: a.quota_bytes,
                    expires_at: a.expires_at,
                    used_up_bytes,
                    used_down_bytes,
                    online_devices,
                    effective_status,
                    inbounds: a.inbounds.iter().copied().collect(),
                    groups: a.groups.iter().copied().collect(),
                    external_links: a.external_links.clone(),
                    device_count,
                    active_sessions: acct_sessions,
                }
            })
            .collect();

        let devices = db
            .devices
            .values()
            .map(|d| {
                let counter = ledger.devices.get(&d.id.to_string());
                let used_up_bytes = counter.map_or(0, |c| c.up_bytes);
                let used_down_bytes = counter.map_or(0, |c| c.down_bytes);
                let last_active_at = counter.and_then(|c| c.last_active_at);
                let online = counter.is_some_and(|c| c.online);
                ProxyDeviceSummary {
                    id: d.id,
                    account_id: d.account_id,
                    label: d.label.clone(),
                    active: d.active,
                    session_expires_at: active_sessions.get(&d.id).map(|s| s.expires_at),
                    used_up_bytes,
                    used_down_bytes,
                    online,
                    last_active_at,
                }
            })
            .collect();

        Ok(ProxyAccessData {
            enabled: db.enabled,
            ttl_seconds: db.ttl_seconds,
            accounts,
            devices,
            active_session_count: active_sessions.len(),
        })
    }

    pub fn execute_action(
        &self,
        action: &str,
        payload: &Value,
    ) -> Result<ProxyAccessActionResult, DomainError> {
        let mut created_id: Option<Uuid> = None;
        let mut created_count: Option<usize> = None;

        match action {
            "enable" | "disable" | "set_config" => {
                let mut db = self.load()?;
                if action == "enable" {
                    db.enabled = true;
                } else if action == "disable" {
                    db.enabled = false;
                } else if let Some(en) = payload["enabled"].as_bool() {
                    db.enabled = en;
                }
                if let Some(ttl) = payload["ttl_seconds"].as_u64() {
                    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl) {
                        return Err(DomainError::validation(
                            "ttl_seconds must be between 60 and 7776000 (90 days)",
                        ));
                    }
                    db.ttl_seconds = ttl;
                }
                self.save(&db)?;
            }
            "create_account" => {
                let mut db = self.load()?;
                let username = payload["username"].as_str().unwrap_or_default().trim();
                if username.is_empty()
                    || username.len() > 64
                    || db.accounts.values().any(|a| a.username == username)
                {
                    return Err(DomainError::validation(
                        "invalid or duplicate proxy-access username",
                    ));
                }
                let auth_mode: ProxyAuthMode = match payload.get("auth_mode") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                        .map_err(|_| DomainError::validation("invalid auth_mode"))?,
                    _ => ProxyAuthMode::Direct,
                };
                let uuid: Uuid = match payload.get("uuid") {
                    Some(v) if !v.is_null() => {
                        let parsed: Uuid = serde_json::from_value(v.clone())
                            .map_err(|_| DomainError::validation("invalid account uuid"))?;
                        if parsed.is_nil() {
                            return Err(DomainError::validation("account uuid cannot be nil"));
                        }
                        parsed
                    }
                    _ => Uuid::new_v4(),
                };
                let sub_id = match payload.get("sub_id").and_then(Value::as_str) {
                    Some(raw) if !raw.trim().is_empty() => {
                        let valid = validate_sub_id(raw)?;
                        if db.accounts.values().any(|a| a.sub_id == valid) {
                            return Err(DomainError::validation("duplicate proxy-access sub_id"));
                        }
                        valid
                    }
                    _ => generate_unique_sub_id(&db),
                };
                let raw_password = payload["password"].as_str().unwrap_or_default();
                let (password_salt, password_hash, iterations, client_password) = match auth_mode {
                    ProxyAuthMode::Direct => {
                        if raw_password.is_empty() {
                            (
                                String::new(),
                                String::new(),
                                PBKDF2_ITERATIONS,
                                generate_client_password(),
                            )
                        } else {
                            let valid_pass = validate_client_password(raw_password)?;
                            if raw_password.len() >= 6 {
                                let (salt, hash, iters) = Self::hash_password(raw_password);
                                (salt, hash, iters, valid_pass)
                            } else {
                                (String::new(), String::new(), PBKDF2_ITERATIONS, valid_pass)
                            }
                        }
                    }
                    ProxyAuthMode::DeviceClaim => {
                        if raw_password.len() < 6 {
                            return Err(DomainError::validation(
                                "device_claim account requires a portal password of at least 6 characters",
                            ));
                        }
                        let (salt, hash, iters) = Self::hash_password(raw_password);
                        let proto_pass = payload
                            .get("protocol_password")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(validate_client_password)
                            .transpose()?
                            .unwrap_or_else(generate_client_password);
                        (salt, hash, iters, proto_pass)
                    }
                };
                let flow = validate_flow(payload.get("flow").and_then(Value::as_str))?;
                let limit_ip = payload
                    .get("limit_ip")
                    .and_then(Value::as_u64)
                    .and_then(|v| (v > 0).then_some(v as u32));
                let start_after_first_use =
                    payload["start_after_first_use"].as_bool().unwrap_or(false);
                let reset_cycle: ClientResetCycle = match payload.get("reset_cycle") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                        .map_err(|_| DomainError::validation("invalid reset_cycle"))?,
                    _ => ClientResetCycle::None,
                };
                let device_limit = payload["device_limit"].as_u64().unwrap_or(2) as u32;
                let quota_bytes = payload["quota_bytes"].as_u64();
                let expires_at = payload["expires_at"].as_u64();
                let inbounds: BTreeSet<Uuid> = match payload.get("inbounds") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                        .map_err(|_| DomainError::validation("invalid inbounds list"))?,
                    _ => BTreeSet::new(),
                };
                let groups: BTreeSet<Uuid> = match payload.get("groups") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                        .map_err(|_| DomainError::validation("invalid groups list"))?,
                    _ => BTreeSet::new(),
                };
                let external_links = match payload.get("external_links") {
                    Some(v) if !v.is_null() => {
                        let raw_links: Vec<String> = serde_json::from_value(v.clone())
                            .map_err(|_| DomainError::validation("invalid external_links list"))?;
                        validate_external_links(&raw_links)?
                    }
                    _ => Vec::new(),
                };
                let id = Uuid::new_v4();
                db.accounts.insert(
                    id,
                    ProxyAccount {
                        id,
                        username: username.to_owned(),
                        auth_mode,
                        password_salt,
                        password_hash,
                        iterations,
                        disabled: false,
                        device_limit: device_limit.max(1),
                        quota_bytes,
                        expires_at,
                        uuid,
                        password: client_password,
                        sub_id,
                        flow,
                        limit_ip,
                        start_after_first_use,
                        reset_cycle,
                        inbounds,
                        groups,
                        external_links,
                    },
                );
                self.save(&db)?;
                created_id = Some(id);
            }
            "batch_import" => {
                let items: Vec<BatchAccountInput> =
                    serde_json::from_value(payload["accounts"].clone()).map_err(|_| {
                        DomainError::validation("batch_import requires an `accounts` JSON array")
                    })?;
                if items.is_empty() || items.len() > MAX_BATCH_IMPORT {
                    return Err(DomainError::validation(
                        "batch_import accepts between 1 and 50 accounts",
                    ));
                }
                let mut db = self.load()?;
                let mut count = 0usize;
                for item in items {
                    let clean = item.username.trim();
                    if clean.is_empty()
                        || clean.len() > 64
                        || db.accounts.values().any(|a| a.username == clean)
                    {
                        return Err(DomainError::validation(format!(
                            "invalid or duplicate username `{clean}` in batch import"
                        )));
                    }
                    let uuid = match item.uuid {
                        Some(u) if u.is_nil() => {
                            return Err(DomainError::validation(
                                "account uuid cannot be nil in batch import",
                            ));
                        }
                        Some(u) => u,
                        None => Uuid::new_v4(),
                    };
                    let sub_id = match item.sub_id.as_deref() {
                        Some(raw) if !raw.trim().is_empty() => {
                            let valid = validate_sub_id(raw)?;
                            if db.accounts.values().any(|a| a.sub_id == valid) {
                                return Err(DomainError::validation(format!(
                                    "duplicate sub_id `{valid}` in batch import"
                                )));
                            }
                            valid
                        }
                        _ => generate_unique_sub_id(&db),
                    };
                    let flow = validate_flow(item.flow.as_deref())?;
                    let external_links = validate_external_links(&item.external_links)?;
                    let (salt, hash, iters, client_pass) = match item.auth_mode {
                        ProxyAuthMode::Direct => match item.password.as_deref() {
                            Some(p) if !p.is_empty() => {
                                let valid_pass = validate_client_password(p)?;
                                if p.len() >= 6 {
                                    let (s, h, i) = Self::hash_password(p);
                                    (s, h, i, valid_pass)
                                } else {
                                    (String::new(), String::new(), PBKDF2_ITERATIONS, valid_pass)
                                }
                            }
                            _ => (
                                String::new(),
                                String::new(),
                                PBKDF2_ITERATIONS,
                                generate_client_password(),
                            ),
                        },
                        ProxyAuthMode::DeviceClaim => {
                            let pass = item.password.as_deref().unwrap_or("123456");
                            let (s, h, i) = Self::hash_password(pass);
                            (s, h, i, generate_client_password())
                        }
                    };
                    let id = Uuid::new_v4();
                    db.accounts.insert(
                        id,
                        ProxyAccount {
                            id,
                            username: clean.to_owned(),
                            auth_mode: item.auth_mode,
                            password_salt: salt,
                            password_hash: hash,
                            iterations: iters,
                            disabled: false,
                            device_limit: item.device_limit.max(1),
                            quota_bytes: item.quota_bytes,
                            expires_at: item.expires_at,
                            uuid,
                            password: client_pass,
                            sub_id,
                            flow,
                            limit_ip: item.limit_ip.filter(|v| *v > 0),
                            start_after_first_use: item.start_after_first_use,
                            reset_cycle: item.reset_cycle,
                            inbounds: item.inbounds.into_iter().collect(),
                            groups: item.groups.into_iter().collect(),
                            external_links,
                        },
                    );
                    count += 1;
                }
                self.save(&db)?;
                created_count = Some(count);
            }
            "update_account" => {
                let id: Uuid = serde_json::from_value(payload["id"].clone())
                    .map_err(|_| DomainError::validation("invalid account id"))?;
                let mut db = self.load()?;
                if !db.accounts.contains_key(&id) {
                    return Err(DomainError::new(
                        ErrorCode::NotFound,
                        "proxy-access account not found",
                    ));
                }
                if let Some(raw_username) = payload.get("username").and_then(Value::as_str) {
                    let clean = raw_username.trim();
                    if clean.is_empty()
                        || clean.len() > 64
                        || db
                            .accounts
                            .iter()
                            .any(|(other_id, a)| *other_id != id && a.username == clean)
                    {
                        return Err(DomainError::validation(
                            "invalid or duplicate proxy-access username",
                        ));
                    }
                    if let Some(acct) = db.accounts.get_mut(&id) {
                        acct.username = clean.to_owned();
                    }
                }
                if let Some(raw_sub_id) = payload.get("sub_id").and_then(Value::as_str) {
                    let valid = validate_sub_id(raw_sub_id)?;
                    if db
                        .accounts
                        .iter()
                        .any(|(other_id, a)| *other_id != id && a.sub_id == valid)
                    {
                        return Err(DomainError::validation("duplicate proxy-access sub_id"));
                    }
                    if let Some(acct) = db.accounts.get_mut(&id) {
                        acct.sub_id = valid;
                    }
                } else if payload["rotate_sub_id"].as_bool() == Some(true) {
                    let fresh = generate_unique_sub_id(&db);
                    if let Some(acct) = db.accounts.get_mut(&id) {
                        acct.sub_id = fresh;
                    }
                }

                let acct = db.accounts.get_mut(&id).ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "proxy-access account not found")
                })?;
                if let Some(mode_val) = payload.get("auth_mode")
                    && !mode_val.is_null()
                {
                    let mode: ProxyAuthMode = serde_json::from_value(mode_val.clone())
                        .map_err(|_| DomainError::validation("invalid auth_mode"))?;
                    acct.auth_mode = mode;
                }
                if let Some(uuid_val) = payload.get("uuid")
                    && !uuid_val.is_null()
                {
                    let parsed: Uuid = serde_json::from_value(uuid_val.clone())
                        .map_err(|_| DomainError::validation("invalid account uuid"))?;
                    if parsed.is_nil() {
                        return Err(DomainError::validation("account uuid cannot be nil"));
                    }
                    acct.uuid = parsed;
                }
                if let Some(pass_str) = payload.get("password").and_then(Value::as_str)
                    && !pass_str.is_empty()
                {
                    acct.password = validate_client_password(pass_str)?;
                }
                if payload["clear_flow"].as_bool() == Some(true) {
                    acct.flow = None;
                } else if let Some(flow_val) = payload.get("flow") {
                    if flow_val.is_null() {
                        acct.flow = None;
                    } else {
                        acct.flow = validate_flow(flow_val.as_str())?;
                    }
                }
                if let Some(limit_val) = payload.get("limit_ip") {
                    if limit_val.is_null() {
                        acct.limit_ip = None;
                    } else if let Some(n) = limit_val.as_u64() {
                        acct.limit_ip = (n > 0).then_some(n as u32);
                    } else {
                        return Err(DomainError::validation("invalid limit_ip"));
                    }
                }
                if let Some(safu) = payload["start_after_first_use"].as_bool() {
                    acct.start_after_first_use = safu;
                }
                if let Some(cycle_val) = payload.get("reset_cycle")
                    && !cycle_val.is_null()
                {
                    acct.reset_cycle = serde_json::from_value(cycle_val.clone())
                        .map_err(|_| DomainError::validation("invalid reset_cycle"))?;
                }
                if let Some(disabled) = payload["disabled"].as_bool() {
                    acct.disabled = disabled;
                    if disabled {
                        db.sessions.retain(|_, s| s.account_id != id);
                    }
                }
                if let Some(limit) = payload["device_limit"].as_u64() {
                    acct.device_limit = (limit as u32).max(1);
                }
                if payload.get("quota_bytes").is_some() {
                    acct.quota_bytes = payload["quota_bytes"].as_u64();
                }
                if payload["clear_expires_at"].as_bool() == Some(true) {
                    acct.expires_at = None;
                } else if payload.get("expires_at").is_some() {
                    acct.expires_at = payload["expires_at"].as_u64();
                }
                if let Some(inbounds_val) = payload.get("inbounds")
                    && !inbounds_val.is_null()
                {
                    let inbounds: BTreeSet<Uuid> = serde_json::from_value(inbounds_val.clone())
                        .map_err(|_| DomainError::validation("invalid inbounds list"))?;
                    acct.inbounds = inbounds;
                }
                if let Some(groups_val) = payload.get("groups")
                    && !groups_val.is_null()
                {
                    let groups: BTreeSet<Uuid> = serde_json::from_value(groups_val.clone())
                        .map_err(|_| DomainError::validation("invalid groups list"))?;
                    acct.groups = groups;
                }
                if let Some(links_val) = payload.get("external_links")
                    && !links_val.is_null()
                {
                    let raw_links: Vec<String> = serde_json::from_value(links_val.clone())
                        .map_err(|_| DomainError::validation("invalid external_links list"))?;
                    acct.external_links = validate_external_links(&raw_links)?;
                }
                self.save(&db)?;
            }
            "reset_password" => {
                let id: Uuid = serde_json::from_value(payload["id"].clone())
                    .map_err(|_| DomainError::validation("invalid account id"))?;
                let password = payload["password"].as_str().unwrap_or_default();
                if password.len() < 6 {
                    return Err(DomainError::validation(
                        "password must be at least 6 characters",
                    ));
                }
                let mut db = self.load()?;
                let acct = db.accounts.get_mut(&id).ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "proxy-access account not found")
                })?;
                let (salt, hash, iters) = Self::hash_password(password);
                acct.password_salt = salt;
                acct.password_hash = hash;
                acct.iterations = iters;
                db.sessions.retain(|_, s| s.account_id != id);
                self.save(&db)?;
            }
            "delete_account" => {
                let id: Uuid = serde_json::from_value(payload["id"].clone())
                    .map_err(|_| DomainError::validation("invalid account id"))?;
                let mut db = self.load()?;
                if db.accounts.remove(&id).is_none() {
                    return Err(DomainError::new(
                        ErrorCode::NotFound,
                        "proxy-access account not found",
                    ));
                }
                db.devices.retain(|_, d| d.account_id != id);
                db.sessions.retain(|_, s| s.account_id != id);
                self.save(&db)?;
            }
            "register_device" => {
                let account_id: Uuid = serde_json::from_value(payload["account_id"].clone())
                    .map_err(|_| DomainError::validation("invalid account_id"))?;
                let label = payload["label"].as_str().unwrap_or_default();
                created_id = Some(self.register_device(account_id, label)?);
            }
            "revoke_device" => {
                let device_id: Uuid = serde_json::from_value(payload["device_id"].clone())
                    .map_err(|_| DomainError::validation("invalid device_id"))?;
                self.revoke_device(device_id)?;
            }
            "revoke_sessions" => {
                let mut db = self.load()?;
                if let Some(id_val) = payload.get("account_id")
                    && let Ok(account_id) = serde_json::from_value::<Uuid>(id_val.clone())
                {
                    db.sessions.retain(|_, s| s.account_id != account_id);
                } else {
                    db.sessions.clear();
                }
                self.save(&db)?;
            }
            "reset_account_traffic" => {
                let id: Uuid = serde_json::from_value(payload["id"].clone())
                    .map_err(|_| DomainError::validation("invalid account id"))?;
                let db = self.load()?;
                let acct = db.accounts.get(&id).ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "proxy-access account not found")
                })?;
                let mut device_ids: Vec<String> = db
                    .devices
                    .values()
                    .filter(|d| d.account_id == id)
                    .map(|d| d.id.to_string())
                    .collect();
                device_ids.push(format!("client:{}", acct.uuid));
                if let Some(meter) = self.traffic_meter.as_ref() {
                    meter.reset_devices(&device_ids)?;
                }
            }
            other => {
                return Err(DomainError::validation(format!(
                    "unsupported proxy-access action `{other}`"
                )));
            }
        }

        Ok(ProxyAccessActionResult {
            action: action.to_owned(),
            ok: true,
            id: created_id,
            created_count,
            state: self.snapshot()?,
        })
    }

    pub fn summary(&self) -> Result<Value, DomainError> {
        let snap = self.snapshot()?;
        serde_json::to_value(snap)
            .map_err(|e| DomainError::new(ErrorCode::Internal, "encode summary").with_source(e))
    }
}

impl DomainModule for ProxyAccessDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.proxy_access",
            depends_on: &["sys.store"],
            owned_state_paths: &["proxy-access/access.json"],
            managed_systemd_units: &["nodectl-proxy-access"],
            config_sections: &["auth_portal"],
        }
    }

    fn render(&self) -> Option<Arc<dyn RenderContributor>> {
        Some(Arc::new(ProxyAccessRenderer {
            store: self.store.clone(),
            traffic_meter: self.traffic_meter.clone(),
        }))
    }

    fn lifecycle(&self) -> Option<Arc<dyn LifecycleContributor>> {
        Some(Arc::new(ProxyAccessLifecycle))
    }

    fn health(&self) -> Option<Arc<dyn HealthContributor>> {
        Some(Arc::new(ProxyAccessHealth {
            store: self.store.clone(),
        }))
    }

    fn downgrade_floor(&self) -> Option<Arc<dyn DowngradeFloorContributor>> {
        Some(Arc::new(ProxyAccessDowngrade))
    }
}

struct ProxyAccessRenderer {
    store: ReleaseStore,
    traffic_meter: Option<Arc<dyn TrafficMeterPort>>,
}

fn vless_inbound_supports_vision_flow(inbound: &Value) -> bool {
    let network = inbound
        .get("streamSettings")
        .and_then(|s| s.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("raw");
    if !matches!(network, "raw" | "tcp") {
        return false;
    }
    let security = inbound
        .get("streamSettings")
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    matches!(security, "tls" | "reality")
}

/// Resolve the set of Catalogue inbound UUIDs an account is bound to.
///
/// Returns `None` when both `acct.inbounds` and `acct.groups` are empty, indicating wildcard
/// binding to ALL enabled inbounds.
fn resolve_account_bound_inbounds(
    acct: &ProxyAccount,
    config: Option<&Config>,
    catalogue: Option<&Catalogue>,
) -> Option<BTreeSet<Uuid>> {
    if acct.inbounds.is_empty() && acct.groups.is_empty() {
        return None;
    }
    let mut bound = acct.inbounds.clone();
    if let Some(cat) = catalogue {
        for group_id in &acct.groups {
            if let Some(group) = cat.groups.get(group_id)
                && group.enabled
            {
                bound.extend(group.inbounds.iter().copied());
                if let Some(cfg) = config {
                    for hid in &group.hosts {
                        if let Some(h) = cat.hosts.get(hid)
                            && let Some(target) = Catalogue::resolve_inbound_target(cfg, &h.inbound)
                            && let Ok(ib_uid) = Uuid::parse_str(&target.id)
                        {
                            bound.insert(ib_uid);
                        }
                    }
                }
            }
        }
    }
    Some(bound)
}

fn build_tag_to_inbound_map(catalogue: &Catalogue) -> BTreeMap<String, (Uuid, Protocol)> {
    let mut map = BTreeMap::new();
    for (ib_id, ib) in &catalogue.inbounds {
        let id_simple = ib_id.simple().to_string();
        let tag = ib
            .tag
            .clone()
            .unwrap_or_else(|| format!("managed-{id_simple}"));
        map.insert(tag.clone(), (*ib_id, ib.protocol));
        map.insert(format!("{tag}-ipv6"), (*ib_id, ib.protocol));
    }
    for (legacy_tag, slot, proto) in [
        ("vless-xhttp", "xhttp", Protocol::Xhttp),
        ("vless-ws", "ws", Protocol::Ws),
        ("vless-reality", "reality", Protocol::Reality),
    ] {
        let seed_id = seed_inbound_uuid(slot);
        map.entry(legacy_tag.to_owned()).or_insert((seed_id, proto));
        map.entry(format!("{legacy_tag}-ipv6"))
            .or_insert((seed_id, proto));
    }
    map
}

fn resolve_xray_ss_method(
    inbound: &Value,
    protocol: &str,
    validated: Option<&ValidatedConfig>,
    inbound_meta: Option<(Uuid, Protocol)>,
) -> String {
    if let Some(method) = inbound["settings"]["method"]
        .as_str()
        .filter(|m| !m.is_empty())
    {
        return method.to_owned();
    }
    if let (Some(v), Some((ib_id, ib_proto))) = (validated, inbound_meta) {
        return resolve_inbound_ss_method(v.secrets(), ib_id, ib_proto);
    }
    if protocol.contains("2022") {
        "2022-blake3-aes-128-gcm".to_owned()
    } else {
        "chacha20-ietf-poly1305".to_owned()
    }
}

impl ProxyAccessRenderer {
    #[cfg(test)]
    fn contribute_xray_with_version(
        &self,
        template_version: &str,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        self.contribute_xray_with_context(template_version, None, xray_json)
    }

    fn contribute_xray_with_context(
        &self,
        template_version: &str,
        validated: Option<&ValidatedConfig>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        let dom = ProxyAccessDomain::new(self.store.clone(), None)
            .with_traffic_meter(self.traffic_meter.clone());
        let Ok(db) = dom.load() else {
            return Ok(());
        };
        let now = now_secs();
        let ledger = dom.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);

        let active_direct_accounts: Vec<&ProxyAccount> = db
            .accounts
            .values()
            .filter(|a| a.auth_mode == ProxyAuthMode::Direct)
            .filter(|a| {
                let (up, down) = account_usage.get(&a.id).copied().unwrap_or((0, 0));
                is_account_eligible(a, up.saturating_add(down), now)
            })
            .collect();

        let active_devices: Vec<(&ProxyDevice, &ProxyAccount)> = if db.enabled {
            db.devices
                .values()
                .filter(|d| d.active)
                .filter_map(|d| {
                    db.accounts
                        .get(&d.account_id)
                        .filter(|a| {
                            let (up, down) = account_usage.get(&a.id).copied().unwrap_or((0, 0));
                            is_account_eligible(a, up.saturating_add(down), now)
                        })
                        .map(|a| (d, a))
                })
                .collect()
        } else {
            Vec::new()
        };

        if active_direct_accounts.is_empty() && active_devices.is_empty() {
            return Ok(());
        }

        let catalogue = validated.map(|v| adapt_legacy_v1_to_catalogue(v.config()));
        let tag_to_inbound = catalogue
            .as_ref()
            .map(build_tag_to_inbound_map)
            .unwrap_or_default();

        let config_ref = validated.map(ValidatedConfig::config);
        let direct_bindings: Vec<(&ProxyAccount, Option<BTreeSet<Uuid>>)> = active_direct_accounts
            .into_iter()
            .map(|acct| {
                (
                    acct,
                    resolve_account_bound_inbounds(acct, config_ref, catalogue.as_ref()),
                )
            })
            .collect();
        let device_bindings: Vec<(&ProxyDevice, &ProxyAccount, Option<BTreeSet<Uuid>>)> =
            active_devices
                .into_iter()
                .map(|(dev, acct)| {
                    (
                        dev,
                        acct,
                        resolve_account_bound_inbounds(acct, config_ref, catalogue.as_ref()),
                    )
                })
                .collect();

        let Some(inbounds) = xray_json["inbounds"].as_array_mut() else {
            return Ok(());
        };
        let stats_enabled = nodectl_render::xray_stats_enabled(template_version);

        for inbound in inbounds {
            let protocol = inbound["protocol"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !matches!(
                protocol.as_str(),
                "vless"
                    | "vmess"
                    | "trojan"
                    | "shadowsocks"
                    | "shadowsocks2022"
                    | "shadowsocks-2022"
            ) {
                continue;
            }

            let inbound_meta = inbound["tag"]
                .as_str()
                .and_then(|tag| tag_to_inbound.get(tag).copied());
            let inbound_id = inbound_meta.map(|(id, _)| id);

            let supports_vision =
                protocol == "vless" && vless_inbound_supports_vision_flow(inbound);
            let is_ss = matches!(
                protocol.as_str(),
                "shadowsocks" | "shadowsocks2022" | "shadowsocks-2022"
            );
            let ss_method = if is_ss {
                Some(resolve_xray_ss_method(
                    inbound,
                    &protocol,
                    validated,
                    inbound_meta,
                ))
            } else {
                None
            };

            if is_ss {
                if !inbound["settings"].is_object() {
                    inbound["settings"] = json!({});
                }
                if !inbound["settings"]["clients"].is_array() {
                    inbound["settings"]["clients"] = json!([]);
                }
            }

            let Some(clients) = inbound["settings"]["clients"].as_array_mut() else {
                continue;
            };
            let template_flow = clients.first().and_then(|c| c.get("flow").cloned());
            let mut existing_emails: BTreeSet<String> = clients
                .iter()
                .filter_map(|c| c.get("email").and_then(Value::as_str).map(str::to_owned))
                .collect();

            for (acct, bound_opt) in &direct_bindings {
                let bound = match bound_opt {
                    None => true,
                    Some(set) => inbound_id.is_some_and(|id| set.contains(&id)),
                };
                if !bound {
                    continue;
                }
                let email = format!("client:{}", acct.uuid);
                if !existing_emails.insert(email.clone()) {
                    continue;
                }
                let mut entry = match protocol.as_str() {
                    "vless" => {
                        let mut e = json!({
                            "id": acct.uuid.to_string(),
                            "email": email,
                        });
                        if supports_vision {
                            if let Some(flow) = acct.flow.as_deref().filter(|f| !f.is_empty()) {
                                e["flow"] = json!(flow);
                            } else if let Some(flow) = &template_flow {
                                e["flow"] = flow.clone();
                            }
                        }
                        e
                    }
                    "vmess" => json!({
                        "id": acct.uuid.to_string(),
                        "email": email,
                    }),
                    "trojan" => json!({
                        "password": acct.password,
                        "email": email,
                    }),
                    "shadowsocks" | "shadowsocks2022" | "shadowsocks-2022" => {
                        let method = ss_method.as_deref().unwrap_or("chacha20-ietf-poly1305");
                        if method.starts_with("2022-blake3-") {
                            let user_key = derive_ss2022_user_key(&acct.password, method);
                            json!({
                                "password": user_key,
                                "email": email,
                            })
                        } else {
                            json!({
                                "password": acct.password,
                                "method": method,
                                "email": email,
                            })
                        }
                    }
                    _ => continue,
                };
                if stats_enabled {
                    entry["level"] = json!(0);
                }
                clients.push(entry);
            }

            for (dev, acct, bound_opt) in &device_bindings {
                let bound = match bound_opt {
                    None => true,
                    Some(set) => inbound_id.is_some_and(|id| set.contains(&id)),
                };
                if !bound {
                    continue;
                }
                let email = if stats_enabled {
                    format!("device:{}", dev.id)
                } else {
                    format!("{}#{}", acct.username, dev.id.simple())
                };
                if !existing_emails.insert(email.clone()) {
                    continue;
                }
                let mut entry = match protocol.as_str() {
                    "vless" => {
                        let mut e = json!({
                            "id": dev.transit_uuid.to_string(),
                            "email": email,
                        });
                        if supports_vision && let Some(flow) = &template_flow {
                            e["flow"] = flow.clone();
                        }
                        e
                    }
                    "vmess" => json!({
                        "id": dev.transit_uuid.to_string(),
                        "email": email,
                    }),
                    "trojan" => json!({
                        "password": dev.transit_uuid.to_string(),
                        "email": email,
                    }),
                    "shadowsocks" | "shadowsocks2022" | "shadowsocks-2022" => {
                        let method = ss_method.as_deref().unwrap_or("chacha20-ietf-poly1305");
                        let dev_secret = dev.transit_uuid.to_string();
                        if method.starts_with("2022-blake3-") {
                            let user_key = derive_ss2022_user_key(&dev_secret, method);
                            json!({
                                "password": user_key,
                                "email": email,
                            })
                        } else {
                            json!({
                                "password": dev_secret,
                                "method": method,
                                "email": email,
                            })
                        }
                    }
                    _ => continue,
                };
                if stats_enabled {
                    entry["level"] = json!(0);
                }
                clients.push(entry);
            }
        }
        Ok(())
    }
}

impl RenderContributor for ProxyAccessRenderer {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }

    fn contribute_xray(
        &self,
        ctx: &RenderContext<'_>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        self.contribute_xray_with_context(ctx.template_version, Some(ctx.validated), xray_json)
    }
}

struct ProxyAccessLifecycle;
impl LifecycleContributor for ProxyAccessLifecycle {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }
}

struct ProxyAccessHealth {
    store: ReleaseStore,
}
impl HealthContributor for ProxyAccessHealth {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }
    fn check(&self, _config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        let dom = ProxyAccessDomain::new(self.store.clone(), None);
        let db = dom.load()?;
        if !db.enabled {
            return Ok(Vec::new());
        }
        let active_devices = db.devices.values().filter(|d| d.active).count();
        Ok(vec![
            HealthCheck::new(
                "proxy-access",
                true,
                format!(
                    "{} account(s), {} active device(s)",
                    db.accounts.len(),
                    active_devices
                ),
            )
            .with_check_id("proxy_access_accounts")
            .with_param("accounts", db.accounts.len().to_string())
            .with_param("active_devices", active_devices.to_string()),
        ])
    }
}

struct ProxyAccessDowngrade;
impl DowngradeFloorContributor for ProxyAccessDowngrade {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }
    fn minimum_version(&self, state_dir: &Path) -> Result<Option<(u32, u32, u32)>, DomainError> {
        if state_dir.join("proxy-access/access.json").exists() {
            Ok(Some((0, 7, 0)))
        } else {
            Ok(None)
        }
    }
}

impl EnrollmentPort for ProxyAccessDomain {
    fn claim_browser(
        &self,
        claim_key: &str,
        request_id: Uuid,
        _user_agent: Option<&str>,
    ) -> Result<Value, DomainError> {
        if claim_key.trim().is_empty() || request_id.is_nil() {
            return Err(DomainError::validation("invalid browser claim request"));
        }
        let mut db = self.load()?;
        let now = now_secs();
        db.claims.retain(|_, c| c.expires_at > now);
        db.claims.insert(
            request_id,
            PendingClaim {
                request_id,
                claim_key_digest: digest_bytes(claim_key.trim().as_bytes()),
                expires_at: now + CLAIM_TTL_SECONDS,
                device_id: None,
                bearer_digest: None,
            },
        );
        self.save(&db)?;
        Ok(json!({
            "request": request_id,
            "status": "ready",
            "expires_in": CLAIM_TTL_SECONDS,
        }))
    }

    fn claim_authenticate(
        &self,
        request_id: Uuid,
        username: &str,
        password: &str,
    ) -> Result<Value, DomainError> {
        let mut db = self.load()?;
        let now = now_secs();
        db.claims.retain(|_, c| c.expires_at > now);
        db.sessions.retain(|_, s| s.expires_at > now);
        if !db.claims.contains_key(&request_id) {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                "claim request missing or expired",
            ));
        }
        let acct = db
            .accounts
            .values()
            .find(|a| a.username == username.trim())
            .cloned()
            .ok_or_else(|| DomainError::new(ErrorCode::Unauthorized, "invalid credentials"))?;
        if acct.disabled || !Self::verify_password(&acct, password) {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid or disabled account credentials",
            ));
        }
        let ledger = self.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);
        let (used_up, used_down) = account_usage.get(&acct.id).copied().unwrap_or((0, 0));
        if !is_account_eligible(&acct, used_up.saturating_add(used_down), now) {
            return Err(DomainError::new(
                ErrorCode::Forbidden,
                "proxy-access account expired or quota exceeded",
            ));
        }
        let active_count = db
            .sessions
            .values()
            .filter(|s| s.account_id == acct.id)
            .count() as u32;
        if active_count >= acct.device_limit {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "account active device limit reached",
            ));
        }
        let device_id = Uuid::new_v4();
        db.devices.insert(
            device_id,
            ProxyDevice {
                id: device_id,
                account_id: acct.id,
                label: format!("claimed-{}", &device_id.simple().to_string()[..6]),
                transit_uuid: Uuid::new_v4(),
                portal_uuid: Uuid::new_v4(),
                active: true,
            },
        );
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let bearer = hex::encode(raw);
        let bearer_digest = digest_bytes(bearer.as_bytes());
        let expires_at = now + db.ttl_seconds;
        db.sessions.insert(
            device_id,
            DeviceSession {
                device_id,
                account_id: acct.id,
                token_digest: bearer_digest.clone(),
                expires_at,
            },
        );
        if let Some(claim) = db.claims.get_mut(&request_id) {
            claim.device_id = Some(device_id);
            claim.bearer_digest = Some(bearer_digest);
        }
        self.save(&db)?;
        Ok(json!({
            "request": request_id,
            "device_id": device_id,
            "bearer_token": bearer,
            "expires_at": expires_at,
            "status": "authenticated",
        }))
    }

    fn claim_install(
        &self,
        claim_key: &str,
        request_id: Uuid,
        client_name: &str,
    ) -> Result<Value, DomainError> {
        if claim_key.trim().is_empty() || request_id.is_nil() || client_name.trim().is_empty() {
            return Err(DomainError::validation("invalid install claim request"));
        }
        let mut db = self.load()?;
        let now = now_secs();
        let claim = db.claims.get(&request_id).cloned().ok_or_else(|| {
            DomainError::new(ErrorCode::NotFound, "claim request missing or expired")
        })?;
        if claim.expires_at <= now {
            return Err(DomainError::new(ErrorCode::Unauthorized, "claim expired"));
        }
        let candidate = digest_bytes(claim_key.trim().as_bytes());
        if !bool::from(
            claim
                .claim_key_digest
                .as_bytes()
                .ct_eq(candidate.as_bytes()),
        ) {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid claim key",
            ));
        }
        if let Some(dev_id) = claim.device_id
            && let Some(dev) = db.devices.get_mut(&dev_id)
        {
            dev.label = client_name.trim().chars().take(64).collect();
        }
        db.claims.remove(&request_id);
        self.save(&db)?;
        Ok(json!({
            "request": request_id,
            "device_id": claim.device_id,
            "client": client_name.trim(),
            "status": "claimed"
        }))
    }

    fn claim_status(&self, bearer_token: &str) -> Result<Value, DomainError> {
        if bearer_token.len() != 64 {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "missing or malformed device bearer token",
            ));
        }
        let db = self.load()?;
        let now = now_secs();
        let ledger = self.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);
        let candidate = digest_bytes(bearer_token.as_bytes());
        let found = db.sessions.values().find(|s| {
            s.expires_at > now
                && bool::from(s.token_digest.as_bytes().ct_eq(candidate.as_bytes()))
                && db.devices.get(&s.device_id).is_some_and(|d| d.active)
                && db.accounts.get(&s.account_id).is_some_and(|a| {
                    let (up, down) = account_usage.get(&a.id).copied().unwrap_or((0, 0));
                    is_account_eligible(a, up.saturating_add(down), now)
                })
        });
        match found {
            Some(sess) => Ok(json!({
                "active": true,
                "device_id": sess.device_id,
                "expires_at": sess.expires_at,
            })),
            None => Err(DomainError::new(
                ErrorCode::Unauthorized,
                "device session expired or revoked",
            )),
        }
    }
}

impl LifecycleContributor for ProxyAccessDomain {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }
}

impl DowngradeFloorContributor for ProxyAccessDomain {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }

    fn minimum_version(&self, state_dir: &Path) -> Result<Option<(u32, u32, u32)>, DomainError> {
        if state_dir.join("proxy-access/access.json").exists() {
            Ok(Some((0, 7, 0)))
        } else {
            Ok(None)
        }
    }
}

fn build_subscription_client_view(
    acct: &ProxyAccount,
    account_usage: &BTreeMap<Uuid, (u64, u64)>,
    now: u64,
) -> SubscriptionClientView {
    let (used_up_bytes, used_down_bytes) = account_usage.get(&acct.id).copied().unwrap_or((0, 0));
    let active = is_account_eligible(acct, used_up_bytes.saturating_add(used_down_bytes), now);
    SubscriptionClientView {
        account_id: acct.id,
        name: acct.username.clone(),
        auth_mode: acct.auth_mode,
        uuid: acct.uuid,
        password: acct.password.clone(),
        flow: acct.flow.clone(),
        sub_id: acct.sub_id.clone(),
        enabled: !acct.disabled,
        active,
        groups: acct.groups.iter().copied().collect(),
        inbounds: acct.inbounds.iter().copied().collect(),
        used_up_bytes,
        used_down_bytes,
        quota_bytes: acct.quota_bytes,
        expires_at: acct.expires_at,
        external_links: acct.external_links.clone(),
    }
}

impl ProxyClientLookupPort for ProxyAccessDomain {
    fn list_active_clients(&self) -> Result<Vec<EnrolledClientView>, DomainError> {
        let db = self.load()?;
        let now = now_secs();
        let ledger = self.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);
        let mut out = Vec::new();
        for dev in db.devices.values() {
            if !dev.active {
                continue;
            }
            let Some(acct) = db.accounts.get(&dev.account_id) else {
                continue;
            };
            let (used_up_bytes, used_down_bytes) =
                account_usage.get(&acct.id).copied().unwrap_or((0, 0));
            if !is_account_eligible(acct, used_up_bytes.saturating_add(used_down_bytes), now) {
                continue;
            }
            out.push(EnrolledClientView {
                device_id: dev.id,
                account_id: acct.id,
                username: acct.username.clone(),
                label: dev.label.clone(),
                transit_uuid: dev.transit_uuid,
                active: true,
                groups: acct.groups.iter().copied().collect(),
                used_up_bytes,
                used_down_bytes,
                quota_bytes: acct.quota_bytes,
                expires_at: acct.expires_at,
            });
        }
        Ok(out)
    }

    fn get_client(&self, device_id: Uuid) -> Result<Option<EnrolledClientView>, DomainError> {
        let db = self.load()?;
        let Some(dev) = db.devices.get(&device_id) else {
            return Ok(None);
        };
        let now = now_secs();
        let ledger = self.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);
        let (
            username,
            groups,
            acct_active,
            used_up_bytes,
            used_down_bytes,
            quota_bytes,
            expires_at,
        ) = match db.accounts.get(&dev.account_id) {
            Some(acct) => {
                let (up, down) = account_usage.get(&acct.id).copied().unwrap_or((0, 0));
                let eligible = is_account_eligible(acct, up.saturating_add(down), now);
                (
                    acct.username.clone(),
                    acct.groups.iter().copied().collect(),
                    eligible,
                    up,
                    down,
                    acct.quota_bytes,
                    acct.expires_at,
                )
            }
            None => (String::new(), Vec::new(), false, 0, 0, None, None),
        };
        Ok(Some(EnrolledClientView {
            device_id: dev.id,
            account_id: dev.account_id,
            username,
            label: dev.label.clone(),
            transit_uuid: dev.transit_uuid,
            active: dev.active && acct_active,
            groups,
            used_up_bytes,
            used_down_bytes,
            quota_bytes,
            expires_at,
        }))
    }

    fn get_client_by_sub_id(
        &self,
        sub_id: &str,
    ) -> Result<Option<SubscriptionClientView>, DomainError> {
        let trimmed = sub_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let db = self.load()?;
        let now = now_secs();
        let ledger = self.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);
        let found = db.accounts.values().fold(None, |acc, acct| {
            let matches = !acct.sub_id.is_empty()
                && bool::from(acct.sub_id.as_bytes().ct_eq(trimmed.as_bytes()));
            if matches { Some(acct) } else { acc }
        });
        Ok(found.map(|acct| build_subscription_client_view(acct, &account_usage, now)))
    }

    fn get_account_client(
        &self,
        account_id: Uuid,
    ) -> Result<Option<SubscriptionClientView>, DomainError> {
        let db = self.load()?;
        let Some(acct) = db.accounts.get(&account_id) else {
            return Ok(None);
        };
        let now = now_secs();
        let ledger = self.traffic_snapshot(now);
        let account_usage = aggregate_account_usage(&db, &ledger);
        Ok(Some(build_subscription_client_view(
            acct,
            &account_usage,
            now,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_account_device_enrollment_and_revocation_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = ProxyAccessDomain::new(store, None);

        dom.execute_action("enable", &json!({ "ttl_seconds": 3600 }))
            .unwrap();
        let acct_res = dom
            .execute_action(
                "create_account",
                &json!({ "username": "alice", "password": "s3cur3-passphrase", "device_limit": 2 }),
            )
            .unwrap();
        let acct_id = acct_res.id.unwrap();

        let req_id = Uuid::new_v4();
        dom.claim_browser("claim-key-1", req_id, None).unwrap();
        let auth = dom
            .claim_authenticate(req_id, "alice", "s3cur3-passphrase")
            .unwrap();
        let dev_id = Uuid::parse_str(auth["device_id"].as_str().unwrap()).unwrap();
        let bearer = auth["bearer_token"].as_str().unwrap();

        let st = dom.claim_status(bearer).unwrap();
        assert_eq!(st["active"], true);

        dom.claim_install("claim-key-1", req_id, "Alice Laptop")
            .unwrap();

        // Revoking device immediately invalidates active session!
        dom.revoke_device(dev_id).unwrap();
        assert!(dom.claim_status(bearer).is_err());

        // Batch import works up to 50 accounts
        let batch = dom
            .execute_action(
                "batch_import",
                &json!({ "accounts": [{ "username": "bob", "device_limit": 3 }] }),
            )
            .unwrap();
        assert_eq!(batch.created_count, Some(1));
        assert!(batch.state.accounts.iter().any(|a| a.id == acct_id));
    }

    #[test]
    fn quota_and_expiry_enforced_across_xray_enrollment_and_client_lookup() {
        use nodectl_contracts::ports::DeviceTrafficEntry;
        use std::sync::Mutex;

        struct FakeTrafficMeter {
            devices: Mutex<BTreeMap<String, DeviceTrafficEntry>>,
        }

        impl FakeTrafficMeter {
            fn new() -> Self {
                Self {
                    devices: Mutex::new(BTreeMap::new()),
                }
            }

            fn set(&self, dev_id: Uuid, up: u64, down: u64, online: bool) {
                self.devices.lock().unwrap().insert(
                    dev_id.to_string(),
                    DeviceTrafficEntry {
                        up_bytes: up,
                        down_bytes: down,
                        last_active_at: online.then(now_secs),
                        online,
                    },
                );
            }
        }

        impl TrafficMeterPort for FakeTrafficMeter {
            fn snapshot(&self, _now_unix: u64) -> TrafficLedgerView {
                TrafficLedgerView {
                    devices: self.devices.lock().unwrap().clone(),
                    reset_period: "none".to_owned(),
                    ..Default::default()
                }
            }

            fn reset_devices(&self, device_ids: &[String]) -> Result<(), DomainError> {
                let mut guard = self.devices.lock().unwrap();
                for id in device_ids {
                    guard.remove(id);
                }
                Ok(())
            }

            fn reset_stats(
                &self,
                _scope: Option<&str>,
                _reset_period: Option<&str>,
                device_ids: Option<&[String]>,
                now_unix: u64,
            ) -> Result<TrafficLedgerView, DomainError> {
                if let Some(ids) = device_ids {
                    self.reset_devices(ids)?;
                }
                Ok(self.snapshot(now_unix))
            }

            fn collect_once(&self) -> Result<TrafficLedgerView, DomainError> {
                Ok(self.snapshot(now_secs()))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let meter = Arc::new(FakeTrafficMeter::new());
        let dom = ProxyAccessDomain::new(store.clone(), None)
            .with_traffic_meter(Some(Arc::clone(&meter) as Arc<dyn TrafficMeterPort>));
        dom.execute_action("enable", &json!({})).unwrap();

        let active_id = dom
            .execute_action(
                "create_account",
                &json!({ "username": "active_u", "auth_mode": "device_claim", "password": "password123", "quota_bytes": 1000 }),
            )
            .unwrap()
            .id
            .unwrap();
        let active_dev = dom.register_device(active_id, "phone").unwrap();

        let expired_id = dom
            .execute_action(
                "create_account",
                &json!({ "username": "expired_u", "auth_mode": "device_claim", "password": "password123", "expires_at": 1 }),
            )
            .unwrap()
            .id
            .unwrap();
        let expired_dev = dom.register_device(expired_id, "laptop").unwrap();

        let over_id = dom
            .execute_action(
                "create_account",
                &json!({ "username": "over_u", "auth_mode": "device_claim", "password": "password123", "quota_bytes": 500 }),
            )
            .unwrap()
            .id
            .unwrap();
        // Enroll a session for over_u BEFORE it exceeds quota so we can verify claim_status rejects it after!
        let req_over_ok = Uuid::new_v4();
        dom.claim_browser("ck-over", req_over_ok, None).unwrap();
        let auth_over = dom
            .claim_authenticate(req_over_ok, "over_u", "password123")
            .unwrap();
        let over_dev = Uuid::parse_str(auth_over["device_id"].as_str().unwrap()).unwrap();
        let over_bearer = auth_over["bearer_token"].as_str().unwrap().to_owned();
        assert!(dom.claim_status(&over_bearer).is_ok());

        // Seed traffic meter: active_dev uses 100B (under 1000B), over_dev uses 600B (over 500B)
        meter.set(active_dev, 40, 60, true);
        meter.set(over_dev, 300, 300, true);

        // 1. Snapshot reflects effective_status and online_devices
        let snap = dom.snapshot().unwrap();
        let find_acct = |u: &str| snap.accounts.iter().find(|a| a.username == u).unwrap();
        assert_eq!(find_acct("active_u").effective_status, "active");
        assert_eq!(find_acct("active_u").used_up_bytes, 40);
        assert_eq!(find_acct("active_u").used_down_bytes, 60);
        assert_eq!(find_acct("active_u").online_devices, 1);
        assert_eq!(find_acct("expired_u").effective_status, "expired");
        assert_eq!(find_acct("over_u").effective_status, "quota_exceeded");

        // 2. EnrollmentPort::claim_authenticate rejects expired and over-quota accounts
        let req_exp = Uuid::new_v4();
        dom.claim_browser("ck-exp", req_exp, None).unwrap();
        assert!(
            dom.claim_authenticate(req_exp, "expired_u", "password123")
                .is_err(),
            "expired account must be rejected by claim_authenticate"
        );
        let req_over2 = Uuid::new_v4();
        dom.claim_browser("ck-over2", req_over2, None).unwrap();
        assert!(
            dom.claim_authenticate(req_over2, "over_u", "password123")
                .is_err(),
            "over-quota account must be rejected by claim_authenticate"
        );

        // 3. EnrollmentPort::claim_status rejects previously-issued session once quota is exceeded
        assert!(
            dom.claim_status(&over_bearer).is_err(),
            "over-quota account session must be rejected by claim_status"
        );

        // 4. ProxyClientLookupPort excludes expired and over-quota accounts
        let listed = dom.list_active_clients().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].device_id, active_dev);
        assert_eq!(listed[0].used_up_bytes, 40);
        assert_eq!(listed[0].used_down_bytes, 60);
        assert_eq!(listed[0].quota_bytes, Some(1000));
        assert!(!dom.get_client(expired_dev).unwrap().unwrap().active);
        assert!(!dom.get_client(over_dev).unwrap().unwrap().active);
        assert!(dom.get_client(active_dev).unwrap().unwrap().active);

        // 5. Render v6 Xray clients: ONLY active_dev is injected, with email="device:<uuid>" and level=0
        let renderer = ProxyAccessRenderer {
            store: store.clone(),
            traffic_meter: Some(Arc::clone(&meter) as Arc<dyn TrafficMeterPort>),
        };
        let mut xray = json!({
            "inbounds": [
                { "protocol": "vless", "settings": { "clients": [] } }
            ]
        });
        renderer
            .contribute_xray_with_version("6", &mut xray)
            .unwrap();
        let clients = xray["inbounds"][0]["settings"]["clients"]
            .as_array()
            .unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["email"], format!("device:{active_dev}"));
        assert_eq!(clients[0]["level"], 0);

        // 6. Reset account traffic clears quota_exceeded back to active across all surfaces
        dom.execute_action("reset_account_traffic", &json!({ "id": over_id }))
            .unwrap();
        let snap2 = dom.snapshot().unwrap();
        assert_eq!(
            snap2
                .accounts
                .iter()
                .find(|a| a.username == "over_u")
                .unwrap()
                .effective_status,
            "active"
        );
        assert!(dom.claim_status(&over_bearer).is_ok());
        assert!(dom.get_client(over_dev).unwrap().unwrap().active);
    }

    #[test]
    fn eligible_active_fingerprint_changes_deterministically_on_quota_and_expiry_crossing() {
        use nodectl_contracts::ports::DeviceTrafficEntry;
        use std::sync::Mutex;

        struct FakeTrafficMeter {
            devices: Mutex<BTreeMap<String, DeviceTrafficEntry>>,
        }

        impl FakeTrafficMeter {
            fn new() -> Self {
                Self {
                    devices: Mutex::new(BTreeMap::new()),
                }
            }
            fn set(&self, dev: Uuid, up: u64, down: u64) {
                self.devices.lock().unwrap().insert(
                    dev.to_string(),
                    DeviceTrafficEntry {
                        up_bytes: up,
                        down_bytes: down,
                        last_active_at: Some(10_000),
                        online: true,
                    },
                );
            }
        }

        impl TrafficMeterPort for FakeTrafficMeter {
            fn snapshot(&self, _now_unix: u64) -> TrafficLedgerView {
                TrafficLedgerView {
                    devices: self.devices.lock().unwrap().clone(),
                    ..Default::default()
                }
            }
            fn reset_devices(&self, device_ids: &[String]) -> Result<(), DomainError> {
                let mut g = self.devices.lock().unwrap();
                for id in device_ids {
                    g.remove(id);
                }
                Ok(())
            }
            fn reset_stats(
                &self,
                _scope: Option<&str>,
                _reset_period: Option<&str>,
                _device_ids: Option<&[String]>,
                now_unix: u64,
            ) -> Result<TrafficLedgerView, DomainError> {
                self.devices.lock().unwrap().clear();
                Ok(self.snapshot(now_unix))
            }
            fn collect_once(&self) -> Result<TrafficLedgerView, DomainError> {
                Ok(self.snapshot(now_secs()))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let meter = Arc::new(FakeTrafficMeter::new());
        let dom = ProxyAccessDomain::new(store, None)
            .with_traffic_meter(Some(Arc::clone(&meter) as Arc<dyn TrafficMeterPort>));
        dom.execute_action("enable", &json!({})).unwrap();

        let quota_acct = dom
            .execute_action(
                "create_account",
                &json!({ "username": "quota_u", "password": "password123", "quota_bytes": 1_000 }),
            )
            .unwrap()
            .id
            .unwrap();
        let quota_dev = dom.register_device(quota_acct, "phone").unwrap();

        let expiry_acct = dom
            .execute_action(
                "create_account",
                &json!({ "username": "expiry_u", "password": "password123", "expires_at": 20_000 }),
            )
            .unwrap()
            .id
            .unwrap();
        let _expiry_dev = dom.register_device(expiry_acct, "laptop").unwrap();

        // Under quota (999 < 1000) and before expiry (19_999 < 20_000): both accounts eligible.
        meter.set(quota_dev, 500, 499);
        let fp_initial = dom.eligible_active_fingerprint_at(19_999).unwrap();
        assert_eq!(
            fp_initial,
            dom.eligible_active_fingerprint_at(19_999).unwrap(),
            "fingerprint must be deterministic for identical eligibility state"
        );

        // Crossing quota_bytes (500 + 500 == 1000) changes fingerprint deterministically.
        meter.set(quota_dev, 500, 500);
        let fp_after_quota = dom.eligible_active_fingerprint_at(19_999).unwrap();
        assert_ne!(
            fp_initial, fp_after_quota,
            "crossing quota_bytes must change eligible active fingerprint"
        );
        assert_eq!(
            fp_after_quota,
            dom.eligible_active_fingerprint_at(19_999).unwrap()
        );

        // Crossing expires_at (now_unix == 20_000) evicts expiry_u and changes fingerprint again.
        let fp_after_expiry = dom.eligible_active_fingerprint_at(20_000).unwrap();
        assert_ne!(
            fp_after_quota, fp_after_expiry,
            "clock passing expires_at must change eligible active fingerprint"
        );
        assert_eq!(
            fp_after_expiry,
            dom.eligible_active_fingerprint_at(20_001).unwrap()
        );
    }

    #[test]
    fn v7_render_injects_device_transit_uuid_into_all_vless_inbounds() {
        use nodectl_contracts::{
            Secrets, ValidatedConfig,
            catalogue::{Catalogue, Inbound, Listener, Protocol, Security, Transport},
            config::{
                Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp,
                Website, Ws, Xhttp,
            },
        };

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = ProxyAccessDomain::new(store.clone(), None);
        dom.execute_action("enable", &json!({})).unwrap();
        let acct = dom.create_account("alice", "password123", 2, None).unwrap();
        let dev_id = dom.register_device(acct, "phone").unwrap();
        let db = dom.load().unwrap();
        let transit_uuid = db.devices.get(&dev_id).unwrap().transit_uuid.to_string();

        let custom_vless_id = Uuid::new_v4();
        let custom_trojan_id = Uuid::new_v4();
        let mut cat = Catalogue::default();
        cat.inbounds.insert(
            custom_vless_id,
            Inbound {
                remark: "custom-vless".into(),
                protocol: Protocol::Vless,
                path: "/assets/custom/ws".into(),
                port: 0,
                enabled: true,
                transport: Some(Transport::Ws),
                security: Some(Security::Tls),
                listener: Some(Listener::SharedHttps),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("custom-vless-ws".into()),
                uds_socket: None,
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        );
        cat.inbounds.insert(
            custom_trojan_id,
            Inbound {
                remark: "custom-trojan".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 10443,
                enabled: true,
                transport: Some(Transport::Raw),
                security: Some(Security::Tls),
                listener: Some(Listener::Dedicated),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("custom-trojan".into()),
                uds_socket: None,
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        );

        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: Some(cat),
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors = vec![dom.render().unwrap()];
        let rendered = nodectl_render::render_xray(&validated, &contributors, "7").unwrap();
        let inbounds = rendered["inbounds"].as_array().unwrap();

        let vless_inbounds: Vec<&Value> = inbounds
            .iter()
            .filter(|ib| ib["protocol"].as_str() == Some("vless"))
            .collect();
        // 3 materialized default VLESS inbounds + 1 custom VLESS inbound = 4
        assert_eq!(vless_inbounds.len(), 4);
        let expected_email = format!("device:{dev_id}");
        for ib in vless_inbounds {
            let clients = ib["settings"]["clients"].as_array().unwrap();
            let dev_client = clients
                .iter()
                .find(|c| c["id"].as_str() == Some(transit_uuid.as_str()))
                .unwrap_or_else(|| {
                    panic!(
                        "VLESS inbound `{}` missing device transit_uuid",
                        ib["tag"].as_str().unwrap_or("<unknown>")
                    )
                });
            assert_eq!(dev_client["email"].as_str(), Some(expected_email.as_str()));
            assert_eq!(dev_client["level"].as_u64(), Some(0));
        }
    }

    #[test]
    fn legacy_access_json_deserializes_as_device_claim_with_auto_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let legacy_acct_id = Uuid::new_v4();
        let legacy_dev_id = Uuid::new_v4();
        let legacy_json = json!({
            "enabled": true,
            "ttl_seconds": 3600,
            "accounts": {
                legacy_acct_id.to_string(): {
                    "id": legacy_acct_id,
                    "username": "legacy_alice",
                    "password_salt": "00112233445566778899aabbccddeeff",
                    "password_hash": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    "iterations": 120000,
                    "disabled": false,
                    "device_limit": 2,
                    "quota_bytes": null,
                    "groups": []
                }
            },
            "devices": {
                legacy_dev_id.to_string(): {
                    "id": legacy_dev_id,
                    "account_id": legacy_acct_id,
                    "label": "legacy-phone",
                    "transit_uuid": Uuid::new_v4(),
                    "portal_uuid": Uuid::new_v4(),
                    "active": true
                }
            },
            "sessions": {},
            "claims": {}
        });
        let access_dir = tmp.path().join("state/proxy-access");
        fs::create_dir_all(&access_dir).unwrap();
        fs::write(
            access_dir.join("access.json"),
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let dom = ProxyAccessDomain::new(store, None);
        let db1 = dom.load().unwrap();
        let db2 = dom.load().unwrap();
        let acct1 = db1.accounts.get(&legacy_acct_id).unwrap();
        let acct2 = db2.accounts.get(&legacy_acct_id).unwrap();
        assert_eq!(acct1.auth_mode, ProxyAuthMode::DeviceClaim);
        assert!(!acct1.uuid.is_nil());
        assert!(acct1.password.len() >= 16);
        assert!(acct1.sub_id.is_empty());
        assert!(acct1.inbounds.is_empty());
        assert!(acct1.external_links.is_empty());
        // P1-2: Repeated read-only load() calls must be 100% deterministic
        assert_eq!(acct1.uuid, acct2.uuid);
        assert_eq!(acct1.password, acct2.password);
        assert_eq!(acct1.sub_id, acct2.sub_id);
    }

    #[test]
    fn direct_client_creation_without_web_password_and_validation_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = ProxyAccessDomain::new(store, None);

        // Create Direct client with ZERO password supplied (no web portal password required!)
        let res = dom
            .execute_action(
                "create_account",
                &json!({
                    "username": "direct_bob",
                    "flow": "xtls-rprx-vision",
                    "limit_ip": 3,
                    "start_after_first_use": true,
                    "reset_cycle": "monthly",
                    "external_links": ["vless://example@1.2.3.4:443#backup"]
                }),
            )
            .unwrap();
        let id = res.id.unwrap();
        let db = dom.load().unwrap();
        let acct = db.accounts.get(&id).unwrap();
        assert_eq!(acct.auth_mode, ProxyAuthMode::Direct);
        assert!(acct.password_hash.is_empty());
        assert!(acct.password_salt.is_empty());
        assert!(!acct.uuid.is_nil());
        assert!(acct.password.len() >= 16);
        assert!((16..=24).contains(&acct.sub_id.len()));
        assert_eq!(acct.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(acct.limit_ip, Some(3));
        assert!(acct.start_after_first_use);
        assert_eq!(acct.reset_cycle, ClientResetCycle::Monthly);
        assert_eq!(
            acct.external_links,
            vec!["vless://example@1.2.3.4:443#backup".to_owned()]
        );

        // Snapshot exposes new fields including sub_url
        let summary = res.state.accounts.iter().find(|a| a.id == id).unwrap();
        assert_eq!(summary.auth_mode, ProxyAuthMode::Direct);
        assert_eq!(summary.sub_id, acct.sub_id);
        assert_eq!(
            summary.sub_url.as_deref(),
            Some(format!("/nodes/sub/{}", acct.sub_id).as_str())
        );

        // Duplicate sub_id is rejected
        assert!(
            dom.execute_action(
                "create_account",
                &json!({
                    "username": "direct_dup",
                    "sub_id": acct.sub_id
                }),
            )
            .is_err()
        );

        // Nil UUID is rejected
        assert!(
            dom.execute_action(
                "create_account",
                &json!({
                    "username": "direct_nil",
                    "uuid": Uuid::nil()
                }),
            )
            .is_err()
        );

        // Control chars in external_links are rejected
        assert!(
            dom.execute_action(
                "create_account",
                &json!({
                    "username": "direct_bad_link",
                    "external_links": ["vless://ok\nInjectedHeader: bad"]
                }),
            )
            .is_err()
        );

        // Update account works without requiring a web password
        let updated = dom
            .execute_action(
                "update_account",
                &json!({
                    "id": id,
                    "limit_ip": 5,
                    "reset_cycle": "weekly",
                    "rotate_sub_id": true
                }),
            )
            .unwrap();
        let after = updated.state.accounts.iter().find(|a| a.id == id).unwrap();
        assert_eq!(after.limit_ip, Some(5));
        assert_eq!(after.reset_cycle, ClientResetCycle::Weekly);
        assert_ne!(after.sub_id, acct.sub_id);
    }

    #[test]
    fn multi_protocol_xray_compilation_and_group_inbound_resolution() {
        use nodectl_contracts::{
            Secrets, ValidatedConfig,
            catalogue::{
                Catalogue, Group, Inbound, Listener, Protocol, Security, Transport, VlessFlow,
            },
            config::{
                Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp,
                Website, Ws, Xhttp,
            },
        };

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = ProxyAccessDomain::new(store.clone(), None);

        let vless_tcp_reality_id = Uuid::new_v4();
        let vless_xhttp_id = Uuid::new_v4();
        let vmess_ws_id = Uuid::new_v4();
        let trojan_tcp_id = Uuid::new_v4();
        let ss_legacy_id = Uuid::new_v4();
        let ss2022_id = Uuid::new_v4();
        let group_id = Uuid::new_v4();

        let make_ib = |remark: &str,
                       tag: &str,
                       protocol: Protocol,
                       path: &str,
                       port: u16,
                       transport: Transport,
                       security: Security,
                       listener: Listener,
                       flow: Option<VlessFlow>| Inbound {
            remark: remark.into(),
            protocol,
            path: path.into(),
            port,
            enabled: true,
            transport: Some(transport),
            security: Some(security),
            listener: Some(listener),
            xhttp_mode: None,
            flow,
            vless_encryption: None,
            fallback_parent: None,
            expires: None,
            tunnel: None,
            tun: None,
            sniffing: None,
            tag: Some(tag.into()),
            uds_socket: None,
            reality_server_names: None,
            reality_target: None,
            xver: None,
            listen: None,
            sniffing_override: None,
            route_only: None,
            stream_extra: None,
            sniffing_metadata_only: None,
            sniffing_domains_excluded: Vec::new(),
            sniffing_ips_excluded: Vec::new(),
            protocol_settings: None,
            transport_settings: None,
            security_settings: None,
        };

        let mut cat = Catalogue {
            materialized_builtins: true,
            ..Default::default()
        };
        cat.inbounds.insert(
            vless_tcp_reality_id,
            make_ib(
                "vless-tcp-reality",
                "ib-vless-tcp-reality",
                Protocol::Vless,
                "",
                20443,
                Transport::Raw,
                Security::Reality,
                Listener::Dedicated,
                Some(VlessFlow::Vision),
            ),
        );
        cat.inbounds.insert(
            vless_xhttp_id,
            make_ib(
                "vless-xhttp",
                "ib-vless-xhttp",
                Protocol::Vless,
                "/assets/custom/stream/",
                0,
                Transport::Xhttp,
                Security::Tls,
                Listener::SharedHttps,
                None,
            ),
        );
        cat.inbounds.insert(
            vmess_ws_id,
            make_ib(
                "vmess-ws",
                "ib-vmess-ws",
                Protocol::Vmess,
                "/assets/custom/events",
                0,
                Transport::Ws,
                Security::Tls,
                Listener::SharedHttps,
                None,
            ),
        );
        cat.inbounds.insert(
            trojan_tcp_id,
            make_ib(
                "trojan-tcp",
                "ib-trojan-tcp",
                Protocol::Trojan,
                "",
                21443,
                Transport::Raw,
                Security::Tls,
                Listener::Dedicated,
                None,
            ),
        );
        cat.inbounds.insert(
            ss_legacy_id,
            make_ib(
                "ss-legacy",
                "ib-ss-legacy",
                Protocol::Shadowsocks,
                "",
                22443,
                Transport::Raw,
                Security::None,
                Listener::Dedicated,
                None,
            ),
        );
        cat.inbounds.insert(
            ss2022_id,
            make_ib(
                "ss2022",
                "ib-ss2022",
                Protocol::Shadowsocks2022,
                "",
                23443,
                Transport::Raw,
                Security::None,
                Listener::Dedicated,
                None,
            ),
        );
        cat.groups.insert(
            group_id,
            Group {
                name: "vip-group".into(),
                description: String::new(),
                enabled: true,
                inbounds: BTreeSet::from([trojan_tcp_id]),
                hosts: BTreeSet::new(),
            },
        );

        // Account 1: wildcard (empty inbounds & groups) -> bound to ALL enabled inbounds
        let all_id = dom
            .execute_action(
                "create_account",
                &json!({
                    "username": "wildcard_user",
                    "flow": "xtls-rprx-vision"
                }),
            )
            .unwrap()
            .id
            .unwrap();

        // Account 2: bound to vless_tcp_reality_id directly + trojan_tcp_id via group_id
        let scoped_id = dom
            .execute_action(
                "create_account",
                &json!({
                    "username": "scoped_user",
                    "inbounds": [vless_tcp_reality_id],
                    "groups": [group_id]
                }),
            )
            .unwrap()
            .id
            .unwrap();

        let db = dom.load().unwrap();
        let all_acct = db.accounts.get(&all_id).unwrap();
        let scoped_acct = db.accounts.get(&scoped_id).unwrap();
        let all_email = format!("client:{}", all_acct.uuid);
        let scoped_email = format!("client:{}", scoped_acct.uuid);

        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: BTreeMap::from([("chrome".into(), 5)]),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: Some(cat),
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors = vec![dom.render().unwrap()];
        let mut rendered = nodectl_render::render_xray(&validated, &contributors, "7").unwrap();

        // Calling contribute_xray a second time must NOT duplicate emails!
        let ctx = RenderContext {
            validated: &validated,
            template_version: "7",
        };
        dom.render()
            .unwrap()
            .contribute_xray(&ctx, &mut rendered)
            .unwrap();

        let inbounds = rendered["inbounds"].as_array().unwrap();
        let find_ib = |tag: &str| {
            inbounds
                .iter()
                .find(|ib| ib["tag"].as_str() == Some(tag))
                .unwrap()
        };

        // 1. VLESS TCP/REALITY: both wildcard_user and scoped_user injected WITH vision flow
        let tcp_clients = find_ib("ib-vless-tcp-reality")["settings"]["clients"]
            .as_array()
            .unwrap();
        assert_eq!(
            tcp_clients
                .iter()
                .filter(|c| c["email"].as_str() == Some(all_email.as_str()))
                .count(),
            1,
            "duplicate email guard failed"
        );
        let all_tcp = tcp_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(all_email.as_str()))
            .unwrap();
        assert_eq!(
            all_tcp["id"].as_str(),
            Some(all_acct.uuid.to_string().as_str())
        );
        assert_eq!(all_tcp["flow"].as_str(), Some("xtls-rprx-vision"));
        let scoped_tcp = tcp_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(scoped_email.as_str()))
            .unwrap();
        assert_eq!(scoped_tcp["flow"].as_str(), Some("xtls-rprx-vision"));

        // 2. VLESS XHTTP: wildcard_user injected WITHOUT flow (even though acct.flow is vision!),
        //    scoped_user NOT injected
        let xhttp_clients = find_ib("ib-vless-xhttp")["settings"]["clients"]
            .as_array()
            .unwrap();
        let all_xhttp = xhttp_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(all_email.as_str()))
            .unwrap();
        assert!(
            all_xhttp.get("flow").is_none(),
            "XHTTP VLESS inbound must NEVER receive vision flow"
        );
        assert!(
            !xhttp_clients
                .iter()
                .any(|c| c["email"].as_str() == Some(scoped_email.as_str()))
        );

        // 3. VMess WS: wildcard_user injected with id + email, scoped_user NOT injected
        let vmess_clients = find_ib("ib-vmess-ws")["settings"]["clients"]
            .as_array()
            .unwrap();
        let all_vmess = vmess_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(all_email.as_str()))
            .unwrap();
        assert_eq!(
            all_vmess["id"].as_str(),
            Some(all_acct.uuid.to_string().as_str())
        );
        assert!(
            !vmess_clients
                .iter()
                .any(|c| c["email"].as_str() == Some(scoped_email.as_str()))
        );

        // 4. Trojan TCP: BOTH wildcard_user and scoped_user (via group!) injected with password
        let trojan_clients = find_ib("ib-trojan-tcp")["settings"]["clients"]
            .as_array()
            .unwrap();
        let all_trojan = trojan_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(all_email.as_str()))
            .unwrap();
        assert_eq!(
            all_trojan["password"].as_str(),
            Some(all_acct.password.as_str())
        );
        let scoped_trojan = trojan_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(scoped_email.as_str()))
            .unwrap();
        assert_eq!(
            scoped_trojan["password"].as_str(),
            Some(scoped_acct.password.as_str())
        );

        // 5. Legacy Shadowsocks: wildcard_user injected with password + method + email
        let ss_clients = find_ib("ib-ss-legacy")["settings"]["clients"]
            .as_array()
            .unwrap();
        let all_ss = ss_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(all_email.as_str()))
            .unwrap();
        assert_eq!(
            all_ss["password"].as_str(),
            Some(all_acct.password.as_str())
        );
        assert_eq!(all_ss["method"].as_str(), Some("chacha20-ietf-poly1305"));

        // 6. Shadowsocks-2022: wildcard_user injected with derived SIP022 user key
        let ss2022_clients = find_ib("ib-ss2022")["settings"]["clients"]
            .as_array()
            .unwrap();
        let all_ss2022 = ss2022_clients
            .iter()
            .find(|c| c["email"].as_str() == Some(all_email.as_str()))
            .unwrap();
        let expected_key = derive_ss2022_user_key(&all_acct.password, "2022-blake3-aes-128-gcm");
        assert_eq!(all_ss2022["password"].as_str(), Some(expected_key.as_str()));
        assert!(all_ss2022.get("method").is_none());
    }

    #[test]
    fn subscription_client_lookup_by_sub_id_and_account_id_with_traffic() {
        use nodectl_contracts::ports::DeviceTrafficEntry;
        use std::sync::Mutex;

        struct FakeMeter(Mutex<BTreeMap<String, DeviceTrafficEntry>>);
        impl TrafficMeterPort for FakeMeter {
            fn snapshot(&self, _now_unix: u64) -> TrafficLedgerView {
                TrafficLedgerView {
                    devices: self.0.lock().unwrap().clone(),
                    ..Default::default()
                }
            }
            fn reset_devices(&self, device_ids: &[String]) -> Result<(), DomainError> {
                let mut g = self.0.lock().unwrap();
                for id in device_ids {
                    g.remove(id);
                }
                Ok(())
            }
            fn reset_stats(
                &self,
                _scope: Option<&str>,
                _reset_period: Option<&str>,
                _device_ids: Option<&[String]>,
                now_unix: u64,
            ) -> Result<TrafficLedgerView, DomainError> {
                Ok(self.snapshot(now_unix))
            }
            fn collect_once(&self) -> Result<TrafficLedgerView, DomainError> {
                Ok(self.snapshot(now_secs()))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let meter = Arc::new(FakeMeter(Mutex::new(BTreeMap::new())));
        let dom = ProxyAccessDomain::new(store, None)
            .with_traffic_meter(Some(Arc::clone(&meter) as Arc<dyn TrafficMeterPort>));

        let ib_id = Uuid::new_v4();
        let grp_id = Uuid::new_v4();
        let acct_id = dom
            .execute_action(
                "create_account",
                &json!({
                    "username": "sub_alice",
                    "quota_bytes": 10_000,
                    "inbounds": [ib_id],
                    "groups": [grp_id],
                    "external_links": ["trojan://pass@edge.example.com:443#ext"]
                }),
            )
            .unwrap()
            .id
            .unwrap();
        let db = dom.load().unwrap();
        let acct = db.accounts.get(&acct_id).unwrap();

        meter.0.lock().unwrap().insert(
            format!("client:{}", acct.uuid),
            DeviceTrafficEntry {
                up_bytes: 1200,
                down_bytes: 3400,
                last_active_at: Some(now_secs()),
                online: true,
            },
        );

        let by_sub = dom
            .get_client_by_sub_id(&acct.sub_id)
            .unwrap()
            .expect("must resolve by sub_id");
        assert_eq!(by_sub.account_id, acct_id);
        assert_eq!(by_sub.name, "sub_alice");
        assert_eq!(by_sub.auth_mode, ProxyAuthMode::Direct);
        assert_eq!(by_sub.uuid, acct.uuid);
        assert_eq!(by_sub.password, acct.password);
        assert_eq!(by_sub.sub_id, acct.sub_id);
        assert!(by_sub.enabled);
        assert!(by_sub.active);
        assert_eq!(by_sub.used_up_bytes, 1200);
        assert_eq!(by_sub.used_down_bytes, 3400);
        assert_eq!(by_sub.quota_bytes, Some(10_000));
        assert_eq!(by_sub.inbounds, vec![ib_id]);
        assert_eq!(by_sub.groups, vec![grp_id]);
        assert_eq!(
            by_sub.external_links,
            vec!["trojan://pass@edge.example.com:443#ext".to_owned()]
        );

        let by_acct = dom
            .get_account_client(acct_id)
            .unwrap()
            .expect("must resolve by account_id");
        assert_eq!(by_acct, by_sub);
        assert!(
            dom.get_client_by_sub_id("nonexistent_token")
                .unwrap()
                .is_none()
        );

        // Direct client-links builder returns zero-header /nodes/sub/{sub_id} URLs for all formats
        let links = crate::http::build_direct_sub_links(
            acct.id,
            acct.id,
            acct.username.clone(),
            acct.auth_mode,
            &acct.sub_id,
            "node.example.com",
        );
        let base = format!("https://node.example.com/nodes/sub/{}", acct.sub_id);
        assert_eq!(links.url, base);
        assert_eq!(links.base64_url, format!("{base}?format=base64"));
        assert_eq!(links.mihomo_url, format!("{base}?format=mihomo"));
        assert_eq!(
            links.mihomo_weighted_url,
            format!("{base}?format=mihomo-weighted")
        );
        assert_eq!(links.singbox_url, format!("{base}?format=singbox"));
        assert_eq!(links.xray_url, format!("{base}?format=xray"));
        assert_eq!(links.html_url, format!("{base}?format=html"));
        assert!(links.qr_svg.is_some());
    }

    #[test]
    fn group_hosts_only_binding_resolves_inbound_for_xray_injection() {
        use nodectl_contracts::{
            catalogue::{
                Catalogue, Format, Group, Host, HostSecurity, Inbound, IpVersion, Listener,
                Protocol, Security, Transport,
            },
            config::{
                Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp,
                Website, Ws, Xhttp,
            },
        };

        let trojan_ib_id = Uuid::new_v4();
        let trojan_host_id = Uuid::new_v4();
        let hosts_only_group_id = Uuid::new_v4();

        let mut cat = Catalogue {
            materialized_builtins: true,
            ..Default::default()
        };
        cat.inbounds.insert(
            trojan_ib_id,
            Inbound {
                remark: "trojan-via-host-group".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 24443,
                enabled: true,
                transport: Some(Transport::Raw),
                security: Some(Security::Tls),
                listener: Some(Listener::Dedicated),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("ib-trojan-host-group".into()),
                uds_socket: None,
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        );
        cat.hosts.insert(
            trojan_host_id,
            Host {
                remark: "edge-trojan".into(),
                description: String::new(),
                node: "local".into(),
                inbound: trojan_ib_id.to_string(),
                addresses: vec!["node.example.com".into()],
                port: 24443,
                tags: Vec::new(),
                enabled: true,
                sni: String::new(),
                alpn: Vec::new(),
                host_header: String::new(),
                path: String::new(),
                fingerprint: String::new(),
                order: 1,
                mihomo_ip_version: IpVersion::Dual,
                mihomo_udp: true,
                formats: BTreeSet::from([Format::Xray, Format::Mihomo]),
                security: HostSecurity::Same,
                weight: 1,
                xhttp_mode: None,
                reality_spider_x: None,
                reality_public_key: None,
                reality_short_id: None,
                pinned_peer_cert_sha256: None,
                mux_enabled: None,
                hidden: false,
                remark_template: None,
                xhttp_extra: None,
                ech_config_list: None,
            },
        );
        cat.groups.insert(
            hosts_only_group_id,
            Group {
                name: "hosts-only-group".into(),
                description: String::new(),
                enabled: true,
                inbounds: BTreeSet::new(),
                hosts: BTreeSet::from([trojan_host_id]),
            },
        );

        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: BTreeMap::from([("chrome".into(), 5)]),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: Some(cat.clone()),
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };

        let acct = ProxyAccount {
            id: Uuid::new_v4(),
            username: "host_group_user".into(),
            auth_mode: ProxyAuthMode::Direct,
            password_salt: String::new(),
            password_hash: String::new(),
            iterations: PBKDF2_ITERATIONS,
            disabled: false,
            device_limit: 2,
            quota_bytes: None,
            expires_at: None,
            uuid: Uuid::new_v4(),
            password: "secret".into(),
            sub_id: "sub_host_group".into(),
            flow: None,
            limit_ip: None,
            start_after_first_use: false,
            reset_cycle: ClientResetCycle::None,
            inbounds: BTreeSet::new(),
            groups: BTreeSet::from([hosts_only_group_id]),
            external_links: Vec::new(),
        };

        let resolved = resolve_account_bound_inbounds(&acct, Some(&cfg), Some(&cat)).unwrap();
        assert!(
            resolved.contains(&trojan_ib_id),
            "hosts-only group must resolve its host's inbound UUID"
        );
    }
}
