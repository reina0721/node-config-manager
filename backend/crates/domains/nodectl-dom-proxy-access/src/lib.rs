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
    HealthContributor, LifecycleContributor, RenderContributor,
    ports::{EnrolledClientView, EnrollmentPort, ProxyClientLookupPort, UpgradeStatusPort},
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
    collections::BTreeMap,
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAccount {
    pub id: Uuid,
    pub username: String,
    pub password_salt: String,
    pub password_hash: String,
    #[serde(default = "default_pbkdf2_iterations")]
    pub iterations: u32,
    pub disabled: bool,
    pub device_limit: u32,
    pub quota_bytes: Option<u64>,
    #[serde(default)]
    pub groups: Vec<Uuid>,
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

pub struct ProxyAccessDomain {
    store: ReleaseStore,
    upgrade_status: Option<Arc<dyn UpgradeStatusPort>>,
}

impl ProxyAccessDomain {
    pub fn new(store: ReleaseStore, upgrade_status: Option<Arc<dyn UpgradeStatusPort>>) -> Self {
        Self {
            store,
            upgrade_status,
        }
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

    pub fn create_account(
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
        db.accounts.insert(
            id,
            ProxyAccount {
                id,
                username: clean.to_owned(),
                password_salt,
                password_hash,
                iterations,
                disabled: false,
                device_limit: device_limit.max(1),
                quota_bytes,
                groups: Vec::new(),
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
                let device_count = db
                    .devices
                    .values()
                    .filter(|d| d.account_id == a.id && d.active)
                    .count();
                let acct_sessions = active_sessions
                    .values()
                    .filter(|s| s.account_id == a.id)
                    .count();
                ProxyAccountSummary {
                    id: a.id,
                    username: a.username.clone(),
                    disabled: a.disabled,
                    device_limit: a.device_limit,
                    quota_bytes: a.quota_bytes,
                    groups: a.groups.clone(),
                    device_count,
                    active_sessions: acct_sessions,
                }
            })
            .collect();

        let devices = db
            .devices
            .values()
            .map(|d| ProxyDeviceSummary {
                id: d.id,
                account_id: d.account_id,
                label: d.label.clone(),
                active: d.active,
                session_expires_at: active_sessions.get(&d.id).map(|s| s.expires_at),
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
                let username = payload["username"].as_str().unwrap_or_default();
                let password = payload["password"].as_str().unwrap_or_default();
                let device_limit = payload["device_limit"].as_u64().unwrap_or(2) as u32;
                let quota_bytes = payload["quota_bytes"].as_u64();
                let groups: Vec<Uuid> = match payload.get("groups") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                        .map_err(|_| DomainError::validation("invalid groups list"))?,
                    _ => Vec::new(),
                };
                let id = self.create_account(username, password, device_limit, quota_bytes)?;
                if !groups.is_empty() {
                    let mut db = self.load()?;
                    if let Some(acct) = db.accounts.get_mut(&id) {
                        acct.groups = groups;
                    }
                    self.save(&db)?;
                }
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
                    let pass = item.password.as_deref().unwrap_or("123456");
                    let (salt, hash, iters) = Self::hash_password(pass);
                    let id = Uuid::new_v4();
                    db.accounts.insert(
                        id,
                        ProxyAccount {
                            id,
                            username: clean.to_owned(),
                            password_salt: salt,
                            password_hash: hash,
                            iterations: iters,
                            disabled: false,
                            device_limit: item.device_limit.max(1),
                            quota_bytes: None,
                            groups: Vec::new(),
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
                let acct = db.accounts.get_mut(&id).ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "proxy-access account not found")
                })?;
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
                if let Some(groups_val) = payload.get("groups")
                    && !groups_val.is_null()
                {
                    let groups: Vec<Uuid> = serde_json::from_value(groups_val.clone())
                        .map_err(|_| DomainError::validation("invalid groups list"))?;
                    acct.groups = groups;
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
}

impl RenderContributor for ProxyAccessRenderer {
    fn id(&self) -> &'static str {
        "dom.proxy_access"
    }

    fn contribute_xray(
        &self,
        _ctx: &RenderContext<'_>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        let dom = ProxyAccessDomain::new(self.store.clone(), None);
        let Ok(db) = dom.load() else {
            return Ok(());
        };
        if !db.enabled {
            return Ok(());
        }
        let active_devices: Vec<(&ProxyDevice, &ProxyAccount)> = db
            .devices
            .values()
            .filter(|d| d.active)
            .filter_map(|d| {
                db.accounts
                    .get(&d.account_id)
                    .filter(|a| !a.disabled)
                    .map(|a| (d, a))
            })
            .collect();
        if active_devices.is_empty() {
            return Ok(());
        }
        let Some(inbounds) = xray_json["inbounds"].as_array_mut() else {
            return Ok(());
        };
        for inbound in inbounds {
            if inbound["protocol"].as_str() != Some("vless") {
                continue;
            }
            if let Some(clients) = inbound["settings"]["clients"].as_array_mut() {
                let template_flow = clients.first().and_then(|c| c.get("flow").cloned());
                for (dev, acct) in &active_devices {
                    let mut entry = json!({
                        "id": dev.transit_uuid.to_string(),
                        "email": format!("{}#{}", acct.username, dev.id.simple()),
                    });
                    if let Some(flow) = &template_flow {
                        entry["flow"] = flow.clone();
                    }
                    clients.push(entry);
                }
            }
        }
        Ok(())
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
        Ok(vec![HealthCheck {
            component: "proxy-access".into(),
            ok: true,
            summary: format!(
                "{} account(s), {} active device(s)",
                db.accounts.len(),
                active_devices
            ),
        }])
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
        let candidate = digest_bytes(bearer_token.as_bytes());
        let found = db.sessions.values().find(|s| {
            s.expires_at > now
                && bool::from(s.token_digest.as_bytes().ct_eq(candidate.as_bytes()))
                && db.devices.get(&s.device_id).is_some_and(|d| d.active)
                && db.accounts.get(&s.account_id).is_some_and(|a| !a.disabled)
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

impl ProxyClientLookupPort for ProxyAccessDomain {
    fn list_active_clients(&self) -> Result<Vec<EnrolledClientView>, DomainError> {
        let db = self.load()?;
        let mut out = Vec::new();
        for dev in db.devices.values() {
            if !dev.active {
                continue;
            }
            let Some(acct) = db.accounts.get(&dev.account_id) else {
                continue;
            };
            if acct.disabled {
                continue;
            }
            out.push(EnrolledClientView {
                device_id: dev.id,
                account_id: acct.id,
                username: acct.username.clone(),
                label: dev.label.clone(),
                transit_uuid: dev.transit_uuid,
                active: true,
                groups: acct.groups.clone(),
            });
        }
        Ok(out)
    }

    fn get_client(&self, device_id: Uuid) -> Result<Option<EnrolledClientView>, DomainError> {
        let db = self.load()?;
        let Some(dev) = db.devices.get(&device_id) else {
            return Ok(None);
        };
        let (username, groups, acct_active) = match db.accounts.get(&dev.account_id) {
            Some(acct) => (acct.username.clone(), acct.groups.clone(), !acct.disabled),
            None => (String::new(), Vec::new(), false),
        };
        Ok(Some(EnrolledClientView {
            device_id: dev.id,
            account_id: dev.account_id,
            username,
            label: dev.label.clone(),
            transit_uuid: dev.transit_uuid,
            active: dev.active && acct_active,
            groups,
        }))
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
}
