#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: multi-user / per-device browser-authenticated proxy access.
//!
//! Zero direct dependencies on `dom-share`, `dom-deploy`, or `dom-admin`; collaborates across
//! boundaries exclusively through `EnrollmentPort`, `UpgradeStatusPort`, `RuntimeAdapter`, and
//! `DowngradeFloorContributor`.

use nodectl_contracts::{
    DowngradeFloorContributor, LifecycleContributor,
    ports::{EnrollmentPort, UpgradeStatusPort},
};
use nodectl_kernel::{
    DomainError, ErrorCode,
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
};
use uuid::Uuid;

const PBKDF2_ITERATIONS: u32 = 600_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAccount {
    pub id: Uuid,
    pub username: String,
    pub password_salt: String,
    pub password_hash: String,
    pub disabled: bool,
    pub device_limit: u32,
    pub quota_bytes: Option<u64>,
    #[serde(default)]
    pub groups: Vec<Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDevice {
    pub id: Uuid,
    pub account_id: Uuid,
    pub transit_uuid: Uuid,
    pub portal_uuid: Uuid,
    pub active: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyAccessDb {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub accounts: BTreeMap<Uuid, ProxyAccount>,
    pub devices: BTreeMap<Uuid, ProxyDevice>,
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
                ttl_seconds: 86_400,
                ..Default::default()
            });
        }
        check_private(&path, false)?;
        let bytes = fs::read(&path).map_err(|e| DomainError::io("read access.json", e))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "corrupt proxy-access db").with_source(e)
        })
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

    pub fn create_account(
        &self,
        username: &str,
        password: &str,
        device_limit: u32,
        quota_bytes: Option<u64>,
    ) -> Result<Uuid, DomainError> {
        let mut db = self.load()?;
        if username.trim().is_empty()
            || username.len() > 64
            || password.len() < 8
            || db.accounts.values().any(|a| a.username == username)
        {
            return Err(DomainError::validation(
                "invalid or duplicate proxy-access username/password",
            ));
        }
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
        let id = Uuid::new_v4();
        db.accounts.insert(
            id,
            ProxyAccount {
                id,
                username: username.to_owned(),
                password_salt: hex::encode(salt),
                password_hash: hex::encode(derived),
                disabled: false,
                device_limit: device_limit.max(1),
                quota_bytes,
                groups: Vec::new(),
            },
        );
        self.save(&db)?;
        Ok(id)
    }

    pub fn verify_password(account: &ProxyAccount, password: &str) -> bool {
        let Ok(salt) = hex::decode(&account.password_salt) else {
            return false;
        };
        let Ok(expected) = hex::decode(&account.password_hash) else {
            return false;
        };
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(PBKDF2_ITERATIONS).expect("nonzero pbkdf2 iterations"),
            &salt,
            password.as_bytes(),
            &expected,
        )
        .is_ok()
    }

    pub fn summary(&self) -> Result<Value, DomainError> {
        let db = self.load()?;
        Ok(json!({
            "enabled": db.enabled,
            "ttl_seconds": db.ttl_seconds,
            "accounts": db.accounts.values().map(|a| json!({
                "id": a.id,
                "username": a.username,
                "disabled": a.disabled,
                "device_limit": a.device_limit,
                "quota_bytes": a.quota_bytes,
                "groups": a.groups,
            })).collect::<Vec<_>>(),
            "device_count": db.devices.len(),
        }))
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
        Ok(json!({
            "request": request_id,
            "status": "ready"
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
        Ok(json!({
            "request": request_id,
            "client": client_name,
            "status": "claimed"
        }))
    }

    fn claim_status(&self, bearer_token: &str) -> Result<Value, DomainError> {
        if bearer_token.trim().is_empty() {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "missing device bearer token",
            ));
        }
        Ok(json!({ "active": true }))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_verifies_pbkdf2_account() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = ProxyAccessDomain::new(store, None);
        let id = dom
            .create_account("alice", "s3cur3-passphrase", 3, Some(1024 * 1024))
            .unwrap();
        let db = dom.load().unwrap();
        let acc = db.accounts.get(&id).unwrap();
        assert!(ProxyAccessDomain::verify_password(acc, "s3cur3-passphrase"));
        assert!(!ProxyAccessDomain::verify_password(acc, "wrong-password"));
    }
}
