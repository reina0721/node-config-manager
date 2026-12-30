use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir},
    lock::FileLockGuard,
};
use nodectl_sys_store::ReleaseStore;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

pub const SESSION_LIFETIME: u64 = 28_800;
pub const SESSION_IDLE_TIMEOUT: u64 = 900;
pub const STEP_UP_LIFETIME: u64 = 300;
pub const SETUP_CLAIM_TTL: u64 = 1800;
const PBKDF2_ITERATIONS: u32 = 120_000;
const MAX_SESSIONS: usize = 5;
const MAX_ATTEMPTS_PER_MINUTE: usize = 10;

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn random_hex32() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFile {
    digest: String,
    generation: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountFile {
    username: String,
    salt: String,
    password_hash: String,
    iterations: u32,
    generation: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupClaimFile {
    digest: String,
    expires_at: u64,
}

fn admin_dir(store: &ReleaseStore) -> PathBuf {
    store.state_dir.join("admin")
}

pub fn validate_username(raw: &str) -> Result<String, DomainError> {
    let name = raw.trim();
    if name.len() < 3
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DomainError::validation(
            "username must be 3-32 ASCII characters (letters, digits, ., _, -)",
        ));
    }
    Ok(name.to_owned())
}

pub fn validate_password(raw: &str) -> Result<(), DomainError> {
    if raw.len() < 8 || raw.len() > 128 || raw.chars().any(char::is_control) {
        return Err(DomainError::validation(
            "password must be 8-128 non-control characters",
        ));
    }
    Ok(())
}

/// Create or reset the administrator username and PBKDF2-HMAC-SHA256 hashed password.
pub fn set_admin_account(
    store: &ReleaseStore,
    username: &str,
    password: &str,
) -> Result<String, DomainError> {
    let username = validate_username(username)?;
    validate_password(password)?;
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let hash = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    let payload = serde_json::to_vec(&AccountFile {
        username: username.clone(),
        salt: hex::encode(salt),
        password_hash: hex::encode(hash),
        iterations: PBKDF2_ITERATIONS,
        generation: random_hex32(),
    })
    .map_err(|e| DomainError::new(ErrorCode::Internal, "encode account.json").with_source(e))?;
    atomic_write(&dir.join("account.json"), &payload)?;
    Ok(username)
}

fn read_account(store: &ReleaseStore) -> Result<AccountFile, DomainError> {
    check_private(&store.state_dir, true)?;
    let dir = admin_dir(store);
    check_private(&dir, true)?;
    let path = dir.join("account.json");
    check_private(&path, false)?;
    let raw = fs::read(&path).map_err(|e| DomainError::io("read account.json", e))?;
    serde_json::from_slice(&raw).map_err(|e| {
        DomainError::new(ErrorCode::ValidationFailed, "corrupt account.json").with_source(e)
    })
}

pub fn has_admin_account(store: &ReleaseStore) -> bool {
    admin_dir(store).join("account.json").is_file()
}

pub fn verify_password(store: &ReleaseStore, username: &str, password: &str) -> bool {
    let Ok(account) = read_account(store) else {
        return false;
    };
    let Ok(salt) = hex::decode(&account.salt) else {
        return false;
    };
    let Ok(expected) = hex::decode(&account.password_hash) else {
        return false;
    };
    let computed = pbkdf2_hmac_sha256(password.as_bytes(), &salt, account.iterations.max(10_000));
    let user_ok = bool::from(
        account
            .username
            .as_bytes()
            .ct_eq(username.trim().as_bytes()),
    );
    let pass_ok = expected.len() == 32 && bool::from(expected.as_slice().ct_eq(&computed));
    user_ok && pass_ok
}

pub fn verify_admin_password_only(store: &ReleaseStore, password: &str) -> bool {
    let Ok(account) = read_account(store) else {
        return false;
    };
    let Ok(salt) = hex::decode(&account.salt) else {
        return false;
    };
    let Ok(expected) = hex::decode(&account.password_hash) else {
        return false;
    };
    let computed = pbkdf2_hmac_sha256(password.as_bytes(), &salt, account.iterations.max(10_000));
    expected.len() == 32 && bool::from(expected.as_slice().ct_eq(&computed))
}

/// Issue a short-lived (30m), single-use setup claim token stored strictly as SHA-256 on disk.
pub fn issue_setup_claim(store: &ReleaseStore) -> Result<String, DomainError> {
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let mut raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let claim = hex::encode(raw);
    let record = SetupClaimFile {
        digest: digest_bytes(claim.as_bytes()),
        expires_at: now_secs().saturating_add(SETUP_CLAIM_TTL),
    };
    let bytes = serde_json::to_vec(&record).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "encode setup-claim.json").with_source(e)
    })?;
    atomic_write(&dir.join("setup-claim.json"), &bytes)?;
    Ok(claim)
}

/// Validate and atomically consume the one-time setup claim token.
pub fn consume_setup_claim(store: &ReleaseStore, claim: &str) -> Result<(), DomainError> {
    let dir = admin_dir(store);
    let path = dir.join("setup-claim.json");
    if !path.is_file() {
        return Err(DomainError::new(
            ErrorCode::Unauthorized,
            "setup claim missing or already used",
        ));
    }
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    check_private(&path, false)?;
    let raw = fs::read(&path).map_err(|e| DomainError::io("read setup-claim.json", e))?;
    let record: SetupClaimFile = serde_json::from_slice(&raw).map_err(|e| {
        DomainError::new(ErrorCode::ValidationFailed, "corrupt setup-claim.json").with_source(e)
    })?;
    if now_secs() > record.expires_at {
        // best-effort: expired setup claim holds no authoritative state and will be denied anyway.
        let _ = fs::remove_file(&path);
        return Err(DomainError::new(
            ErrorCode::Unauthorized,
            "setup claim expired; re-run `nodectl bootstrap` to issue a fresh link",
        ));
    }
    let candidate = digest_bytes(claim.trim().as_bytes());
    if !bool::from(record.digest.as_bytes().ct_eq(candidate.as_bytes())) {
        return Err(DomainError::new(
            ErrorCode::Unauthorized,
            "invalid setup claim",
        ));
    }
    fs::remove_file(&path).map_err(|e| DomainError::io("consume setup-claim.json", e))?;
    Ok(())
}

/// Initialize or rotate the 256-bit administrator token using an independent credential lock
/// so token revocation works even while a node transaction holds `ReleaseStore::lock`.
pub fn reset_token(store: &ReleaseStore, force: bool) -> Result<Option<String>, DomainError> {
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let path = dir.join("credential.json");
    if path.exists() {
        check_private(&path, false)?;
        if !force {
            return Ok(None);
        }
    }
    let token = random_hex32();
    let payload = serde_json::to_vec(&CredentialFile {
        digest: digest_bytes(token.as_bytes()),
        generation: random_hex32(),
    })
    .map_err(|e| DomainError::new(ErrorCode::Internal, "encode credential.json").with_source(e))?;
    atomic_write(&path, &payload)?;
    Ok(Some(token))
}

fn read_credential(store: &ReleaseStore) -> Result<CredentialFile, DomainError> {
    check_private(&store.state_dir, true)?;
    let dir = admin_dir(store);
    check_private(&dir, true)?;
    let path = dir.join("credential.json");
    check_private(&path, false)?;
    let raw = fs::read(&path).map_err(|e| DomainError::io("read credential.json", e))?;
    serde_json::from_slice(&raw).map_err(|e| {
        DomainError::new(ErrorCode::ValidationFailed, "corrupt credential.json").with_source(e)
    })
}

pub fn generation(store: &ReleaseStore) -> Result<String, DomainError> {
    let acc = read_account(store).ok().map(|a| a.generation);
    let tok = read_credential(store).ok().map(|c| c.generation);
    match (acc, tok) {
        (Some(a), Some(t)) => Ok(format!("{a}:{t}")),
        (Some(a), None) => Ok(a),
        (None, Some(t)) => Ok(t),
        (None, None) => Err(DomainError::new(
            ErrorCode::Unauthorized,
            "administrator credentials are not initialized",
        )),
    }
}

pub fn verify_token(store: &ReleaseStore, token: &str) -> bool {
    if token.len() != 64 {
        return false;
    }
    let candidate = digest_bytes(token.as_bytes());
    read_credential(store)
        .is_ok_and(|c| bool::from(c.digest.as_bytes().ct_eq(candidate.as_bytes())))
}

#[derive(Clone, Debug)]
pub struct Session {
    pub csrf: String,
    pub generation: String,
    pub born: u64,
    pub seen: u64,
    pub unlock_ticket: Option<(String, u64)>,
    pub step_up_attempts: Vec<u64>,
}

#[derive(Default)]
pub struct AdminAuth {
    sessions: BTreeMap<String, Session>,
    attempts: Vec<u64>,
}

impl AdminAuth {
    pub fn record_attempt(&mut self) -> Result<(), DomainError> {
        let now = now_secs();
        self.attempts.retain(|t| now.saturating_sub(*t) < 60);
        if self.attempts.len() >= MAX_ATTEMPTS_PER_MINUTE {
            return Err(DomainError::new(
                ErrorCode::RateLimited,
                "too many authentication attempts",
            ));
        }
        self.attempts.push(now);
        Ok(())
    }

    pub fn login(
        &mut self,
        store: &ReleaseStore,
        token: &str,
    ) -> Result<(String, String), DomainError> {
        self.record_attempt()?;
        if !verify_token(store, token) {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid administrator token",
            ));
        }
        self.create_session(store)
    }

    pub fn login_with_credentials(
        &mut self,
        store: &ReleaseStore,
        username: Option<&str>,
        password: Option<&str>,
        token: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        self.record_attempt()?;
        if let (Some(u), Some(p)) = (username, password) {
            if verify_password(store, u, p) {
                return self.create_session(store);
            }
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid username or password",
            ));
        }
        if let Some(t) = token {
            if verify_token(store, t) {
                return self.create_session(store);
            }
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid administrator token",
            ));
        }
        Err(DomainError::new(
            ErrorCode::Unauthorized,
            "username and password are required",
        ))
    }

    pub fn create_session_after_setup(
        &mut self,
        store: &ReleaseStore,
    ) -> Result<(String, String), DomainError> {
        self.create_session(store)
    }

    pub fn redeem_claim(
        &mut self,
        store: &ReleaseStore,
        claim: &str,
    ) -> Result<(String, String), DomainError> {
        self.record_attempt()?;
        consume_setup_claim(store, claim)?;
        let _ = reset_token(store, false)?;
        self.create_session(store)
    }

    fn create_session(&mut self, store: &ReleaseStore) -> Result<(String, String), DomainError> {
        let now = now_secs();
        self.sessions.retain(|_, v| {
            now.saturating_sub(v.born) < SESSION_LIFETIME
                && now.saturating_sub(v.seen) < SESSION_IDLE_TIMEOUT
        });
        while self.sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.born)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&oldest);
            } else {
                break;
            }
        }
        let session_id = random_hex32();
        let csrf = random_hex32();
        self.sessions.insert(
            digest_bytes(session_id.as_bytes()),
            Session {
                csrf: csrf.clone(),
                generation: generation(store)?,
                born: now,
                seen: now,
                unlock_ticket: None,
                step_up_attempts: Vec::new(),
            },
        );
        Ok((session_id, csrf))
    }

    pub fn validate_session(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: Option<&str>,
    ) -> Result<&mut Session, DomainError> {
        let now = now_secs();
        let current_gen = generation(store)?;
        self.sessions.retain(|_, v| {
            v.generation == current_gen
                && now.saturating_sub(v.born) < SESSION_LIFETIME
                && now.saturating_sub(v.seen) < SESSION_IDLE_TIMEOUT
        });
        let key = digest_bytes(session_id.as_bytes());
        let session = self.sessions.get_mut(&key).ok_or_else(|| {
            DomainError::new(ErrorCode::Unauthorized, "session expired or missing")
        })?;
        if let Some(provided) = csrf
            && !bool::from(session.csrf.as_bytes().ct_eq(provided.as_bytes()))
        {
            return Err(DomainError::new(
                ErrorCode::CsrfDenied,
                "CSRF token mismatch",
            ));
        }
        session.seen = now;
        Ok(session)
    }

    pub fn issue_step_up(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
        token: &str,
    ) -> Result<String, DomainError> {
        self.issue_step_up_with_credentials(store, session_id, csrf, None, Some(token))
    }

    pub fn issue_step_up_with_credentials(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
        password: Option<&str>,
        token: Option<&str>,
    ) -> Result<String, DomainError> {
        let now = now_secs();
        let session = self.validate_session(store, session_id, Some(csrf))?;
        session
            .step_up_attempts
            .retain(|t| now.saturating_sub(*t) < 60);
        if session.step_up_attempts.len() >= MAX_ATTEMPTS_PER_MINUTE {
            return Err(DomainError::new(
                ErrorCode::RateLimited,
                "too many step-up attempts",
            ));
        }
        session.step_up_attempts.push(now);
        let ok = match (password, token) {
            (Some(p), _) => verify_admin_password_only(store, p),
            (None, Some(t)) => verify_token(store, t),
            (None, None) => false,
        };
        if !ok {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid step-up credentials",
            ));
        }
        let ticket = random_hex32();
        session.unlock_ticket = Some((ticket.clone(), now + STEP_UP_LIFETIME));
        Ok(ticket)
    }

    pub fn verify_step_up(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
        ticket: Option<&str>,
    ) -> Result<bool, DomainError> {
        let now = now_secs();
        let session = self.validate_session(store, session_id, Some(csrf))?;
        let Some(provided) = ticket else {
            return Ok(false);
        };
        let valid = session.unlock_ticket.as_ref().is_some_and(|(stored, exp)| {
            now < *exp && bool::from(stored.as_bytes().ct_eq(provided.as_bytes()))
        });
        Ok(valid)
    }

    /// Check whether the authenticated session currently holds an unexpired Step-Up unlock window.
    pub fn has_active_step_up(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
    ) -> Result<bool, DomainError> {
        let now = now_secs();
        let session = self.validate_session(store, session_id, Some(csrf))?;
        Ok(session
            .unlock_ticket
            .as_ref()
            .is_some_and(|(_, exp)| now < *exp))
    }

    pub fn logout(&mut self, session_id: &str) {
        self.sessions.remove(&digest_bytes(session_id.as_bytes()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_csrf_step_up_and_token_rotation_invariants() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let token = reset_token(&store, false).unwrap().unwrap();
        assert!(reset_token(&store, false).unwrap().is_none());

        let mut auth = AdminAuth::default();
        let (sid, csrf) = auth.login(&store, &token).unwrap();
        assert!(auth.validate_session(&store, &sid, Some("bad")).is_err());
        assert!(auth.validate_session(&store, &sid, Some(&csrf)).is_ok());

        let ticket = auth.issue_step_up(&store, &sid, &csrf, &token).unwrap();
        assert!(
            auth.verify_step_up(&store, &sid, &csrf, Some(&ticket))
                .unwrap()
        );
        assert!(auth.has_active_step_up(&store, &sid, &csrf).unwrap());
        assert!(
            !auth
                .verify_step_up(&store, &sid, &csrf, Some("wrong"))
                .unwrap()
        );

        let rotated = reset_token(&store, true).unwrap().unwrap();
        assert_ne!(rotated, token);
        assert!(auth.validate_session(&store, &sid, None).is_err());
    }

    #[test]
    fn username_password_pbkdf2_login_step_up_and_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        assert!(!has_admin_account(&store));
        set_admin_account(&store, "admin", "StrongPass123!").unwrap();
        assert!(has_admin_account(&store));

        let mut auth = AdminAuth::default();
        assert!(
            auth.login_with_credentials(&store, Some("admin"), Some("WrongPass!"), None)
                .is_err()
        );
        let (sid, csrf) = auth
            .login_with_credentials(&store, Some("admin"), Some("StrongPass123!"), None)
            .unwrap();
        let ticket = auth
            .issue_step_up_with_credentials(&store, &sid, &csrf, Some("StrongPass123!"), None)
            .unwrap();
        assert!(
            auth.verify_step_up(&store, &sid, &csrf, Some(&ticket))
                .unwrap()
        );

        set_admin_account(&store, "admin", "NewerPass456!").unwrap();
        assert!(auth.validate_session(&store, &sid, None).is_err());
    }

    #[test]
    fn setup_claim_is_single_use_and_rejects_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let claim = issue_setup_claim(&store).unwrap();
        let mut auth = AdminAuth::default();
        let (sid, csrf) = auth.redeem_claim(&store, &claim).unwrap();
        assert!(auth.validate_session(&store, &sid, Some(&csrf)).is_ok());
        assert!(auth.redeem_claim(&store, &claim).is_err());
    }
}
