use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir},
    lock::FileLockGuard,
};
use nodectl_sys_store::ReleaseStore;
use rand::RngCore;
use serde::{Deserialize, Serialize};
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFile {
    digest: String,
    generation: String,
}

fn admin_dir(store: &ReleaseStore) -> PathBuf {
    store.state_dir.join("admin")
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
    Ok(read_credential(store)?.generation)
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
        self.record_attempt()?;
        if !verify_token(store, token) {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid step-up token",
            ));
        }
        let session = self.validate_session(store, session_id, Some(csrf))?;
        let ticket = random_hex32();
        session.unlock_ticket = Some((ticket.clone(), now_secs() + STEP_UP_LIFETIME));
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
        assert!(
            !auth
                .verify_step_up(&store, &sid, &csrf, Some("wrong"))
                .unwrap()
        );

        let rotated = reset_token(&store, true).unwrap().unwrap();
        assert_ne!(rotated, token);
        assert!(auth.validate_session(&store, &sid, None).is_err());
    }
}
