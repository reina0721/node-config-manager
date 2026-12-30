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
    cell::Cell,
    collections::{BTreeMap, VecDeque},
    fs,
    future::Future,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

pub const SESSION_LIFETIME: u64 = 28_800;
pub const SESSION_IDLE_TIMEOUT: u64 = 900;
pub const STEP_UP_LIFETIME: u64 = 300;
pub const SETUP_CLAIM_TTL: u64 = 1800;
pub const LOGIN_BUCKET_LRU_CAPACITY: usize = 64;
const PBKDF2_ITERATIONS: u32 = 120_000;
const MAX_SESSIONS: usize = 5;
const MAX_ATTEMPTS_PER_MINUTE: usize = 10;
const LOGIN_BUCKET_CAPACITY: f64 = MAX_ATTEMPTS_PER_MINUTE as f64;
const LOGIN_REFILL_PER_MS: f64 = LOGIN_BUCKET_CAPACITY / 60_000.0;

tokio::task_local! {
    static TASK_CLIENT_IP: Option<IpAddr>;
}

thread_local! {
    static BLOCKING_CLIENT_IP: Cell<Option<IpAddr>> = const { Cell::new(None) };
}

/// Bind `client_ip` into Tokio task-local context for the duration of an incoming HTTP request.
pub async fn with_task_client_ip<F: Future>(client_ip: Option<IpAddr>, fut: F) -> F::Output {
    TASK_CLIENT_IP.scope(client_ip, fut).await
}

/// Read the active Tokio task-local client IP if present.
pub fn current_task_client_ip() -> Option<IpAddr> {
    TASK_CLIENT_IP.try_with(|ip| *ip).ok().flatten()
}

/// RAII thread-local guard propagating the request's client IP onto a `spawn_blocking` worker thread.
pub struct ScopedBlockingClientIp {
    previous: Option<IpAddr>,
}

impl ScopedBlockingClientIp {
    pub fn enter(client_ip: Option<IpAddr>) -> Self {
        let previous = BLOCKING_CLIENT_IP.with(|c| c.replace(client_ip));
        Self { previous }
    }
}

impl Drop for ScopedBlockingClientIp {
    fn drop(&mut self) {
        BLOCKING_CLIENT_IP.with(|c| c.set(self.previous));
    }
}

fn effective_request_ip() -> IpAddr {
    BLOCKING_CLIENT_IP
        .with(Cell::get)
        .or_else(current_task_client_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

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

/// Verify administrator login credentials (PBKDF2 password or 256-bit token) without holding
/// `AdminAuth`'s mutex, preventing expensive PBKDF2 hashing from blocking concurrent requests.
pub fn verify_login_credentials(
    store: &ReleaseStore,
    username: Option<&str>,
    password: Option<&str>,
    token: Option<&str>,
) -> Result<(), DomainError> {
    if let (Some(u), Some(p)) = (username, password) {
        if verify_password(store, u, p) {
            return Ok(());
        }
        return Err(DomainError::new(
            ErrorCode::Unauthorized,
            "invalid username or password",
        ));
    }
    if let Some(t) = token {
        if verify_token(store, t) {
            return Ok(());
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

/// Verify administrator step-up credentials (PBKDF2 password or 256-bit token) without holding
/// `AdminAuth`'s mutex.
pub fn verify_step_up_credentials(
    store: &ReleaseStore,
    password: Option<&str>,
    token: Option<&str>,
) -> Result<(), DomainError> {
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
    Ok(())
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

#[derive(Clone, Debug)]
struct IpTokenBucket {
    tokens: f64,
    last_refill_ms: u64,
}

/// Bounded 64-entry per-IP LRU token bucket rate limiter for unauthenticated login/claim endpoints.
///
/// Completely isolated from authenticated `Session::step_up_attempts`, ensuring brute-force
/// login traffic from external IPs can never starve an authenticated operator's Step-Up unlock
/// or exhaust server memory under IP-spoofed floods.
#[derive(Clone, Debug)]
pub struct IpLoginRateLimiter {
    capacity: usize,
    lru: VecDeque<(IpAddr, IpTokenBucket)>,
}

impl Default for IpLoginRateLimiter {
    fn default() -> Self {
        Self::new(LOGIN_BUCKET_LRU_CAPACITY)
    }
}

impl IpLoginRateLimiter {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            lru: VecDeque::with_capacity(cap),
        }
    }

    pub fn len(&self) -> usize {
        self.lru.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lru.is_empty()
    }

    pub fn contains_ip(&self, ip: &IpAddr) -> bool {
        self.lru.iter().any(|(k, _)| k == ip)
    }

    pub fn consume_at(&mut self, client_ip: IpAddr, now_ms: u64) -> Result<(), DomainError> {
        if let Some(pos) = self.lru.iter().position(|(ip, _)| *ip == client_ip)
            && let Some((ip, mut bucket)) = self.lru.remove(pos)
        {
            let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
            bucket.tokens = (bucket.tokens + (elapsed_ms as f64) * LOGIN_REFILL_PER_MS)
                .min(LOGIN_BUCKET_CAPACITY);
            bucket.last_refill_ms = now_ms;
            if bucket.tokens < 1.0 {
                self.lru.push_back((ip, bucket));
                return Err(DomainError::new(
                    ErrorCode::RateLimited,
                    "too many authentication attempts",
                ));
            }
            bucket.tokens -= 1.0;
            self.lru.push_back((ip, bucket));
            return Ok(());
        }

        while self.lru.len() >= self.capacity {
            self.lru.pop_front();
        }
        self.lru.push_back((
            client_ip,
            IpTokenBucket {
                tokens: (LOGIN_BUCKET_CAPACITY - 1.0).max(0.0),
                last_refill_ms: now_ms,
            },
        ));
        Ok(())
    }
}

#[derive(Default)]
pub struct AdminAuth {
    sessions: BTreeMap<String, Session>,
    login_limiter: IpLoginRateLimiter,
}

impl AdminAuth {
    pub fn record_attempt_for_ip(&mut self, client_ip: IpAddr) -> Result<(), DomainError> {
        self.login_limiter.consume_at(client_ip, now_millis())
    }

    pub fn record_attempt(&mut self) -> Result<(), DomainError> {
        self.record_attempt_for_ip(effective_request_ip())
    }

    pub fn login_limiter(&self) -> &IpLoginRateLimiter {
        &self.login_limiter
    }

    pub fn login(
        &mut self,
        store: &ReleaseStore,
        token: &str,
    ) -> Result<(String, String), DomainError> {
        self.login_from_ip(store, effective_request_ip(), token)
    }

    pub fn login_from_ip(
        &mut self,
        store: &ReleaseStore,
        client_ip: IpAddr,
        token: &str,
    ) -> Result<(String, String), DomainError> {
        self.record_attempt_for_ip(client_ip)?;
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
        self.login_with_credentials_from_ip(
            store,
            effective_request_ip(),
            username,
            password,
            token,
        )
    }

    pub fn login_with_credentials_from_ip(
        &mut self,
        store: &ReleaseStore,
        client_ip: IpAddr,
        username: Option<&str>,
        password: Option<&str>,
        token: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        self.record_attempt_for_ip(client_ip)?;
        verify_login_credentials(store, username, password, token)?;
        self.create_session(store)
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
        self.redeem_claim_from_ip(store, effective_request_ip(), claim)
    }

    pub fn redeem_claim_from_ip(
        &mut self,
        store: &ReleaseStore,
        client_ip: IpAddr,
        claim: &str,
    ) -> Result<(String, String), DomainError> {
        self.record_attempt_for_ip(client_ip)?;
        consume_setup_claim(store, claim)?;
        let _ = reset_token(store, false)?;
        self.create_session(store)
    }

    pub fn create_session(
        &mut self,
        store: &ReleaseStore,
    ) -> Result<(String, String), DomainError> {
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

    /// Read-only check verifying that `session_id` is still active, unrevoked, and within
    /// lifetime/idle bounds without extending the session's `seen` timestamp (used by long-lived
    /// SSE streams so logout or credential rotation terminates them promptly).
    pub fn is_session_valid(&self, store: &ReleaseStore, session_id: &str) -> bool {
        let Ok(current_gen) = generation(store) else {
            return false;
        };
        let now = now_secs();
        let key = digest_bytes(session_id.as_bytes());
        self.sessions.get(&key).is_some_and(|session| {
            session.generation == current_gen
                && now.saturating_sub(session.born) < SESSION_LIFETIME
                && now.saturating_sub(session.seen) < SESSION_IDLE_TIMEOUT
        })
    }

    pub fn prepare_step_up_attempt(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
    ) -> Result<(), DomainError> {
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
        Ok(())
    }

    pub fn complete_step_up(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
    ) -> Result<String, DomainError> {
        let now = now_secs();
        let session = self.validate_session(store, session_id, Some(csrf))?;
        let ticket = random_hex32();
        session.unlock_ticket = Some((ticket.clone(), now + STEP_UP_LIFETIME));
        Ok(ticket)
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
        self.prepare_step_up_attempt(store, session_id, csrf)?;
        verify_step_up_credentials(store, password, token)?;
        self.complete_step_up(store, session_id, csrf)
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

    #[test]
    fn fifty_invalid_logins_from_external_ip_have_zero_impact_on_authenticated_step_up_or_other_ips()
     {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        set_admin_account(&store, "admin", "OperatorPass123!").unwrap();

        let operator_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let attacker_ip: IpAddr = "198.51.100.99".parse().unwrap();
        let second_operator_ip: IpAddr = "203.0.113.20".parse().unwrap();

        let mut auth = AdminAuth::default();
        let (sid, csrf) = auth
            .login_with_credentials_from_ip(
                &store,
                operator_ip,
                Some("admin"),
                Some("OperatorPass123!"),
                None,
            )
            .unwrap();

        // Attacker floods 50 invalid login attempts from `198.51.100.99`.
        let mut rate_limited_count = 0usize;
        for _ in 0..50 {
            let err = auth
                .login_with_credentials_from_ip(
                    &store,
                    attacker_ip,
                    Some("admin"),
                    Some("WrongBruteForce!"),
                    None,
                )
                .unwrap_err();
            if err.code == ErrorCode::RateLimited {
                rate_limited_count += 1;
            }
        }
        // Note: 10 unoptimized debug-mode PBKDF2 (120k iter) hashes take ~6-12s, refilling 1-2
        // continuous tokens during the burst; >= 35 of the 50 flood attempts are rejected with 429.
        assert!(
            rate_limited_count >= 35,
            "attacker IP must be rate-limited after initial token bucket burst, got {rate_limited_count}"
        );

        // 1. Authenticated session's Step-Up unlock succeeds with ZERO impact!
        let ticket = auth
            .issue_step_up_with_credentials(&store, &sid, &csrf, Some("OperatorPass123!"), None)
            .expect("external login flood must have 0 impact on authenticated Step-Up unlock");
        assert!(
            auth.verify_step_up(&store, &sid, &csrf, Some(&ticket))
                .unwrap()
        );

        // 2. Another legitimate IP (`203.0.113.20`) also logs in cleanly with ZERO impact!
        let (sid2, csrf2) = auth
            .login_with_credentials_from_ip(
                &store,
                second_operator_ip,
                Some("admin"),
                Some("OperatorPass123!"),
                None,
            )
            .expect("external IP flood must not block unrelated client IPs");
        assert!(auth.validate_session(&store, &sid2, Some(&csrf2)).is_ok());
    }

    #[test]
    fn per_ip_login_limiter_enforces_64_entry_lru_bound_and_refills_tokens() {
        let mut limiter = IpLoginRateLimiter::new(LOGIN_BUCKET_LRU_CAPACITY);
        let t0 = 1_000_000u64;

        for i in 1..=64u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            limiter.consume_at(ip, t0).unwrap();
        }
        assert_eq!(limiter.len(), 64);

        // Touch `198.51.100.1` so it becomes MRU; `198.51.100.2` becomes LRU and is evicted next.
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        limiter.consume_at(ip1, t0 + 10).unwrap();

        let ip65 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 65));
        limiter.consume_at(ip65, t0 + 20).unwrap();
        assert_eq!(limiter.len(), 64);
        assert!(limiter.contains_ip(&ip1));
        assert!(!limiter.contains_ip(&ip2));

        // Exhaust `ip65` (remaining 9 tokens) -> 11th attempt fails -> after 6s (+1 token) succeeds!
        for _ in 0..9 {
            limiter.consume_at(ip65, t0 + 20).unwrap();
        }
        assert_eq!(
            limiter.consume_at(ip65, t0 + 20).unwrap_err().code,
            ErrorCode::RateLimited
        );
        limiter.consume_at(ip65, t0 + 6_050).unwrap();
    }
}
