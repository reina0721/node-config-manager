pub use nodectl_sys_host::{HostProcessRunner, xray_stats};

use nodectl_contracts::api_dto::{
    AuthPolicy, DEFAULT_SESSION_IDLE_SECS, DEFAULT_SESSION_LIFETIME_SECS, DEFAULT_SUDO_TTL_SECS,
    MAX_SUDO_TTL_SECS, MIN_SUDO_TTL_SECS, SessionInfo, SudoMode,
};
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

pub const SESSION_LIFETIME: u64 = DEFAULT_SESSION_LIFETIME_SECS;
pub const SESSION_IDLE_TIMEOUT: u64 = DEFAULT_SESSION_IDLE_SECS;
pub const STEP_UP_LIFETIME: u64 = DEFAULT_SUDO_TTL_SECS;
pub const SETUP_CLAIM_TTL: u64 = 1800;
pub const LOGIN_BUCKET_LRU_CAPACITY: usize = 64;
const PBKDF2_ITERATIONS: u32 = 120_000;
const MAX_SESSIONS: usize = 16;
const MAX_ATTEMPTS_PER_MINUTE: usize = 10;
const LOGIN_BUCKET_CAPACITY: f64 = MAX_ATTEMPTS_PER_MINUTE as f64;
const LOGIN_REFILL_PER_MS: f64 = LOGIN_BUCKET_CAPACITY / 60_000.0;
const SEEN_FLUSH_DEBOUNCE_SECS: u64 = 60;
const MAX_POLICY_LIFETIME_SECS: u64 = 31_536_000;
const MIN_POLICY_IDLE_SECS: u64 = 60;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp_pending_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    totp_recovery_hashes: Vec<String>,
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
    let existing = fs::read(dir.join("account.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<AccountFile>(&raw).ok());
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let hash = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    let payload = serde_json::to_vec(&AccountFile {
        username: username.clone(),
        salt: hex::encode(salt),
        password_hash: hex::encode(hash),
        iterations: PBKDF2_ITERATIONS,
        generation: random_hex32(),
        totp_secret: existing.as_ref().and_then(|a| a.totp_secret.clone()),
        totp_pending_secret: existing
            .as_ref()
            .and_then(|a| a.totp_pending_secret.clone()),
        totp_recovery_hashes: existing.map(|a| a.totp_recovery_hashes).unwrap_or_default(),
    })
    .map_err(|e| DomainError::new(ErrorCode::Internal, "encode account.json").with_source(e))?;
    atomic_write(&dir.join("account.json"), &payload)?;
    Ok(username)
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_PERIOD_SECS: u64 = 30;
const TOTP_RECOVERY_CODE_COUNT: usize = 8;

/// RFC 4648 Base32 encoding without padding (used for TOTP secrets).
pub fn base32_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in input {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// RFC 4648 Base32 decoding (case-insensitive, ignores spaces, hyphens, and `=` padding).
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if matches!(b, b' ' | b'-' | b'=' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => b.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => (b - b'2') + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Pure-Rust RFC 3174 SHA-1 used exclusively for RFC 6238 TOTP HMAC-SHA1.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1_digest(key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&opad);
    outer[64..84].copy_from_slice(&inner_hash);
    sha1_digest(&outer)
}

/// Compute a 6-digit RFC 6238 TOTP code (SHA-1, 30s period) for a given Unix timestamp.
pub fn totp_code_at(secret_bytes: &[u8], unix_secs: u64) -> String {
    let counter = unix_secs / TOTP_PERIOD_SECS;
    totp_code_for_counter(secret_bytes, counter)
}

fn totp_code_for_counter(secret_bytes: &[u8], counter: u64) -> String {
    let mac = hmac_sha1(secret_bytes, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

/// Verify a 6-digit RFC 6238 TOTP code against a Base32 secret with a ±1 step (±30s) clock-skew window.
pub fn verify_totp_code_at(secret_base32: &str, code: &str, unix_secs: u64) -> bool {
    let clean: String = code
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '\t'))
        .collect();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(secret_bytes) = base32_decode(secret_base32) else {
        return false;
    };
    if secret_bytes.is_empty() {
        return false;
    }
    let step = unix_secs / TOTP_PERIOD_SECS;
    let candidates = [step.saturating_sub(1), step, step.saturating_add(1)];
    for counter in candidates {
        let expected = totp_code_for_counter(&secret_bytes, counter);
        if bool::from(expected.as_bytes().ct_eq(clean.as_bytes())) {
            return true;
        }
    }
    false
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn generate_recovery_codes() -> (Vec<String>, Vec<String>) {
    let mut codes = Vec::with_capacity(TOTP_RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(TOTP_RECOVERY_CODE_COUNT);
    for _ in 0..TOTP_RECOVERY_CODE_COUNT {
        let mut raw = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let hex_up = hex::encode(raw).to_ascii_uppercase();
        let formatted = format!("{}-{}", &hex_up[0..4], &hex_up[4..8]);
        let norm = normalize_recovery_code(&formatted);
        hashes.push(digest_bytes(norm.as_bytes()));
        codes.push(formatted);
    }
    (codes, hashes)
}

/// Return `(totp_enabled, recovery_codes_remaining)` for the administrator account.
pub fn totp_status(store: &ReleaseStore) -> (bool, usize) {
    read_account(store)
        .map(|a| (a.totp_secret.is_some(), a.totp_recovery_hashes.len()))
        .unwrap_or((false, 0))
}

/// Stage a new 160-bit TOTP secret on `account.json` (`totp_pending_secret`) and return `(secret, otpauth_uri)`.
pub fn begin_totp_setup(
    store: &ReleaseStore,
    issuer: &str,
) -> Result<(String, String), DomainError> {
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let mut account = read_account(store)?;
    let mut raw_secret = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut raw_secret);
    let secret = base32_encode(&raw_secret);
    account.totp_pending_secret = Some(secret.clone());
    let payload = serde_json::to_vec(&account)
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode account.json").with_source(e))?;
    atomic_write(&dir.join("account.json"), &payload)?;

    let clean_issuer = issuer.trim();
    let label_issuer = if clean_issuer.is_empty() {
        "nodectl"
    } else {
        clean_issuer
    };
    let uri = format!(
        "otpauth://totp/{label_issuer}:{}?secret={secret}&issuer={label_issuer}&algorithm=SHA1&digits=6&period={TOTP_PERIOD_SECS}",
        account.username
    );
    Ok((secret, uri))
}

/// Verify a 6-digit code against `totp_pending_secret`, promote it to active `totp_secret`,
/// and generate 8 single-use recovery codes (returning plaintext once; only SHA-256 digests stored).
pub fn enable_totp(store: &ReleaseStore, code: &str) -> Result<Vec<String>, DomainError> {
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let mut account = read_account(store)?;
    let pending = account.totp_pending_secret.clone().ok_or_else(|| {
        DomainError::validation("TOTP setup has not been initiated; call /panel/totp/setup first")
    })?;
    if !verify_totp_code_at(&pending, code, now_secs()) {
        return Err(DomainError::new(
            ErrorCode::Unauthorized,
            "invalid TOTP verification code",
        ));
    }
    let (codes, hashes) = generate_recovery_codes();
    account.totp_secret = Some(pending);
    account.totp_pending_secret = None;
    account.totp_recovery_hashes = hashes;
    let payload = serde_json::to_vec(&account)
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode account.json").with_source(e))?;
    atomic_write(&dir.join("account.json"), &payload)?;
    Ok(codes)
}

/// Disable TOTP 2FA and clear pending secrets and recovery hashes.
pub fn disable_totp(store: &ReleaseStore) -> Result<(), DomainError> {
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let mut account = read_account(store)?;
    account.totp_secret = None;
    account.totp_pending_secret = None;
    account.totp_recovery_hashes.clear();
    let payload = serde_json::to_vec(&account)
        .map_err(|e| DomainError::new(ErrorCode::Internal, "encode account.json").with_source(e))?;
    atomic_write(&dir.join("account.json"), &payload)
}

/// Verify a TOTP 6-digit code or consume a single-use recovery code when TOTP is enabled.
pub fn verify_totp_or_recovery(
    store: &ReleaseStore,
    code: Option<&str>,
) -> Result<(), DomainError> {
    let Ok(account) = read_account(store) else {
        return Ok(());
    };
    let Some(secret) = account.totp_secret.as_deref() else {
        return Ok(());
    };
    let raw = code.map(str::trim).unwrap_or_default();
    if raw.is_empty() {
        return Err(DomainError::new(ErrorCode::Unauthorized, "totp_required"));
    }
    if verify_totp_code_at(secret, raw, now_secs()) {
        return Ok(());
    }

    // Attempt single-use recovery code consumption under credential.lock.
    let dir = admin_dir(store);
    let _lock = FileLockGuard::acquire(&dir.join("credential.lock"), None)?;
    let mut locked_account = read_account(store)?;
    let norm = normalize_recovery_code(raw);
    if !norm.is_empty() {
        let candidate = digest_bytes(norm.as_bytes());
        let matched_idx = locked_account
            .totp_recovery_hashes
            .iter()
            .position(|stored| bool::from(stored.as_bytes().ct_eq(candidate.as_bytes())));
        if let Some(idx) = matched_idx {
            locked_account.totp_recovery_hashes.remove(idx);
            let payload = serde_json::to_vec(&locked_account).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode account.json").with_source(e)
            })?;
            atomic_write(&dir.join("account.json"), &payload)?;
            return Ok(());
        }
    }
    Err(DomainError::new(
        ErrorCode::Unauthorized,
        "invalid_totp_code",
    ))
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

pub fn account_username(store: &ReleaseStore) -> Option<String> {
    read_account(store).ok().map(|a| a.username)
}

pub fn validate_auth_policy(policy: &AuthPolicy) -> Result<(), DomainError> {
    if !(MIN_SUDO_TTL_SECS..=MAX_SUDO_TTL_SECS).contains(&policy.sudo_ttl_secs) {
        return Err(DomainError::validation(format!(
            "sudo_ttl_secs must be between {MIN_SUDO_TTL_SECS} and {MAX_SUDO_TTL_SECS}"
        )));
    }
    if policy.session_idle_secs < MIN_POLICY_IDLE_SECS
        || policy.session_lifetime_secs < policy.session_idle_secs
        || policy.session_lifetime_secs > MAX_POLICY_LIFETIME_SECS
    {
        return Err(DomainError::validation(
            "session_idle_secs and session_lifetime_secs must satisfy 60 <= idle <= lifetime <= 31536000",
        ));
    }
    if policy.remember_idle_secs < MIN_POLICY_IDLE_SECS
        || policy.remember_lifetime_secs < policy.remember_idle_secs
        || policy.remember_lifetime_secs > MAX_POLICY_LIFETIME_SECS
    {
        return Err(DomainError::validation(
            "remember_idle_secs and remember_lifetime_secs must satisfy 60 <= idle <= lifetime <= 31536000",
        ));
    }
    Ok(())
}

pub fn load_auth_policy(store: &ReleaseStore) -> AuthPolicy {
    let path = admin_dir(store).join("auth-policy.json");
    if !path.is_file() {
        return AuthPolicy::default();
    }
    if check_private(&path, false).is_err() {
        return AuthPolicy::default();
    }
    fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<AuthPolicy>(&bytes).ok())
        .filter(|p| validate_auth_policy(p).is_ok())
        .unwrap_or_default()
}

pub fn save_auth_policy(store: &ReleaseStore, policy: &AuthPolicy) -> Result<(), DomainError> {
    validate_auth_policy(policy)?;
    private_dir(&store.state_dir)?;
    let dir = admin_dir(store);
    private_dir(&dir)?;
    let payload = serde_json::to_vec_pretty(policy).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "encode auth-policy.json").with_source(e)
    })?;
    atomic_write(&dir.join("auth-policy.json"), &payload)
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

/// Verify administrator login credentials (PBKDF2 password + optional TOTP 2FA, or 256-bit token)
/// without holding `AdminAuth`'s mutex, preventing expensive PBKDF2 hashing from blocking concurrent requests.
pub fn verify_login_credentials_with_totp(
    store: &ReleaseStore,
    username: Option<&str>,
    password: Option<&str>,
    token: Option<&str>,
    totp_code: Option<&str>,
) -> Result<(), DomainError> {
    if let (Some(u), Some(p)) = (username, password) {
        if !verify_password(store, u, p) {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                "invalid username or password",
            ));
        }
        verify_totp_or_recovery(store, totp_code)?;
        return Ok(());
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

pub fn verify_login_credentials(
    store: &ReleaseStore,
    username: Option<&str>,
    password: Option<&str>,
    token: Option<&str>,
) -> Result<(), DomainError> {
    verify_login_credentials_with_totp(store, username, password, token, None)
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
    pub remember_me: bool,
    pub sudo_until: Option<u64>,
    pub id_prefix: String,
    pub ip_hint: Option<String>,
    pub ua_hint: Option<String>,
    pub unlock_ticket: Option<(String, u64)>,
    pub step_up_attempts: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
struct PersistedSession {
    csrf: String,
    generation: String,
    born: u64,
    seen: u64,
    #[serde(default)]
    remember_me: bool,
    #[serde(default)]
    sudo_until: Option<u64>,
    #[serde(default)]
    id_prefix: String,
    #[serde(default)]
    ip_hint: Option<String>,
    #[serde(default)]
    ua_hint: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SessionsFile {
    version: u32,
    sessions: BTreeMap<String, PersistedSession>,
}

fn sanitize_hint(raw: Option<String>, max_len: usize) -> Option<String> {
    raw.map(|s| s.trim().chars().take(max_len).collect::<String>())
        .filter(|s| !s.is_empty())
}

fn session_alive(session: &Session, policy: &AuthPolicy, now: u64) -> bool {
    now.saturating_sub(session.born) < policy.lifetime_for(session.remember_me)
        && now.saturating_sub(session.seen) < policy.idle_for(session.remember_me)
}

fn session_sudo_remaining(session: &Session, policy: &AuthPolicy, now: u64) -> Option<u64> {
    if policy.sudo_mode == SudoMode::Off {
        return Some(policy.sudo_ttl_secs);
    }
    let from_sudo = session.sudo_until.and_then(|exp| exp.checked_sub(now));
    let from_ticket = session
        .unlock_ticket
        .as_ref()
        .and_then(|(_, exp)| exp.checked_sub(now));
    match (from_sudo, from_ticket) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
    .filter(|&r| r > 0)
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
    policy: AuthPolicy,
    last_flush_secs: u64,
}

impl AdminAuth {
    /// Load persisted auth policy and active sessions from `state_dir/admin/{auth-policy,sessions}.json`.
    pub fn load_from_store(store: &ReleaseStore) -> Self {
        let policy = load_auth_policy(store);
        let now = now_secs();
        let current_gen = generation(store).ok();
        let mut sessions = BTreeMap::new();
        let path = admin_dir(store).join("sessions.json");
        if path.is_file()
            && check_private(&path, false).is_ok()
            && let Ok(bytes) = fs::read(&path)
            && let Ok(file) = serde_json::from_slice::<SessionsFile>(&bytes)
        {
            for (sid_sha256, persisted) in file.sessions {
                let id_prefix = if persisted.id_prefix.is_empty() {
                    sid_sha256.chars().take(12).collect()
                } else {
                    persisted.id_prefix
                };
                let session = Session {
                    csrf: persisted.csrf,
                    generation: persisted.generation,
                    born: persisted.born,
                    seen: persisted.seen,
                    remember_me: persisted.remember_me,
                    sudo_until: persisted.sudo_until,
                    id_prefix,
                    ip_hint: persisted.ip_hint,
                    ua_hint: persisted.ua_hint,
                    unlock_ticket: None,
                    step_up_attempts: Vec::new(),
                };
                let gen_ok = current_gen
                    .as_deref()
                    .is_none_or(|g| session.generation == g);
                if gen_ok && session_alive(&session, &policy, now) {
                    sessions.insert(sid_sha256, session);
                }
            }
        }
        Self {
            sessions,
            login_limiter: IpLoginRateLimiter::default(),
            policy,
            last_flush_secs: now,
        }
    }

    pub fn policy(&self) -> &AuthPolicy {
        &self.policy
    }

    pub fn set_policy(
        &mut self,
        store: &ReleaseStore,
        policy: AuthPolicy,
    ) -> Result<AuthPolicy, DomainError> {
        save_auth_policy(store, &policy)?;
        self.policy = policy.clone();
        let now = now_secs();
        let policy_ref = &self.policy;
        self.sessions
            .retain(|_, v| session_alive(v, policy_ref, now));
        self.flush_sessions(store);
        Ok(policy)
    }

    fn flush_sessions(&mut self, store: &ReleaseStore) {
        if private_dir(&store.state_dir).is_err() {
            return;
        }
        let dir = admin_dir(store);
        if private_dir(&dir).is_err() {
            return;
        }
        let persisted: BTreeMap<String, PersistedSession> = self
            .sessions
            .iter()
            .map(|(sid_sha256, s)| {
                (
                    sid_sha256.clone(),
                    PersistedSession {
                        csrf: s.csrf.clone(),
                        generation: s.generation.clone(),
                        born: s.born,
                        seen: s.seen,
                        remember_me: s.remember_me,
                        sudo_until: s.sudo_until,
                        id_prefix: s.id_prefix.clone(),
                        ip_hint: s.ip_hint.clone(),
                        ua_hint: s.ua_hint.clone(),
                    },
                )
            })
            .collect();
        let file = SessionsFile {
            version: 1,
            sessions: persisted,
        };
        if let Ok(bytes) = serde_json::to_vec(&file) {
            // best-effort: sessions.json durability flush; in-memory session remains authoritative if disk is read-only.
            let _ = atomic_write(&dir.join("sessions.json"), &bytes);
            self.last_flush_secs = now_secs();
        }
    }

    fn maybe_flush_seen(&mut self, store: &ReleaseStore, now: u64) {
        if now.saturating_sub(self.last_flush_secs) >= SEEN_FLUSH_DEBOUNCE_SECS {
            self.flush_sessions(store);
        }
    }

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
        self.create_session_with_options(store, false, None, None)
    }

    pub fn create_session_with_options(
        &mut self,
        store: &ReleaseStore,
        remember_me: bool,
        ip_hint: Option<String>,
        ua_hint: Option<String>,
    ) -> Result<(String, String), DomainError> {
        let now = now_secs();
        let policy = &self.policy;
        self.sessions.retain(|_, v| session_alive(v, policy, now));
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
        let sid_sha256 = digest_bytes(session_id.as_bytes());
        let id_prefix: String = sid_sha256.chars().take(12).collect();
        let resolved_ip = ip_hint.or_else(|| {
            let ip = effective_request_ip();
            (!ip.is_unspecified()).then(|| ip.to_string())
        });
        self.sessions.insert(
            sid_sha256,
            Session {
                csrf: csrf.clone(),
                generation: generation(store)?,
                born: now,
                seen: now,
                remember_me,
                sudo_until: None,
                id_prefix,
                ip_hint: sanitize_hint(resolved_ip, 64),
                ua_hint: sanitize_hint(ua_hint, 160),
                unlock_ticket: None,
                step_up_attempts: Vec::new(),
            },
        );
        self.flush_sessions(store);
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
        let policy = &self.policy;
        self.sessions
            .retain(|_, v| v.generation == current_gen && session_alive(v, policy, now));
        let key = digest_bytes(session_id.as_bytes());
        let needs_flush = {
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
            let bumped = session.seen != now;
            session.seen = now;
            bumped
        };
        if needs_flush {
            self.maybe_flush_seen(store, now);
        }
        self.sessions
            .get_mut(&key)
            .ok_or_else(|| DomainError::new(ErrorCode::Unauthorized, "session expired or missing"))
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
            session.generation == current_gen && session_alive(session, &self.policy, now)
        })
    }

    /// Read-only check returning whether the given session currently has active sudo elevation.
    pub fn is_session_sudo_active(&self, store: &ReleaseStore, session_id: &str) -> bool {
        if !self.is_session_valid(store, session_id) {
            return false;
        }
        let now = now_secs();
        let key = digest_bytes(session_id.as_bytes());
        self.sessions
            .get(&key)
            .is_some_and(|s| session_sudo_remaining(s, &self.policy, now).is_some())
    }

    pub fn session_sudo_remaining_secs(&self, session: &Session, now: u64) -> Option<u64> {
        session_sudo_remaining(session, &self.policy, now)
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
        let ttl = self.policy.sudo_ttl_secs;
        let ticket = random_hex32();
        {
            let session = self.validate_session(store, session_id, Some(csrf))?;
            let exp = now.saturating_add(ttl);
            session.sudo_until = Some(exp);
            session.unlock_ticket = Some((ticket.clone(), exp));
        }
        self.flush_sessions(store);
        Ok(ticket)
    }

    pub fn lock_session(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
    ) -> Result<(), DomainError> {
        {
            let session = self.validate_session(store, session_id, Some(csrf))?;
            session.sudo_until = None;
            session.unlock_ticket = None;
        }
        self.flush_sessions(store);
        Ok(())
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
        let sudo_mode = self.policy.sudo_mode;
        let sudo_ttl = self.policy.sudo_ttl_secs;
        let (valid, slid) = {
            let session = self.validate_session(store, session_id, Some(csrf))?;
            if sudo_mode == SudoMode::Off {
                return Ok(true);
            }
            let valid = match ticket {
                Some(provided) => match session.unlock_ticket.as_ref() {
                    Some((stored, exp)) => {
                        now < *exp && bool::from(stored.as_bytes().ct_eq(provided.as_bytes()))
                    }
                    None => session.sudo_until.is_some_and(|exp| now < exp),
                },
                None => {
                    session.sudo_until.is_some_and(|exp| now < exp)
                        || session
                            .unlock_ticket
                            .as_ref()
                            .is_some_and(|(_, exp)| now < *exp)
                }
            };
            if valid && sudo_mode == SudoMode::Sensitive {
                let new_exp = now.saturating_add(sudo_ttl);
                session.sudo_until = Some(new_exp);
                if let Some((_, exp)) = session.unlock_ticket.as_mut() {
                    *exp = new_exp;
                }
                (true, true)
            } else {
                // Under `SudoMode::Strict`, sudo expires strictly at the original fixed deadline (no sliding extension).
                (valid, false)
            }
        };
        if slid {
            self.maybe_flush_seen(store, now);
        }
        Ok(valid)
    }

    /// Check whether the authenticated session currently holds an unexpired Step-Up unlock window.
    pub fn has_active_step_up(
        &mut self,
        store: &ReleaseStore,
        session_id: &str,
        csrf: &str,
    ) -> Result<bool, DomainError> {
        self.verify_step_up(store, session_id, csrf, None)
    }

    pub fn logout(&mut self, session_id: &str) {
        self.sessions.remove(&digest_bytes(session_id.as_bytes()));
    }

    pub fn logout_and_persist(&mut self, store: &ReleaseStore, session_id: &str) {
        self.logout(session_id);
        self.flush_sessions(store);
    }

    pub fn list_sessions(
        &mut self,
        store: &ReleaseStore,
        current_session_id: &str,
    ) -> Result<Vec<SessionInfo>, DomainError> {
        let now = now_secs();
        let current_gen = generation(store)?;
        let policy = &self.policy;
        self.sessions
            .retain(|_, v| v.generation == current_gen && session_alive(v, policy, now));
        let current_key = digest_bytes(current_session_id.as_bytes());
        let mut items: Vec<SessionInfo> = self
            .sessions
            .iter()
            .map(|(k, s)| SessionInfo {
                id_prefix: s.id_prefix.clone(),
                current: k == &current_key,
                born: s.born,
                seen: s.seen,
                remember_me: s.remember_me,
                sudo_active: session_sudo_remaining(s, &self.policy, now).is_some(),
                ip_hint: s.ip_hint.clone(),
                ua_hint: s.ua_hint.clone(),
            })
            .collect();
        items.sort_by(|a, b| b.current.cmp(&a.current).then_with(|| b.seen.cmp(&a.seen)));
        Ok(items)
    }

    pub fn active_session_count(&mut self, store: &ReleaseStore) -> usize {
        let now = now_secs();
        if let Ok(current_gen) = generation(store) {
            let policy = &self.policy;
            self.sessions
                .retain(|_, v| v.generation == current_gen && session_alive(v, policy, now));
        }
        self.sessions.len()
    }

    pub fn revoke_sessions(
        &mut self,
        store: &ReleaseStore,
        current_session_id: &str,
        id_prefix: Option<&str>,
        all_other: bool,
    ) -> Result<usize, DomainError> {
        let current_key = digest_bytes(current_session_id.as_bytes());
        let before = self.sessions.len();
        if all_other {
            self.sessions.retain(|k, _| k == &current_key);
        } else if let Some(prefix) = id_prefix.map(str::trim).filter(|s| !s.is_empty()) {
            self.sessions.retain(|_, s| s.id_prefix != prefix);
        } else {
            return Err(DomainError::validation(
                "specify either `id_prefix` or `all_other: true`",
            ));
        }
        let revoked = before.saturating_sub(self.sessions.len());
        self.flush_sessions(store);
        Ok(revoked)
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

    #[test]
    fn sessions_and_sudo_survive_restart_without_storing_raw_tokens() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        set_admin_account(&store, "ops_alice", "StrongPass123!").unwrap();
        assert_eq!(account_username(&store).as_deref(), Some("ops_alice"));

        let mut auth = AdminAuth::load_from_store(&store);
        let (sid, csrf) = auth
            .create_session_with_options(
                &store,
                true,
                Some("203.0.113.5".into()),
                Some("TestAgent/1.0".into()),
            )
            .unwrap();
        let _ticket = auth.complete_step_up(&store, &sid, &csrf).unwrap();

        // Verify sessions.json exists and NEVER contains the raw session ID.
        let raw_json = fs::read_to_string(store.state_dir.join("admin/sessions.json")).unwrap();
        assert!(
            !raw_json.contains(&sid),
            "sessions.json must never store raw session token"
        );
        assert!(raw_json.contains(&digest_bytes(sid.as_bytes())));

        // Simulate daemon restart via fresh AdminAuth::load_from_store(&store).
        let mut restarted = AdminAuth::load_from_store(&store);
        assert!(
            restarted
                .validate_session(&store, &sid, Some(&csrf))
                .is_ok()
        );
        assert!(restarted.is_session_sudo_active(&store, &sid));
        // Server-bound sliding sudo works with ticket=None (F5 reload / restart).
        assert!(restarted.verify_step_up(&store, &sid, &csrf, None).unwrap());

        // Explicit lock clears sudo immediately and persists across reload.
        restarted.lock_session(&store, &sid, &csrf).unwrap();
        assert!(!restarted.is_session_sudo_active(&store, &sid));
        let reloaded = AdminAuth::load_from_store(&store);
        assert!(!reloaded.is_session_sudo_active(&store, &sid));
    }

    #[test]
    fn auth_policy_persistence_validation_and_session_revocation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        set_admin_account(&store, "ops_bob", "StrongPass123!").unwrap();

        let mut auth = AdminAuth::load_from_store(&store);
        let invalid = AuthPolicy {
            sudo_ttl_secs: 60, // below 300s minimum
            ..AuthPolicy::default()
        };
        assert!(auth.set_policy(&store, invalid).is_err());

        let updated = AuthPolicy {
            sudo_mode: SudoMode::Off,
            sudo_ttl_secs: 3_600,
            ..AuthPolicy::default()
        };
        auth.set_policy(&store, updated.clone()).unwrap();

        let mut reloaded = AdminAuth::load_from_store(&store);
        assert_eq!(reloaded.policy(), &updated);

        let (sid1, csrf1) = reloaded.create_session(&store).unwrap();
        let (sid2, _csrf2) = reloaded.create_session(&store).unwrap();
        // SudoMode::Off automatically allows step-up without unlock.
        assert!(
            reloaded
                .verify_step_up(&store, &sid1, &csrf1, None)
                .unwrap()
        );

        let list = reloaded.list_sessions(&store, &sid1).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|s| s.current));

        let revoked = reloaded.revoke_sessions(&store, &sid1, None, true).unwrap();
        assert_eq!(revoked, 1);
        assert!(!reloaded.is_session_valid(&store, &sid2));
        assert!(reloaded.is_session_valid(&store, &sid1));
    }

    #[test]
    fn rfc6238_totp_sha1_vectors_window_and_single_use_recovery() {
        // RFC 6238 Appendix B SHA-1 test vectors (6 digits, 30s period, key = "12345678901234567890")
        let key = b"12345678901234567890";
        assert_eq!(totp_code_at(key, 59), "287082");
        assert_eq!(totp_code_at(key, 1_111_111_109), "081804");
        assert_eq!(totp_code_at(key, 1_111_111_111), "050471");
        assert_eq!(totp_code_at(key, 1_234_567_890), "005924");
        assert_eq!(totp_code_at(key, 2_000_000_000), "279037");

        let b32 = base32_encode(key);
        assert_eq!(base32_decode(&b32).as_deref(), Some(key.as_slice()));

        // ±1 step clock skew window works; ±2 steps rejected
        let code_at_120 = totp_code_at(key, 120);
        assert!(verify_totp_code_at(&b32, &code_at_120, 90));
        assert!(verify_totp_code_at(&b32, &code_at_120, 120));
        assert!(verify_totp_code_at(&b32, &code_at_120, 150));
        assert!(!verify_totp_code_at(&b32, &code_at_120, 180));

        // Full lifecycle: setup -> enable -> require totp on login -> single-use recovery -> disable
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        set_admin_account(&store, "ops_totp", "StrongPass123!").unwrap();
        assert_eq!(totp_status(&store), (false, 0));

        let (secret, uri) = begin_totp_setup(&store, "nodectl").unwrap();
        assert!(uri.starts_with("otpauth://totp/nodectl:ops_totp?secret="));
        let secret_bytes = base32_decode(&secret).unwrap();
        let live_code = totp_code_at(&secret_bytes, now_secs());
        let recovery_codes = enable_totp(&store, &live_code).unwrap();
        assert_eq!(recovery_codes.len(), 8);
        assert_eq!(totp_status(&store), (true, 8));

        // Missing TOTP code returns totp_required
        let missing_err = verify_login_credentials_with_totp(
            &store,
            Some("ops_totp"),
            Some("StrongPass123!"),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(missing_err.code, ErrorCode::Unauthorized);
        assert_eq!(missing_err.detail, "totp_required");

        // Valid TOTP code passes
        verify_login_credentials_with_totp(
            &store,
            Some("ops_totp"),
            Some("StrongPass123!"),
            None,
            Some(&live_code),
        )
        .unwrap();

        // Recovery code works ONCE, then is rejected on replay
        let first_recovery = &recovery_codes[0];
        verify_login_credentials_with_totp(
            &store,
            Some("ops_totp"),
            Some("StrongPass123!"),
            None,
            Some(first_recovery),
        )
        .unwrap();
        assert_eq!(totp_status(&store), (true, 7));
        assert!(
            verify_login_credentials_with_totp(
                &store,
                Some("ops_totp"),
                Some("StrongPass123!"),
                None,
                Some(first_recovery),
            )
            .is_err()
        );

        // Disable clears everything
        disable_totp(&store).unwrap();
        assert_eq!(totp_status(&store), (false, 0));
        verify_login_credentials_with_totp(
            &store,
            Some("ops_totp"),
            Some("StrongPass123!"),
            None,
            None,
        )
        .unwrap();
    }
}
