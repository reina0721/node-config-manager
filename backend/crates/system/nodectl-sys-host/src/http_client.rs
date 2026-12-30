//! Pure-Rust streaming HTTPS client (`ureq` + `rustls`/`ring` + `webpki-roots`).
//!
//! Enforces HTTPS-only transport, bounded response sizes, streaming inline SHA-256
//! verification, constant-time digest comparison, proxy environment inheritance, and
//! in-memory bearer token handling without spawning `curl`.

use nodectl_kernel::{DomainError, ErrorCode};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
    thread,
    time::Duration,
};
use subtle::ConstantTimeEq;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_MAX_RETRIES: u32 = 2;

/// Build a hardened HTTPS-only `ureq::Agent` backed by `rustls` + `ring` + `webpki-roots`.
pub fn build_https_agent(timeout: Duration, max_redirects: u32) -> ureq::Agent {
    // Deliberately use `ring` to share the workspace's single TLS crypto backend and avoid `aws-lc-sys` C-FFI bloat.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(provider)
        .build();

    ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .timeout_connect(Some(DEFAULT_CONNECT_TIMEOUT.min(timeout)))
        .timeout_global(Some(timeout))
        .max_redirects(max_redirects)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .user_agent(format!("nodectl/{}", env!("CARGO_PKG_VERSION")))
        .proxy(ureq::Proxy::try_from_env())
        .build()
        .new_agent()
}

fn ensure_https_url(url: &str) -> Result<(), DomainError> {
    if !url.starts_with("https://") {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            "HTTPS-only policy rejected non-https URL",
        ));
    }
    Ok(())
}

fn ct_eq_hex(observed: &str, expected: &str) -> bool {
    let a = observed.trim().to_ascii_lowercase();
    let b = expected.trim().to_ascii_lowercase();
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn parse_retry_after_secs(resp: &ureq::http::Response<ureq::Body>) -> Option<u64> {
    resp.headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn read_response_bounded(
    resp: &mut ureq::http::Response<ureq::Body>,
    max_bytes: u64,
    context: &str,
) -> Result<Vec<u8>, DomainError> {
    if let Some(len) = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && len > max_bytes
    {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("{context} content-length ({len} B) exceeds cap ({max_bytes} B)"),
        ));
    }
    let mut out = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| DomainError::io(format!("read HTTPS response ({context})"), e))?;
    if out.len() as u64 > max_bytes {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("{context} response body exceeds cap ({max_bytes} B)"),
        ));
    }
    Ok(out)
}

fn stream_verified_to_file<R: Read>(
    mut reader: R,
    dest: &Path,
    expected_sha256: Option<&str>,
    max_bytes: u64,
) -> Result<String, DomainError> {
    let parent = dest
        .parent()
        .ok_or_else(|| DomainError::validation("missing download destination parent dir"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| DomainError::io("create download temp file", e))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; STREAM_CHUNK_BYTES];

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| DomainError::io("stream HTTPS download body", e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("downloaded payload exceeds cap ({max_bytes} B)"),
            ));
        }
        hasher.update(&buf[..n]);
        staged
            .write_all(&buf[..n])
            .map_err(|e| DomainError::io("write downloaded chunk", e))?;
    }

    let digest = hex::encode(hasher.finalize());
    if let Some(expected) = expected_sha256
        && !ct_eq_hex(&digest, expected)
    {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            "downloaded payload SHA-256 mismatch",
        ));
    }

    staged
        .as_file()
        .sync_all()
        .map_err(|e| DomainError::io("sync downloaded file", e))?;
    staged
        .persist(dest)
        .map_err(|e| DomainError::io("persist downloaded file", e.error))?;
    Ok(digest)
}

/// Stream an HTTPS download in 64 KiB chunks into a sibling temp file while computing
/// SHA-256 inline, retrying up to 2 times on transient transport or 5xx errors, and
/// atomically persisting to `dest` only after status, byte-cap, and SHA-256 verification succeed.
pub fn download_https_verified(
    url: &str,
    dest: &Path,
    expected_sha256: Option<&str>,
    max_bytes: u64,
    timeout: Duration,
) -> Result<String, DomainError> {
    ensure_https_url(url)?;
    let agent = build_https_agent(timeout, 5);
    let mut last_err: Option<DomainError> = None;

    for attempt in 0..=DOWNLOAD_MAX_RETRIES {
        match agent.get(url).call() {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                if (500..=599).contains(&status) {
                    last_err = Some(DomainError::new(
                        ErrorCode::RuntimeFailed,
                        format!("HTTPS download returned HTTP {status}"),
                    ));
                    if attempt < DOWNLOAD_MAX_RETRIES {
                        thread::sleep(Duration::from_millis(400 * u64::from(attempt + 1)));
                        continue;
                    }
                    break;
                }
                if !(200..300).contains(&status) {
                    return Err(DomainError::new(
                        ErrorCode::RuntimeFailed,
                        format!("HTTPS download failed with HTTP {status}"),
                    ));
                }
                if let Some(len) = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    && len > max_bytes
                {
                    return Err(DomainError::new(
                        ErrorCode::PolicyViolation,
                        format!(
                            "HTTPS download content-length ({len} B) exceeds cap ({max_bytes} B)"
                        ),
                    ));
                }
                return stream_verified_to_file(
                    resp.body_mut().as_reader(),
                    dest,
                    expected_sha256,
                    max_bytes,
                );
            }
            Err(err) => {
                last_err = Some(DomainError::new(
                    ErrorCode::RuntimeFailed,
                    format!("HTTPS download transport error: {err}"),
                ));
                if attempt < DOWNLOAD_MAX_RETRIES {
                    thread::sleep(Duration::from_millis(400 * u64::from(attempt + 1)));
                    continue;
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        DomainError::new(
            ErrorCode::RuntimeFailed,
            "HTTPS download failed after retries",
        )
    }))
}

/// Fetch an HTTPS JSON/text endpoint with custom headers, returning `(status, retry_after_secs, body)`.
pub fn fetch_https_json(
    url: &str,
    max_bytes: u64,
    timeout: Duration,
    headers: &[(&str, &str)],
) -> Result<(u16, Option<u64>, Vec<u8>), DomainError> {
    ensure_https_url(url)?;
    let agent = build_https_agent(timeout, 5);
    let mut req = agent.get(url);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let mut resp = req.call().map_err(|e| {
        DomainError::new(
            ErrorCode::RuntimeFailed,
            format!("HTTPS GET transport error: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    let retry_after = parse_retry_after_secs(&resp);
    let body = read_response_bounded(&mut resp, max_bytes, "HTTPS GET")?;
    Ok((status, retry_after, body))
}

/// Send an authenticated HTTPS JSON API request (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`)
/// keeping the bearer token strictly in-memory over TLS.
pub fn send_https_request(
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&[u8]>,
    max_bytes: u64,
    timeout: Duration,
) -> Result<(u16, Option<u64>, Vec<u8>), DomainError> {
    ensure_https_url(url)?;
    let agent = build_https_agent(timeout, 0);
    let auth_header = bearer.map(|tok| format!("Bearer {tok}"));

    let mut resp = match method {
        "GET" => {
            let mut req = agent.get(url);
            if let Some(auth) = &auth_header {
                req = req.header("Authorization", auth);
            }
            req.call()
        }
        "DELETE" => {
            let mut req = agent.delete(url);
            if let Some(auth) = &auth_header {
                req = req.header("Authorization", auth);
            }
            req.call()
        }
        "POST" => {
            let mut req = agent.post(url).header("Content-Type", "application/json");
            if let Some(auth) = &auth_header {
                req = req.header("Authorization", auth);
            }
            match body {
                Some(b) => req.send(b),
                None => req.send_empty(),
            }
        }
        "PUT" => {
            let mut req = agent.put(url).header("Content-Type", "application/json");
            if let Some(auth) = &auth_header {
                req = req.header("Authorization", auth);
            }
            match body {
                Some(b) => req.send(b),
                None => req.send_empty(),
            }
        }
        "PATCH" => {
            let mut req = agent.patch(url).header("Content-Type", "application/json");
            if let Some(auth) = &auth_header {
                req = req.header("Authorization", auth);
            }
            match body {
                Some(b) => req.send(b),
                None => req.send_empty(),
            }
        }
        other => {
            return Err(DomainError::validation(format!(
                "unsupported HTTPS method `{other}`"
            )));
        }
    }
    .map_err(|e| {
        DomainError::new(
            ErrorCode::RuntimeFailed,
            format!("HTTPS {method} transport error: {e}"),
        )
    })?;

    let status = resp.status().as_u16();
    let retry_after = parse_retry_after_secs(&resp);
    let resp_body = read_response_bounded(&mut resp, max_bytes, method)?;
    Ok((status, retry_after, resp_body))
}

/// Resolve a single HTTPS redirect `Location` header without following redirects.
pub fn resolve_https_redirect_location(
    url: &str,
    timeout: Duration,
) -> Result<String, DomainError> {
    ensure_https_url(url)?;
    let agent = build_https_agent(timeout, 0);
    let resp = agent.get(url).call().map_err(|e| {
        DomainError::new(
            ErrorCode::RuntimeFailed,
            format!("HTTPS redirect probe failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    if !(300..400).contains(&status) {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!("expected HTTPS redirect status (3xx), got HTTP {status}"),
        ));
    }
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::RuntimeFailed,
                "HTTPS redirect response missing Location header",
            )
        })?;
    ensure_https_url(location)?;
    Ok(location.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_kernel::digest_bytes;
    use std::io::Cursor;

    #[test]
    fn rejects_plaintext_http_urls_before_network_io() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out.bin");

        let dl_err = download_https_verified(
            "http://example.com/file.bin",
            &dest,
            None,
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(dl_err.code, ErrorCode::PolicyViolation);

        let json_err = fetch_https_json(
            "http://api.example.com/v1",
            1024,
            Duration::from_secs(5),
            &[],
        )
        .unwrap_err();
        assert_eq!(json_err.code, ErrorCode::PolicyViolation);

        let req_err = send_https_request(
            "GET",
            "http://api.example.com/v1",
            Some("tok"),
            None,
            1024,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(req_err.code, ErrorCode::PolicyViolation);

        let redir_err = resolve_https_redirect_location(
            "http://github.com/org/repo/releases/latest",
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(redir_err.code, ErrorCode::PolicyViolation);
    }

    #[test]
    fn stream_verified_to_file_enforces_inline_sha256_and_byte_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let payload = b"verified-release-payload-bytes";
        let good_sha = digest_bytes(payload);

        // Matching SHA-256 persists atomically
        let ok_dest = tmp.path().join("good.bin");
        let observed =
            stream_verified_to_file(Cursor::new(payload), &ok_dest, Some(&good_sha), 1024).unwrap();
        assert_eq!(observed, good_sha);
        assert_eq!(std::fs::read(&ok_dest).unwrap(), payload);

        // Mismatched SHA-256 fails closed without persisting destination
        let bad_dest = tmp.path().join("bad.bin");
        let wrong_sha = "0".repeat(64);
        let err = stream_verified_to_file(Cursor::new(payload), &bad_dest, Some(&wrong_sha), 1024)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyViolation);
        assert!(!bad_dest.exists());

        // Oversized payload fails closed without persisting destination
        let cap_dest = tmp.path().join("cap.bin");
        let cap_err =
            stream_verified_to_file(Cursor::new(payload), &cap_dest, None, 8).unwrap_err();
        assert_eq!(cap_err.code, ErrorCode::PolicyViolation);
        assert!(!cap_dest.exists());
    }
}
