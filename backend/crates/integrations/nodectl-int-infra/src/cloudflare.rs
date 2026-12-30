use nodectl_contracts::api_dto::{DnsDomainZoneCheck, DnsVerifyResponse};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_sys_host::http_client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CLOUDFLARE_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const CLOUDFLARE_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Narrow HTTPS transport seam for `CloudflareClient`, keeping bearer tokens strictly in-memory
/// over TLS in production while enabling deterministic unit-test injection.
pub trait CloudflareHttp: Send + Sync {
    fn send(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(u16, Option<u64>, Vec<u8>), DomainError>;
}

/// Default pure-Rust `ureq` + `rustls` HTTPS transport for `CloudflareClient`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UreqCloudflareHttp;

impl CloudflareHttp for UreqCloudflareHttp {
    fn send(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(u16, Option<u64>, Vec<u8>), DomainError> {
        http_client::send_https_request(
            method,
            url,
            Some(bearer),
            body,
            CLOUDFLARE_MAX_RESPONSE_BYTES,
            timeout,
        )
    }
}

pub const MAX_IDEMPOTENT_ATTEMPTS: u32 = 4;
pub const BACKOFF_BASE_MS: u64 = 200;
pub const BACKOFF_CAP_MS: u64 = 4_000;
pub const MAX_RETRY_AFTER_MS: u64 = 10_000;

static JITTER_STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

fn next_jitter_u64() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    // SplitMix64 mixing monotonic counter + subsecond entropy (zero external crate needed).
    let mut z = JITTER_STATE
        .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        .wrapping_add(nanos);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Compute AWS-style Full-Jitter exponential backoff bounded by `cap_ms`, honoring upstream
/// `Retry-After` seconds (clamped to `MAX_RETRY_AFTER_MS` so untrusted headers cannot stall workers).
pub fn compute_full_jitter_backoff(
    attempt: u32,
    retry_after_secs: Option<u64>,
    base_ms: u64,
    cap_ms: u64,
    random_u64: u64,
) -> Duration {
    let exp_ceiling = cap_ms.min(base_ms.saturating_mul(1u64 << attempt.min(10)));
    let jittered_ms = if exp_ceiling == 0 {
        0
    } else {
        random_u64 % (exp_ceiling + 1)
    };
    let effective_ms = match retry_after_secs {
        Some(secs) => secs
            .saturating_mul(1000)
            .min(MAX_RETRY_AFTER_MS)
            .max(jittered_ms),
        None => jittered_ms,
    };
    Duration::from_millis(effective_ms)
}

fn is_retryable_idempotent(method: &str, status: u16) -> bool {
    matches!(method, "GET" | "PUT") && (status == 429 || (500..=599).contains(&status))
}

fn validate_dns_query_host(raw: &str) -> Result<String, DomainError> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DomainError::validation(format!(
            "invalid Cloudflare DNS hostname `{raw}`"
        )));
    }
    let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.starts_with('.')
        || normalized.contains("..")
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(DomainError::validation(format!(
            "invalid Cloudflare DNS hostname `{raw}`"
        )));
    }
    Ok(normalized)
}

fn validate_cf_id<'a>(id: &'a str, label: &str) -> Result<&'a str, DomainError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DomainError::validation(format!(
            "invalid Cloudflare {label} identifier"
        )));
    }
    Ok(id)
}

fn validate_dns_record_type(record_type: &str) -> Result<&str, DomainError> {
    if record_type.is_empty()
        || record_type.len() > 16
        || !record_type.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(DomainError::validation(format!(
            "invalid Cloudflare DNS record type `{record_type}`"
        )));
    }
    Ok(record_type)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordSpec {
    pub name: String,
    pub record_type: String,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsChange {
    pub zone_id: String,
    pub record_id: Option<String>,
    pub spec: DnsRecordSpec,
    pub previous_content: Option<String>,
}

type SleepFn = Arc<dyn Fn(Duration) + Send + Sync>;

/// Pure-Rust Cloudflare v4 DNS client sending bearer tokens strictly in-memory over TLS,
/// with a request-scoped Zone ID cache and Full-Jitter + `Retry-After` bounded exponential
/// backoff for idempotent `GET`/`PUT` calls.
pub struct CloudflareClient {
    http: Arc<dyn CloudflareHttp>,
    token: String,
    zone_cache: Mutex<HashMap<String, String>>,
    sleeper: SleepFn,
}

impl CloudflareClient {
    pub fn new(token: String) -> Result<Self, DomainError> {
        Self::with_transport(Arc::new(UreqCloudflareHttp), token)
    }

    pub fn with_transport(
        http: Arc<dyn CloudflareHttp>,
        token: String,
    ) -> Result<Self, DomainError> {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(DomainError::validation("invalid Cloudflare API token"));
        }
        Ok(Self {
            http,
            token: trimmed.to_owned(),
            zone_cache: Mutex::new(HashMap::new()),
            sleeper: Arc::new(thread::sleep),
        })
    }

    pub fn with_sleeper<F>(mut self, f: F) -> Self
    where
        F: Fn(Duration) + Send + Sync + 'static,
    {
        self.sleeper = Arc::new(f);
        self
    }

    fn sanitize(&self, raw: &str) -> String {
        let cleaned = raw.replace(&self.token, "[REDACTED]");
        let one_line = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut out = String::new();
        for (idx, ch) in one_line.chars().enumerate() {
            if idx >= 240 {
                out.push_str("...");
                break;
            }
            out.push(ch);
        }
        out
    }

    fn request_once(
        &self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Option<u64>, Vec<u8>), DomainError> {
        let payload_bytes = match body {
            Some(payload) => Some(serde_json::to_vec(payload).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode CF body").with_source(e)
            })?),
            None => None,
        };
        self.http
            .send(
                method,
                url,
                &self.token,
                payload_bytes.as_deref(),
                CLOUDFLARE_REQUEST_TIMEOUT,
            )
            .map_err(|err| {
                DomainError::new(
                    ErrorCode::RuntimeFailed,
                    format!(
                        "Cloudflare API transport failed: {}",
                        self.sanitize(&err.detail)
                    ),
                )
            })
    }

    fn request_raw(
        &self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), DomainError> {
        let max_attempts = if matches!(method, "GET" | "PUT") {
            MAX_IDEMPOTENT_ATTEMPTS
        } else {
            1
        };
        let mut attempt = 0u32;
        loop {
            let (status, retry_after, resp_bytes) = self.request_once(method, url, body)?;
            if attempt + 1 < max_attempts && is_retryable_idempotent(method, status) {
                let delay = compute_full_jitter_backoff(
                    attempt,
                    retry_after,
                    BACKOFF_BASE_MS,
                    BACKOFF_CAP_MS,
                    next_jitter_u64(),
                );
                (self.sleeper)(delay);
                attempt += 1;
                continue;
            }
            let parsed: Value = serde_json::from_slice(&resp_bytes).map_err(|e| {
                DomainError::new(
                    ErrorCode::RuntimeFailed,
                    format!("invalid Cloudflare JSON response (HTTP {status})"),
                )
                .with_source(e)
            })?;
            return Ok((status, parsed));
        }
    }

    fn format_cf_errors(&self, parsed: &Value) -> (Option<i64>, String) {
        let mut first_code = None;
        let mut parts = Vec::new();
        if let Some(arr) = parsed["errors"].as_array() {
            for entry in arr {
                let code = entry["code"].as_i64();
                if first_code.is_none() {
                    first_code = code;
                }
                let msg = entry["message"].as_str().unwrap_or("unknown error");
                match code {
                    Some(c) => parts.push(format!("[{c}] {msg}")),
                    None => parts.push(msg.to_owned()),
                }
            }
        }
        let summary = if parts.is_empty() {
            "Cloudflare API reported failure".to_owned()
        } else {
            self.sanitize(&parts.join("; "))
        };
        (first_code, summary)
    }

    fn request(&self, method: &str, url: &str, body: Option<&Value>) -> Result<Value, DomainError> {
        let (status, parsed) = self.request_raw(method, url, body)?;
        if (200..300).contains(&status) && parsed["success"] == Value::Bool(true) {
            return Ok(parsed);
        }
        let (cf_code, summary) = self.format_cf_errors(&parsed);
        if status == 403 {
            return Err(DomainError::new(
                ErrorCode::Forbidden,
                format!("Cloudflare API token lacks required permission (HTTP 403): {summary}"),
            ));
        }
        if status == 401 || matches!(cf_code, Some(10000 | 9109 | 6003)) {
            return Err(DomainError::new(
                ErrorCode::Unauthorized,
                format!("Cloudflare API token rejected (HTTP {status}): {summary}"),
            ));
        }
        Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!("Cloudflare API error (HTTP {status}): {summary}"),
        ))
    }

    /// Read-only verification of token status (`/user/tokens/verify`) and zone/DNS read access
    /// for each provided hostname. Never creates or mutates DNS records.
    pub fn verify_token(&self, domains: &[String]) -> Result<DnsVerifyResponse, DomainError> {
        let (status, parsed) = self.request_raw(
            "GET",
            "https://api.cloudflare.com/client/v4/user/tokens/verify",
            None,
        )?;
        if !(200..300).contains(&status) || parsed["success"] != Value::Bool(true) {
            let (_, summary) = self.format_cf_errors(&parsed);
            return Ok(DnsVerifyResponse {
                valid: false,
                token_status: "invalid".into(),
                expires_on: None,
                domains: Vec::new(),
                detail: Some(format!("HTTP {status}: {summary}")),
            });
        }

        let token_status = parsed["result"]["status"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        let expires_on = parsed["result"]["expires_on"].as_str().map(str::to_owned);
        let token_active = token_status == "active";

        let mut unique_domains: Vec<String> = Vec::new();
        for raw in domains {
            let host = raw.trim().to_ascii_lowercase();
            if !host.is_empty() && !unique_domains.contains(&host) {
                unique_domains.push(host);
            }
        }

        let mut domain_checks = Vec::with_capacity(unique_domains.len());
        let mut all_domains_ok = true;
        if token_active {
            for host in unique_domains {
                match self.discover_zone(&host) {
                    Ok(zone_id) => {
                        let safe_host = match validate_dns_query_host(&host) {
                            Ok(h) => h,
                            Err(err) => {
                                all_domains_ok = false;
                                domain_checks.push(DnsDomainZoneCheck {
                                    hostname: host,
                                    zone_id: Some(zone_id),
                                    accessible: false,
                                    detail: Some(err.detail),
                                    current_a_records: Vec::new(),
                                    current_aaaa_records: Vec::new(),
                                });
                                continue;
                            }
                        };
                        let probe_url = format!(
                            "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?name={safe_host}&per_page=20"
                        );
                        match self.request("GET", &probe_url, None) {
                            Ok(records_res) => {
                                let mut current_a = Vec::new();
                                let mut current_aaaa = Vec::new();
                                if let Some(arr) = records_res["result"].as_array() {
                                    for rec in arr {
                                        let rtype = rec["type"].as_str().unwrap_or_default();
                                        let content = rec["content"].as_str().unwrap_or_default();
                                        if rtype == "A" && !content.is_empty() {
                                            current_a.push(content.to_owned());
                                        } else if rtype == "AAAA" && !content.is_empty() {
                                            current_aaaa.push(content.to_owned());
                                        }
                                    }
                                }
                                domain_checks.push(DnsDomainZoneCheck {
                                    hostname: host,
                                    zone_id: Some(zone_id),
                                    accessible: true,
                                    detail: None,
                                    current_a_records: current_a,
                                    current_aaaa_records: current_aaaa,
                                });
                            }
                            Err(err) => {
                                all_domains_ok = false;
                                domain_checks.push(DnsDomainZoneCheck {
                                    hostname: host,
                                    zone_id: Some(zone_id),
                                    accessible: false,
                                    detail: Some(err.detail),
                                    current_a_records: Vec::new(),
                                    current_aaaa_records: Vec::new(),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        all_domains_ok = false;
                        domain_checks.push(DnsDomainZoneCheck {
                            hostname: host,
                            zone_id: None,
                            accessible: false,
                            detail: Some(err.detail),
                            current_a_records: Vec::new(),
                            current_aaaa_records: Vec::new(),
                        });
                    }
                }
            }
        }

        let valid = token_active && all_domains_ok;
        let detail = if !token_active {
            Some(format!("Cloudflare token status is `{token_status}`"))
        } else if !all_domains_ok {
            Some("Token is active, but one or more configured domains could not be accessed in Cloudflare Zones/DNS".into())
        } else {
            None
        };

        Ok(DnsVerifyResponse {
            valid,
            token_status,
            expires_on,
            domains: domain_checks,
            detail,
        })
    }

    /// Discover the active Cloudflare Zone ID governing `hostname`, consulting and populating
    /// the request-scoped `HashMap<String, String>` Zone ID cache across all suffix candidates.
    pub fn discover_zone(&self, hostname: &str) -> Result<String, DomainError> {
        let normalized = validate_dns_query_host(hostname)?;
        let labels: Vec<&str> = normalized.split('.').collect();
        let candidates: Vec<String> = (0..labels.len().saturating_sub(1))
            .map(|start| labels[start..].join("."))
            .collect();

        if let Ok(cache) = self.zone_cache.lock() {
            for cand in &candidates {
                if let Some(id) = cache.get(cand) {
                    return Ok(id.clone());
                }
            }
        }

        for candidate in &candidates {
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones?name={candidate}&status=active"
            );
            let res = self.request("GET", &url, None)?;
            if let Some(id) = res["result"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|z| z["id"].as_str())
            {
                let zone_id = validate_cf_id(id, "zone")?.to_owned();
                if let Ok(mut cache) = self.zone_cache.lock() {
                    cache.insert(candidate.clone(), zone_id.clone());
                    cache.insert(normalized, zone_id.clone());
                }
                return Ok(zone_id);
            }
        }
        Err(DomainError::new(
            ErrorCode::NotFound,
            format!("no active Cloudflare zone found for {hostname}"),
        ))
    }

    pub fn upsert_record(
        &self,
        zone_id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsChange, DomainError> {
        let zone_id = validate_cf_id(zone_id, "zone")?;
        let safe_name = validate_dns_query_host(&spec.name)?;
        let safe_type = validate_dns_record_type(&spec.record_type)?;
        let query_url = format!(
            "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type={safe_type}&name={safe_name}"
        );
        let existing = self.request("GET", &query_url, None)?;
        let first = existing["result"].as_array().and_then(|a| a.first());
        let body = json!({
            "type": safe_type,
            "name": safe_name,
            "content": spec.content,
            "proxied": false,
            "ttl": 1
        });
        if let Some(record) = first {
            let record_id = record["id"]
                .as_str()
                .ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RuntimeFailed,
                        "Cloudflare DNS record response missing `id`",
                    )
                })
                .and_then(|id| validate_cf_id(id, "record").map(str::to_owned))?;
            let prev = record["content"].as_str().map(str::to_owned);
            if prev.as_deref() != Some(spec.content.as_str()) {
                let put_url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}"
                );
                // Idempotent full-record `PUT` enables safe automatic retry on HTTP 429 / 5xx.
                self.request("PUT", &put_url, Some(&body))?;
            }
            Ok(DnsChange {
                zone_id: zone_id.to_owned(),
                record_id: Some(record_id),
                spec: spec.clone(),
                previous_content: prev,
            })
        } else {
            let post_url =
                format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
            let created = self.request("POST", &post_url, Some(&body))?;
            let record_id = created["result"]["id"].as_str().map(str::to_owned);
            Ok(DnsChange {
                zone_id: zone_id.to_owned(),
                record_id,
                spec: spec.clone(),
                previous_content: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type MockResp = (u16, Option<u64>, Vec<u8>);

    struct MockTransport {
        responses: Mutex<Vec<MockResp>>,
        calls: Mutex<Vec<(String, String)>>,
    }

    impl MockTransport {
        fn new(responses: Vec<MockResp>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses),
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    impl CloudflareHttp for MockTransport {
        fn send(
            &self,
            method: &str,
            url: &str,
            _bearer: &str,
            _body: Option<&[u8]>,
            _timeout: Duration,
        ) -> Result<MockResp, DomainError> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_owned(), url.to_owned()));
            let mut guard = self.responses.lock().unwrap();
            assert!(!guard.is_empty(), "unexpected extra transport call");
            Ok(guard.remove(0))
        }
    }

    fn http_out(status: u16, body: &str) -> MockResp {
        (status, None, body.as_bytes().to_vec())
    }

    fn http_out_retry_after(status: u16, retry_after: Option<u64>, body: &str) -> MockResp {
        (status, retry_after, body.as_bytes().to_vec())
    }

    #[test]
    fn verify_token_succeeds_for_active_token_and_accessible_zone() {
        let http = MockTransport::new(vec![
            http_out(
                200,
                r#"{"success":true,"result":{"id":"tok","status":"active","expires_on":"2027-01-01T00:00:00Z"}}"#,
            ),
            http_out(200, r#"{"success":true,"result":[]}"#),
            http_out(200, r#"{"success":true,"result":[{"id":"zone123"}]}"#),
            http_out(200, r#"{"success":true,"result":[]}"#),
        ]);
        let client = CloudflareClient::with_transport(http, "secret-token-value".into()).unwrap();
        let res = client.verify_token(&["node.example.com".into()]).unwrap();
        assert!(res.valid);
        assert_eq!(res.token_status, "active");
        assert_eq!(res.expires_on.as_deref(), Some("2027-01-01T00:00:00Z"));
        assert_eq!(res.domains.len(), 1);
        assert!(res.domains[0].accessible);
        assert_eq!(res.domains[0].zone_id.as_deref(), Some("zone123"));
    }

    #[test]
    fn verify_token_reports_invalid_on_http_401_without_leaking_secret() {
        let http = MockTransport::new(vec![http_out(
            401,
            r#"{"success":false,"errors":[{"code":10000,"message":"Invalid access token secret-token-value"}]}"#,
        )]);
        let client = CloudflareClient::with_transport(http, "secret-token-value".into()).unwrap();
        let res = client.verify_token(&["node.example.com".into()]).unwrap();
        assert!(!res.valid);
        assert_eq!(res.token_status, "invalid");
        let detail = res.detail.unwrap();
        assert!(detail.contains("401"));
        assert!(detail.contains("10000"));
        assert!(!detail.contains("secret-token-value"));
    }

    #[test]
    fn request_maps_http_403_to_forbidden_with_cf_error_detail() {
        let http = MockTransport::new(vec![http_out(
            403,
            r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
        )]);
        let client = CloudflareClient::with_transport(http, "tok".into()).unwrap();
        let err = client.discover_zone("node.example.com").unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);
        assert!(err.detail.contains("Authentication error"));
    }

    #[test]
    fn zone_id_cache_eliminates_duplicate_zone_lookups_across_sibling_subdomains() {
        // First lookup for `speedtest.example.com`: queries `speedtest.example.com` ([]), then `example.com` ([zone-abc]).
        // Second lookup for `files.example.com` AND repeat lookup for `speedtest.example.com`: 0 additional HTTP calls!
        let http = MockTransport::new(vec![
            http_out(200, r#"{"success":true,"result":[]}"#),
            http_out(200, r#"{"success":true,"result":[{"id":"zone-abc"}]}"#),
        ]);
        let client = CloudflareClient::with_transport(http.clone(), "tok".into()).unwrap();
        assert_eq!(
            client.discover_zone("speedtest.example.com").unwrap(),
            "zone-abc"
        );
        assert_eq!(
            client.discover_zone("files.example.com").unwrap(),
            "zone-abc"
        );
        assert_eq!(
            client.discover_zone("edge.files.example.com").unwrap(),
            "zone-abc"
        );
        assert_eq!(http.calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn idempotent_get_and_put_retry_on_429_and_5xx_with_retry_after_and_full_jitter_while_post_does_not()
     {
        let sleeps: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let sleeps_rec = Arc::clone(&sleeps);

        let http = MockTransport::new(vec![
            // 1. GET existing record: 429 with Retry-After: 3 -> 503 -> 200 (found rec-1)
            http_out_retry_after(
                429,
                Some(3),
                r#"{"success":false,"errors":[{"code":971,"message":"rate limit"}]}"#,
            ),
            http_out_retry_after(503, None, r#"{"success":false,"errors":[]}"#),
            http_out(
                200,
                r#"{"success":true,"result":[{"id":"rec-1","content":"198.51.100.1"}]}"#,
            ),
            // 2. PUT update record: 502 -> 200
            http_out_retry_after(502, None, r#"{"success":false,"errors":[]}"#),
            http_out(200, r#"{"success":true,"result":{"id":"rec-1"}}"#),
            // 3. Upsert missing record: GET returns empty, POST returns 500 -> MUST NOT RETRY POST!
            http_out(200, r#"{"success":true,"result":[]}"#),
            http_out(
                500,
                r#"{"success":false,"errors":[{"code":500,"message":"internal"}]}"#,
            ),
        ]);

        let client = CloudflareClient::with_transport(http, "tok".into())
            .unwrap()
            .with_sleeper(move |d| sleeps_rec.lock().unwrap().push(d));

        let change = client
            .upsert_record(
                "zone-1",
                &DnsRecordSpec {
                    name: "speedtest.example.com".into(),
                    record_type: "A".into(),
                    content: "203.0.113.10".into(),
                },
            )
            .unwrap();
        assert_eq!(change.record_id.as_deref(), Some("rec-1"));
        assert_eq!(change.previous_content.as_deref(), Some("198.51.100.1"));

        let recorded_sleeps = sleeps.lock().unwrap().clone();
        assert_eq!(recorded_sleeps.len(), 3);
        // First retry honored Retry-After: 3s (>= 3000ms, <= MAX_RETRY_AFTER_MS).
        assert!(
            recorded_sleeps[0] >= Duration::from_secs(3)
                && recorded_sleeps[0] <= Duration::from_millis(MAX_RETRY_AFTER_MS)
        );
        // Subsequent retries stayed bounded within BACKOFF_CAP_MS.
        assert!(recorded_sleeps[1] <= Duration::from_millis(BACKOFF_CAP_MS));
        assert!(recorded_sleeps[2] <= Duration::from_millis(BACKOFF_CAP_MS));

        // Non-idempotent POST must fail immediately on first 500 without consuming extra sleeps.
        let post_err = client
            .upsert_record(
                "zone-1",
                &DnsRecordSpec {
                    name: "new.example.com".into(),
                    record_type: "A".into(),
                    content: "203.0.113.20".into(),
                },
            )
            .unwrap_err();
        assert_eq!(post_err.code, ErrorCode::RuntimeFailed);
        assert_eq!(sleeps.lock().unwrap().len(), 3);
    }

    #[test]
    fn malicious_query_injection_hostname_and_invalid_ids_are_rejected_before_http_send() {
        let http = MockTransport::new(vec![]);
        let client = CloudflareClient::with_transport(http.clone(), "tok".into()).unwrap();

        for bad_host in [
            "evil.com?status=pending",
            "evil.com&per_page=100",
            "evil.com#fragment",
            "evil.com/zones",
            "evil .com",
            "evil.com\nX-Injected: 1",
            "",
        ] {
            let err = client.discover_zone(bad_host).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ValidationFailed,
                "expected ValidationFailed for `{bad_host}`"
            );
            let upsert_err = client
                .upsert_record(
                    "zone-1",
                    &DnsRecordSpec {
                        name: bad_host.into(),
                        record_type: "A".into(),
                        content: "203.0.113.1".into(),
                    },
                )
                .unwrap_err();
            assert_eq!(upsert_err.code, ErrorCode::ValidationFailed);
        }

        let bad_zone_err = client
            .upsert_record(
                "../evil?x=1",
                &DnsRecordSpec {
                    name: "node.example.com".into(),
                    record_type: "A".into(),
                    content: "203.0.113.1".into(),
                },
            )
            .unwrap_err();
        assert_eq!(bad_zone_err.code, ErrorCode::ValidationFailed);

        // Zero HTTP requests must have been dispatched for any rejected input.
        assert!(http.calls.lock().unwrap().is_empty());

        // Missing or invalid `id` in existing record response must fail closed before PUT.
        let http_bad_rec = MockTransport::new(vec![http_out(
            200,
            r#"{"success":true,"result":[{"id":"","content":"198.51.100.1"}]}"#,
        )]);
        let client_bad_rec =
            CloudflareClient::with_transport(http_bad_rec.clone(), "tok".into()).unwrap();
        let bad_rec_err = client_bad_rec
            .upsert_record(
                "zone-1",
                &DnsRecordSpec {
                    name: "node.example.com".into(),
                    record_type: "A".into(),
                    content: "203.0.113.1".into(),
                },
            )
            .unwrap_err();
        assert_eq!(bad_rec_err.code, ErrorCode::ValidationFailed);
        assert_eq!(http_bad_rec.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn html_502_bad_gateway_on_get_triggers_retry_and_succeeds_on_second_attempt() {
        let sleeps: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let sleeps_rec = Arc::clone(&sleeps);

        let http = MockTransport::new(vec![
            http_out(
                502,
                "<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><center>cloudflare</center></body></html>",
            ),
            http_out(200, r#"{"success":true,"result":[{"id":"zone-502-ok"}]}"#),
        ]);
        let client = CloudflareClient::with_transport(http.clone(), "tok".into())
            .unwrap()
            .with_sleeper(move |d| sleeps_rec.lock().unwrap().push(d));

        let zone_id = client.discover_zone("example.com").unwrap();
        assert_eq!(zone_id, "zone-502-ok");
        assert_eq!(http.calls.lock().unwrap().len(), 2);
        assert_eq!(sleeps.lock().unwrap().len(), 1);
    }
}
