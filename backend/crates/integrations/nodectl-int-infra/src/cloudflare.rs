use nodectl_contracts::{
    api_dto::{DnsDomainZoneCheck, DnsVerifyResponse},
    ports::{CommandSpec, ProcessRunner},
};
use nodectl_kernel::{DomainError, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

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

/// Pure Cloudflare v4 DNS client passing tokens strictly via `curl --config -` stdin
/// (never via CLI flags or direct TTY prompts).
pub struct CloudflareClient<'a> {
    runner: &'a dyn ProcessRunner,
    token: String,
}

impl<'a> CloudflareClient<'a> {
    pub fn new(runner: &'a dyn ProcessRunner, token: String) -> Result<Self, DomainError> {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(DomainError::validation("invalid Cloudflare API token"));
        }
        Ok(Self {
            runner,
            token: trimmed.to_owned(),
        })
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

    fn request_raw(
        &self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), DomainError> {
        let mut cfg = format!(
            "header = \"Authorization: Bearer {}\"\nheader = \"Content-Type: application/json\"\n",
            self.token
        );
        if let Some(payload) = body {
            let raw = serde_json::to_string(payload).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode CF body").with_source(e)
            })?;
            cfg.push_str(&format!(
                "data-raw = {}\n",
                serde_json::to_string(&raw).unwrap_or_default()
            ));
        }
        let mut spec = CommandSpec::new(
            "curl",
            [
                "--disable",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "15",
                "--max-time",
                "30",
                "-w",
                "\n%{http_code}",
                "-X",
                method,
                "--config",
                "-",
                url,
            ],
        )
        .with_timeout(Duration::from_secs(35))
        .with_stdin(cfg.into_bytes())
        .with_allow_non_zero(true);
        spec.inherit_proxy_env = true;
        let out = self.runner.run(&spec)?;
        if out.exit_code != 0 {
            let stderr = self.sanitize(&String::from_utf8_lossy(&out.stderr));
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!(
                    "Cloudflare API transport failed (curl exit {}): {}",
                    out.exit_code,
                    if stderr.is_empty() {
                        "network or TLS handshake error"
                    } else {
                        &stderr
                    }
                ),
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (body_part, status_part) = stdout
            .rsplit_once('\n')
            .map(|(b, s)| (b.trim(), s.trim()))
            .unwrap_or((stdout.trim(), "0"));
        let status: u16 = status_part.parse().unwrap_or(0);
        let parsed: Value = serde_json::from_str(body_part).map_err(|e| {
            DomainError::new(
                ErrorCode::RuntimeFailed,
                format!("invalid Cloudflare JSON response (HTTP {status})"),
            )
            .with_source(e)
        })?;
        Ok((status, parsed))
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
                        let probe_url = format!(
                            "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?name={host}&per_page=20"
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

    pub fn discover_zone(&self, hostname: &str) -> Result<String, DomainError> {
        let labels: Vec<&str> = hostname.split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones?name={candidate}&status=active"
            );
            let res = self.request("GET", &url, None)?;
            if let Some(id) = res["result"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|z| z["id"].as_str())
            {
                return Ok(id.to_owned());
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
        let query_url = format!(
            "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type={}&name={}",
            spec.record_type, spec.name
        );
        let existing = self.request("GET", &query_url, None)?;
        let first = existing["result"].as_array().and_then(|a| a.first());
        let body = json!({
            "type": spec.record_type,
            "name": spec.name,
            "content": spec.content,
            "proxied": false,
            "ttl": 1
        });
        if let Some(record) = first {
            let record_id = record["id"].as_str().unwrap_or_default().to_owned();
            let prev = record["content"].as_str().map(str::to_owned);
            if prev.as_deref() != Some(spec.content.as_str()) {
                let patch_url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}"
                );
                self.request("PATCH", &patch_url, Some(&body))?;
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
    use nodectl_contracts::ports::CommandOutput;
    use std::sync::Mutex;

    struct MockRunner {
        responses: Mutex<Vec<CommandOutput>>,
    }

    impl MockRunner {
        fn new(responses: Vec<CommandOutput>) -> Self {
            Self {
                responses: Mutex::new(responses),
            }
        }
    }

    impl ProcessRunner for MockRunner {
        fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            let mut guard = self.responses.lock().unwrap();
            assert!(!guard.is_empty(), "unexpected extra runner call");
            Ok(guard.remove(0))
        }
    }

    fn http_out(status: u16, body: &str) -> CommandOutput {
        CommandOutput {
            exit_code: 0,
            stdout: format!("{body}\n{status}").into_bytes(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn verify_token_succeeds_for_active_token_and_accessible_zone() {
        let runner = MockRunner::new(vec![
            http_out(
                200,
                r#"{"success":true,"result":{"id":"tok","status":"active","expires_on":"2027-01-01T00:00:00Z"}}"#,
            ),
            http_out(200, r#"{"success":true,"result":[]}"#),
            http_out(200, r#"{"success":true,"result":[{"id":"zone123"}]}"#),
            http_out(200, r#"{"success":true,"result":[]}"#),
        ]);
        let client = CloudflareClient::new(&runner, "secret-token-value".into()).unwrap();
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
        let runner = MockRunner::new(vec![http_out(
            401,
            r#"{"success":false,"errors":[{"code":10000,"message":"Invalid access token secret-token-value"}]}"#,
        )]);
        let client = CloudflareClient::new(&runner, "secret-token-value".into()).unwrap();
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
        let runner = MockRunner::new(vec![http_out(
            403,
            r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
        )]);
        let client = CloudflareClient::new(&runner, "tok".into()).unwrap();
        let err = client.discover_zone("node.example.com").unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);
        assert!(err.detail.contains("Authentication error"));
    }
}
