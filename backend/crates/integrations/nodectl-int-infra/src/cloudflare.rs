use nodectl_contracts::ports::{CommandSpec, ProcessRunner};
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

    fn request(&self, method: &str, url: &str, body: Option<&Value>) -> Result<Value, DomainError> {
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
                "--fail",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "15",
                "--max-time",
                "30",
                "-X",
                method,
                "--config",
                "-",
                url,
            ],
        )
        .with_timeout(Duration::from_secs(35))
        .with_stdin(cfg.into_bytes());
        spec.inherit_proxy_env = true;
        let out = self.runner.run(&spec)?;
        let parsed: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            DomainError::new(ErrorCode::RuntimeFailed, "invalid Cloudflare JSON response")
                .with_source(e)
        })?;
        if parsed["success"] != Value::Bool(true) {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "Cloudflare API reported failure",
            ));
        }
        Ok(parsed)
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
