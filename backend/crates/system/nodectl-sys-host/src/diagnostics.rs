use crate::exec::HostProcessRunner;
use nodectl_contracts::{
    Config, Secrets,
    ports::{
        CommandSpec, DiagnosticBundleReport, DiagnosticLogReport, DiagnosticProbeKind,
        DiagnosticProbeResult, DiagnosticSuiteReport, HostDiagnosticsPort, ProcessRunner,
        SafeAdminAction, SafeAdminActionResult,
    },
};
use nodectl_kernel::{DomainError, ErrorCode};
use regex::Regex;
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_OUTPUT_BYTES: usize = 48 * 1024;
const TAIL_CHUNK_BYTES: usize = 8 * 1024;
const MAX_TAIL_SCAN_BYTES: usize = 56 * 1024;

/// Comprehensive secret collector and redactor scrubbing literal credentials across
/// all nodectl state/config files plus regex redaction for HTTP auth headers, cookies,
/// CSRF/unlock tickets, and multi-line PEM private key blocks.
pub struct SecretRedactor {
    literals: Vec<String>,
}

fn compiled_regex_rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            (
                Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("valid PEM regex"),
                "[REDACTED PEM PRIVATE KEY]",
            ),
            (
                Regex::new(r"(?im)^(\s*authorization\s*:\s*).+$").expect("valid auth header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?im)^(\s*cookie\s*:\s*).+$").expect("valid cookie header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?im)^(\s*set-cookie\s*:\s*).+$")
                    .expect("valid set-cookie header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?im)^(\s*x-csrf-token\s*:\s*).+$").expect("valid csrf header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?im)^(\s*x-unlock-ticket\s*:\s*).+$")
                    .expect("valid unlock header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?im)^(\s*x-share-token\s*:\s*).+$")
                    .expect("valid share token header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?im)^(\s*x-rescue-token\s*:\s*).+$")
                    .expect("valid rescue token header regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s;,"']+"#)
                    .expect("valid inline bearer regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)(x-csrf-token\s*[:=]\s*)[^\s;,"']+"#)
                    .expect("valid inline csrf regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)(x-unlock-ticket\s*[:=]\s*)[^\s;,"']+"#)
                    .expect("valid inline unlock regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)(x-share-token\s*[:=]\s*)[^\s;,"']+"#)
                    .expect("valid inline share token regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)(x-rescue-token\s*[:=]\s*)[^\s;,"']+"#)
                    .expect("valid inline rescue token regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(
                    r#"(?i)((?:__secure-nodectl_nc|__host-nodectl_admin|nodectl_nc|nodectl_admin_dev|cf_token)\s*=\s*)[^\s;,"'&]+"#,
                )
                .expect("valid cookie kv regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)(\bcookie\s*[:=]\s*)[^;\r\n"']+"#)
                    .expect("valid inline cookie regex"),
                "${1}[REDACTED]",
            ),
        ]
    })
}

fn push_secret(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.len() >= 8 {
        out.push(trimmed.to_owned());
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("pass")
        || lower.contains("private")
        || lower.contains("key")
        || lower.contains("digest")
        || lower.contains("hash")
        || lower.contains("salt")
        || lower.contains("uuid")
        || lower.contains("jwt")
        || lower.contains("auth")
        || lower.contains("cookie")
        || lower.contains("credential")
        || lower.contains("license")
}

fn collect_json_secrets(
    val: &serde_json::Value,
    parent_key: Option<&str>,
    all_strings: bool,
    out: &mut Vec<String>,
) {
    match val {
        serde_json::Value::String(s) => {
            if all_strings || parent_key.is_some_and(is_sensitive_key) {
                push_secret(out, s);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_secrets(item, parent_key, all_strings, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                collect_json_secrets(v, Some(k), all_strings, out);
            }
        }
        _ => {}
    }
}

fn collect_json_file_secrets(path: &Path, all_strings: bool, out: &mut Vec<String>) {
    if let Ok(raw) = fs::read(path)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
    {
        collect_json_secrets(&val, None, all_strings, out);
    }
}

fn collect_matching_files_in_dir(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().starts_with(prefix) {
            continue;
        }
        if name.ends_with(".json") {
            collect_json_file_secrets(&p, false, out);
        } else if let Ok(text) = fs::read_to_string(&p) {
            for line in text.lines() {
                push_secret(out, line);
            }
        }
    }
}

impl SecretRedactor {
    pub fn collect(config_dir: &Path, state_dir: &Path) -> Self {
        let mut raw_secrets = Vec::new();
        let cfg = fs::read_to_string(config_dir.join("node.toml"))
            .ok()
            .and_then(|s| toml::from_str::<Config>(&s).ok());

        // 1. Primary secrets.json including secrets.upstreams (all string values recursively).
        if let Ok(raw) = fs::read(config_dir.join("secrets.json")) {
            if let Ok(parsed) = serde_json::from_slice::<Secrets>(&raw) {
                for val in [
                    parsed.xhttp_uuid,
                    parsed.ws_uuid,
                    parsed.reality_uuid,
                    parsed.reality_private_key,
                    parsed.reality_short_id,
                ] {
                    push_secret(&mut raw_secrets, &val);
                }
                if let Some(vless) = parsed.vless {
                    for pair in [vless.xhttp, vless.ws, vless.reality] {
                        push_secret(&mut raw_secrets, &pair.decryption);
                        push_secret(&mut raw_secrets, &pair.encryption);
                    }
                }
                for upstream_val in parsed.upstreams.values() {
                    if let Ok(json_val) = serde_json::to_value(upstream_val) {
                        collect_json_secrets(&json_val, None, true, &mut raw_secrets);
                    }
                }
                for inbound_val in parsed.inbounds.values() {
                    if let Ok(json_val) = serde_json::to_value(inbound_val) {
                        collect_json_secrets(&json_val, None, true, &mut raw_secrets);
                    }
                }
            }
            // Also scan raw `secrets.json` JSON tree so unknown/extra upstream fields are redacted.
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
                && let Some(upstreams) = val.get("upstreams")
            {
                collect_json_secrets(upstreams, None, true, &mut raw_secrets);
            }
        }

        // 2. Cloudflare DNS API token & distribution token.
        if let Ok(tok) = fs::read_to_string(config_dir.join("credentials/cloudflare-token")) {
            push_secret(&mut raw_secrets, &tok);
        }
        collect_json_file_secrets(
            &state_dir.join("distribution/access.json"),
            false,
            &mut raw_secrets,
        );

        // 3. Fleet peer tokens and grant digests (`admin/fleet.json`).
        collect_json_file_secrets(&state_dir.join("admin/fleet.json"), false, &mut raw_secrets);

        // 4. Multi-user proxy-access credentials/hashes/tokens (`proxy-access/access.json`).
        collect_json_file_secrets(
            &state_dir.join("proxy-access/access.json"),
            false,
            &mut raw_secrets,
        );

        // 5. Usque / WARP / CN-WARP configuration credentials (`usque*`).
        let mut usque_paths = vec![
            Path::new("/etc/usque/config.json").to_path_buf(),
            Path::new("/etc/usque-cn/config.json").to_path_buf(),
        ];
        if let Some(c) = &cfg {
            usque_paths.push(Path::new(&c.warp.config_file).to_path_buf());
            if let Some(cw) = &c.cn_warp {
                usque_paths.push(Path::new(&cw.config_file).to_path_buf());
            }
        }
        for p in usque_paths {
            collect_json_file_secrets(&p, false, &mut raw_secrets);
        }
        collect_matching_files_in_dir(config_dir, "usque", &mut raw_secrets);
        collect_matching_files_in_dir(state_dir, "usque", &mut raw_secrets);
        collect_matching_files_in_dir(&state_dir.join("usque"), "", &mut raw_secrets);

        // 6. OpenList credentials & JWT secrets.
        let mut openlist_secret_files = vec![
            Path::new("/etc/nodectl-services/openlist-initial-password").to_path_buf(),
            state_dir.join("admin/openlist-initial-password"),
            state_dir.join("openlist-initial-password"),
        ];
        let mut openlist_json_files = vec![
            Path::new("/var/lib/nodectl-openlist/config.json").to_path_buf(),
            state_dir.join("openlist/config.json"),
        ];
        if let Some(ws) = cfg.as_ref().and_then(|c| c.web_services.as_ref()) {
            openlist_json_files.push(Path::new(&ws.openlist_data_dir).join("config.json"));
            openlist_secret_files.push(Path::new(&ws.openlist_data_dir).join("initial-password"));
        }
        for p in openlist_secret_files {
            if let Ok(text) = fs::read_to_string(&p) {
                for line in text.lines() {
                    push_secret(&mut raw_secrets, line);
                }
            }
        }
        for p in openlist_json_files {
            collect_json_file_secrets(&p, false, &mut raw_secrets);
        }
        collect_matching_files_in_dir(config_dir, "openlist", &mut raw_secrets);
        collect_matching_files_in_dir(state_dir, "openlist", &mut raw_secrets);
        collect_matching_files_in_dir(&state_dir.join("admin"), "openlist", &mut raw_secrets);

        // Expand JSON-escaped forms and sort longest-first so shorter substrings cannot leave
        // trailing fragments of longer credentials behind.
        let mut expanded = Vec::with_capacity(raw_secrets.len() * 2);
        for s in raw_secrets {
            if let Ok(encoded) = serde_json::to_string(&s) {
                let inner = &encoded[1..encoded.len() - 1];
                if inner != s && inner.len() >= 8 {
                    expanded.push(inner.to_owned());
                }
            }
            expanded.push(s);
        }
        expanded.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        expanded.dedup();
        Self { literals: expanded }
    }

    pub fn redact(&self, input: &str) -> String {
        let mut text = input.to_owned();
        for secret in &self.literals {
            if !secret.is_empty() {
                text = text.replace(secret, "[REDACTED]");
            }
        }
        for (re, replacement) in compiled_regex_rules() {
            text = re.replace_all(&text, *replacement).into_owned();
        }
        text
    }

    pub fn redact_and_cap(&self, input: &str, max_bytes: usize) -> String {
        cap_bytes(&self.redact(input), max_bytes)
    }
}

fn cap_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        text.to_owned()
    } else {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...\n[truncated]", &text[..end])
    }
}

/// Reverse 8 KiB chunk tail scanner strictly bounded to `<= 56 KiB` of memory even on multi-GiB
/// log files. Never reads the entire file into memory.
pub fn read_tail_lines_bounded(path: &Path, max_lines: usize) -> io::Result<Vec<String>> {
    if max_lines == 0 {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)?;
    let file_len = file.seek(SeekFrom::End(0))?;
    if file_len == 0 {
        return Ok(Vec::new());
    }

    let mut pos = file_len;
    let mut total_read = 0usize;
    let mut newline_count = 0usize;
    let mut chunks: Vec<Vec<u8>> = Vec::new();

    while pos > 0 && total_read < MAX_TAIL_SCAN_BYTES {
        let remaining_budget = MAX_TAIL_SCAN_BYTES - total_read;
        let step = (pos as usize).min(TAIL_CHUNK_BYTES).min(remaining_budget);
        if step == 0 {
            break;
        }
        pos -= step as u64;
        file.seek(SeekFrom::Start(pos))?;
        let mut buf = vec![0u8; step];
        file.read_exact(&mut buf)?;
        newline_count += buf.iter().filter(|&&b| b == b'\n').count();
        total_read += step;
        chunks.push(buf);
        // Stop once we have more newlines than requested lines (ensuring we cover full lines
        // including any trailing newline at EOF).
        if newline_count > max_lines {
            break;
        }
    }

    chunks.reverse();
    let mut combined = Vec::with_capacity(total_read);
    for c in chunks {
        combined.extend_from_slice(&c);
    }

    // If we did not scan back to byte 0, drop the leading partial line before the first `\n`.
    let start_offset = if pos > 0 {
        combined
            .iter()
            .position(|&b| b == b'\n')
            .map(|idx| idx + 1)
            .unwrap_or(0)
    } else {
        0
    };

    let tail_str = String::from_utf8_lossy(&combined[start_offset..]);
    let all: Vec<&str> = tail_str.lines().collect();
    let start = all.len().saturating_sub(max_lines);
    Ok(all[start..].iter().map(|s| (*s).to_owned()).collect())
}

/// Pure-Rust POSIX ustar `.tar` archive builder (zero external crates, `#![forbid(unsafe_code)]`).
pub fn build_posix_tar(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        if name.len() > 100 || name.contains("..") || name.starts_with('/') {
            return Err(DomainError::validation(format!(
                "invalid tar member name `{name}`"
            )));
        }
        let mut header = [0u8; 512];
        header[0..name.len()].copy_from_slice(name.as_bytes());
        // Mode 0600
        header[100..108].copy_from_slice(b"0000600\0");
        // UID / GID 0
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        // File size (11 octal digits + NUL)
        let size_oct = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        // mtime
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mtime_oct = format!("{now:011o}\0");
        header[136..148].copy_from_slice(mtime_oct.as_bytes());
        // Checksum field filled with ASCII spaces during calculation
        header[148..156].copy_from_slice(b"        ");
        // Regular file typeflag '0'
        header[156] = b'0';
        // ustar magic + version
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let checksum: u32 = header.iter().map(|&b| b as u32).sum();
        let chk_oct = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(chk_oct.as_bytes());

        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
    }
    // Two 512-byte zero blocks terminate the POSIX tar archive.
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

/// Strictly allowlisted, zero-shell bare-metal host diagnostics & redacted log reader.
///
/// Executes only parameterized direct binaries via `ProcessRunner` (never `sh -c`),
/// caps output sizes, and scrubs all configured secrets before returning any text.
pub struct HostDiagnosticsRunner {
    runner: Arc<dyn ProcessRunner>,
}

impl Default for HostDiagnosticsRunner {
    fn default() -> Self {
        Self::new(Arc::new(HostProcessRunner))
    }
}

impl HostDiagnosticsRunner {
    pub fn new(runner: Arc<dyn ProcessRunner>) -> Self {
        Self { runner }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn load_config(config_dir: &Path) -> Option<Config> {
        let raw = fs::read_to_string(config_dir.join("node.toml")).ok()?;
        toml::from_str(&raw).ok()
    }

    fn redact_and_cap(input: &str, redactor: &SecretRedactor) -> String {
        redactor.redact_and_cap(input, MAX_OUTPUT_BYTES)
    }

    fn available_log_sources(managed_units: &[String]) -> Vec<String> {
        let mut out: Vec<String> = managed_units
            .iter()
            .map(|u| format!("journal:{u}"))
            .collect();
        out.push("journal:cutover".into());
        out.push("journal:self-update".into());
        out.push("file:nginx-error".into());
        out.push("file:xray-error".into());
        out
    }

    fn run_captured(
        &self,
        program: &str,
        args: &[&str],
        timeout_secs: u64,
    ) -> (i32, String, String) {
        let mut spec = CommandSpec::new(program, args.iter().copied())
            .with_timeout(Duration::from_secs(timeout_secs))
            .with_allow_non_zero(true);
        let asset_dir = if Path::new("/var/lib/nodectl-cn-assets/current/geosite.dat").is_file() {
            "/var/lib/nodectl-cn-assets/current"
        } else {
            "/usr/local/share/xray"
        };
        spec.env
            .push(("XRAY_LOCATION_ASSET".into(), asset_dir.into()));
        match self.runner.run(&spec) {
            Ok(out) => (
                out.exit_code,
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ),
            Err(err) => (-1, String::new(), err.detail),
        }
    }

    fn probe_host_info(
        &self,
        config: Option<&Config>,
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let mut out = String::new();
        if let Ok(os) = fs::read_to_string("/etc/os-release") {
            out.push_str("=== /etc/os-release ===\n");
            out.push_str(&os);
            out.push('\n');
        }
        let (_, uname, _) = self.run_captured("uname", &["-a"], 5);
        out.push_str("=== uname -a ===\n");
        out.push_str(&uname);
        out.push('\n');

        let xray_bin = config
            .map(|c| c.runtime.xray_binary.as_str())
            .unwrap_or("/usr/local/bin/xray");
        let nginx_bin = config
            .map(|c| c.runtime.nginx_binary.as_str())
            .unwrap_or("/usr/sbin/nginx");
        let usque_bin = config
            .map(|c| c.runtime.usque_binary.as_str())
            .unwrap_or("/usr/local/bin/usque");

        for (label, bin, args) in [
            ("nodectl", "/usr/local/bin/nodectl", &["--version"][..]),
            ("nginx", nginx_bin, &["-V"][..]),
            ("xray", xray_bin, &["version"][..]),
            ("usque", usque_bin, &["version"][..]),
            ("curl", "curl", &["--version"][..]),
        ] {
            let (code, s_out, s_err) = self.run_captured(bin, args, 10);
            out.push_str(&format!("=== {label} (exit {code}) ===\n"));
            if !s_out.trim().is_empty() {
                out.push_str(s_out.trim());
                out.push('\n');
            }
            if !s_err.trim().is_empty() {
                out.push_str(s_err.trim());
                out.push('\n');
            }
        }

        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::HostInfo.as_str().into(),
            ok: true,
            exit_code: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: format!(
                "nodectl v{} on {}/{}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            stdout: Self::redact_and_cap(&out, secrets),
            stderr: String::new(),
        }
    }

    fn probe_listeners(&self, secrets: &SecretRedactor) -> DiagnosticProbeResult {
        let started = Instant::now();
        let (code, stdout, stderr) = self.run_captured("ss", &["-tulnp"], 10);
        let count = stdout.lines().skip(1).count();
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::Listeners.as_str().into(),
            ok: code == 0,
            exit_code: code,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: if code == 0 {
                format!("{count} listening socket(s)")
            } else {
                format!("ss exited with {code}")
            },
            stdout: Self::redact_and_cap(&stdout, secrets),
            stderr: Self::redact_and_cap(&stderr, secrets),
        }
    }

    fn probe_routes(
        &self,
        config: Option<&Config>,
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let (c4, r4, e4) = self.run_captured("ip", &["-4", "route"], 10);
        let (c6, r6, e6) = self.run_captured("ip", &["-6", "route"], 10);
        let (cr, rr, er) = self.run_captured("ip", &["rule"], 10);
        let default_lines: Vec<&str> = r4.lines().filter(|l| l.starts_with("default ")).collect();
        let has_default = !default_lines.is_empty();
        let cn_if = config
            .and_then(|c| c.cn_warp.as_ref())
            .map(|cw| cw.interface.as_str())
            .unwrap_or("warp-cn");
        let default_hijacked = default_lines.iter().any(|l| {
            l.contains("dev tun0")
                || l.contains("dev usque0")
                || l.contains(&format!("dev {cn_if}"))
        });
        let mut combined_out =
            format!("=== ip -4 route ===\n{r4}\n=== ip -6 route ===\n{r6}\n=== ip rule ===\n{rr}");
        if let Some(cw) = config.and_then(|c| c.cn_warp.as_ref())
            && cw.enabled
        {
            let tbl = cw.routing_table.to_string();
            let (_, rt4, _) = self.run_captured("ip", &["-4", "route", "show", "table", &tbl], 10);
            combined_out.push_str(&format!("\n=== ip -4 route table {tbl} ===\n{rt4}"));
        }
        let combined_err = format!("{e4}\n{e6}\n{er}").trim().to_owned();
        let ok = c4 == 0 && has_default && !default_hijacked;
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::Routes.as_str().into(),
            ok,
            exit_code: if c4 != 0 {
                c4
            } else if c6 != 0 {
                c6
            } else if default_hijacked {
                1
            } else {
                cr
            },
            duration_ms: started.elapsed().as_millis() as u64,
            summary: if default_hijacked {
                "IPv4 default route hijacked by WARP tunnel interface".into()
            } else if has_default {
                "IPv4 default route present and not hijacked by WARP".into()
            } else {
                "IPv4 default route missing or ip command unavailable".into()
            },
            stdout: Self::redact_and_cap(&combined_out, secrets),
            stderr: Self::redact_and_cap(&combined_err, secrets),
        }
    }

    fn probe_systemd_units(
        &self,
        managed_units: &[String],
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let mut out = String::new();
        let mut core_ok = true;
        for unit in managed_units {
            let (code, s_out, _) = self.run_captured(
                "systemctl",
                &[
                    "show",
                    unit,
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "MainPID",
                    "-p",
                    "UnitFileState",
                ],
                10,
            );
            let compact = s_out.lines().collect::<Vec<_>>().join(" ");
            if matches!(unit.as_str(), "nginx" | "xray" | "nodectl-admin")
                && !s_out.contains("ActiveState=active")
            {
                core_ok = false;
            }
            out.push_str(&format!("{unit} (exit {code}): {compact}\n"));
        }
        let (_, failed, _) =
            self.run_captured("systemctl", &["--failed", "--no-pager", "--plain"], 10);
        out.push_str("\n=== systemctl --failed ===\n");
        out.push_str(&failed);
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::SystemdUnits.as_str().into(),
            ok: core_ok,
            exit_code: if core_ok { 0 } else { 1 },
            duration_ms: started.elapsed().as_millis() as u64,
            summary: if core_ok {
                "core units (nginx, xray, nodectl-admin) active".into()
            } else {
                "one or more core units inactive or failed".into()
            },
            stdout: Self::redact_and_cap(&out, secrets),
            stderr: String::new(),
        }
    }

    fn probe_unit_files(
        &self,
        config: Option<&Config>,
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let mut out = String::new();
        for path in [
            "/etc/systemd/system/nodectl-admin.service",
            "/etc/systemd/system/nginx.service",
            "/etc/systemd/system/xray.service",
            "/etc/systemd/system/nodectl-share.service",
            "/etc/nodectl-admin/shared.d/console.conf",
        ] {
            out.push_str(&format!("=== {path} ===\n"));
            match fs::read_to_string(path) {
                Ok(content) => {
                    out.push_str(&content);
                    out.push('\n');
                }
                Err(e) => out.push_str(&format!("(unavailable: {e})\n")),
            }
        }
        let mut paths_to_stat = vec![
            "/etc/nginx/nginx.conf".to_owned(),
            "/etc/xray/config.json".to_owned(),
            "/var/log/xray".to_owned(),
            "/run/nodectl-share/api.sock".to_owned(),
        ];
        if let Some(cfg) = config {
            let cat = nodectl_contracts::catalogue::adapt_legacy_v1_to_catalogue(cfg);
            let mut seen_sockets = std::collections::BTreeSet::new();
            for (id, ib) in &cat.inbounds {
                if !ib.enabled || !ib.uses_nginx() {
                    continue;
                }
                let sock = ib
                    .uds_socket
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("/tmp/nodectl-ib-{}.sock", id.simple()));
                if seen_sockets.insert(sock.clone()) {
                    paths_to_stat.push(sock);
                }
            }
            paths_to_stat.push(cfg.tls.domain_cert_dir.clone());
            paths_to_stat.push(cfg.tls.ip_cert_dir.clone());
        }
        let mut args = vec!["-ld"];
        let refs: Vec<&str> = paths_to_stat.iter().map(String::as_str).collect();
        args.extend(refs);
        let (_, ls_out, ls_err) = self.run_captured("ls", &args, 10);
        out.push_str("=== file permissions ===\n");
        out.push_str(&ls_out);
        if !ls_err.trim().is_empty() {
            out.push_str(&ls_err);
        }
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::UnitFiles.as_str().into(),
            ok: true,
            exit_code: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary:
                "inspected systemd units, shared console config, and runtime socket permissions"
                    .into(),
            stdout: Self::redact_and_cap(&out, secrets),
            stderr: String::new(),
        }
    }

    fn probe_apt_repos(&self, secrets: &SecretRedactor) -> DiagnosticProbeResult {
        let started = Instant::now();
        let mut out = String::new();
        for p in [
            "/etc/apt/sources.list.d/nginx.list",
            "/etc/apt/preferences.d/99nginx",
        ] {
            out.push_str(&format!("=== {p} ===\n"));
            match fs::read_to_string(p) {
                Ok(c) => out.push_str(&c),
                Err(e) => out.push_str(&format!("(absent: {e})\n")),
            }
        }
        let (code, pol, err) = self.run_captured("apt-cache", &["policy", "nginx"], 15);
        out.push_str("=== apt-cache policy nginx ===\n");
        out.push_str(&pol);
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::AptRepos.as_str().into(),
            ok: code == 0,
            exit_code: code,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: if code == 0 {
                "apt-cache policy nginx inspected".into()
            } else {
                "apt-cache unavailable".into()
            },
            stdout: Self::redact_and_cap(&out, secrets),
            stderr: Self::redact_and_cap(&err, secrets),
        }
    }

    fn probe_tls_certs(
        &self,
        config: Option<&Config>,
        state_dir: &Path,
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let mut out = String::new();
        let mut domain_cert_ok = false;
        if let Some(cfg) = config {
            for (label, dir) in [
                ("domain", cfg.tls.domain_cert_dir.as_str()),
                ("ip", cfg.tls.ip_cert_dir.as_str()),
            ] {
                let pem = Path::new(dir).join("fullchain.pem");
                out.push_str(&format!("=== {label}: {} ===\n", pem.display()));
                if pem.is_file()
                    && let Some(pem_s) = pem.to_str()
                {
                    let (code, s_out, s_err) = self.run_captured(
                        "openssl",
                        &[
                            "x509", "-in", pem_s, "-noout", "-subject", "-issuer", "-dates",
                            "-text",
                        ],
                        10,
                    );
                    if label == "domain" && code == 0 {
                        domain_cert_ok = true;
                    }
                    // Keep header lines + Public Key Algorithm + SAN lines concise
                    for line in s_out.lines() {
                        let t = line.trim();
                        if t.starts_with("subject=")
                            || t.starts_with("issuer=")
                            || t.starts_with("notBefore=")
                            || t.starts_with("notAfter=")
                            || t.contains("Public Key Algorithm")
                            || t.contains("ASN1 OID")
                            || t.contains("DNS:")
                            || t.contains("IP Address:")
                        {
                            out.push_str(t);
                            out.push('\n');
                        }
                    }
                    if !s_err.trim().is_empty() {
                        out.push_str(&s_err);
                    }
                } else {
                    out.push_str("(missing)\n");
                }
            }
        }
        let acme_bin = state_dir.join("acme/acme.sh");
        if acme_bin.is_file()
            && let (Some(bin_s), Some(home_s)) =
                (acme_bin.to_str(), state_dir.join("acme").to_str())
        {
            let (_, list_out, _) = self.run_captured(bin_s, &["--home", home_s, "--list"], 15);
            out.push_str("=== acme.sh --list ===\n");
            out.push_str(&list_out);
        }
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::TlsCerts.as_str().into(),
            ok: domain_cert_ok,
            exit_code: if domain_cert_ok { 0 } else { 1 },
            duration_ms: started.elapsed().as_millis() as u64,
            summary: if domain_cert_ok {
                "domain TLS certificate present and readable".into()
            } else {
                "domain TLS certificate missing or unreadable".into()
            },
            stdout: Self::redact_and_cap(&out, secrets),
            stderr: String::new(),
        }
    }

    fn probe_config_test(
        &self,
        config: Option<&Config>,
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let nginx_bin = config
            .map(|c| c.runtime.nginx_binary.as_str())
            .unwrap_or("/usr/sbin/nginx");
        let xray_bin = config
            .map(|c| c.runtime.xray_binary.as_str())
            .unwrap_or("/usr/local/bin/xray");

        let (nc, n_out, n_err) =
            self.run_captured(nginx_bin, &["-t", "-c", "/etc/nginx/nginx.conf"], 15);
        let (xc, x_out, x_err) = self.run_captured(
            xray_bin,
            &["run", "-test", "-config", "/etc/xray/config.json"],
            15,
        );

        let ok = nc == 0 && xc == 0;
        let combined = format!(
            "=== nginx -t (exit {nc}) ===\n{n_out}{n_err}\n=== xray run -test (exit {xc}) ===\n{x_out}{x_err}"
        );
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::ConfigTest.as_str().into(),
            ok,
            exit_code: if nc != 0 { nc } else { xc },
            duration_ms: started.elapsed().as_millis() as u64,
            summary: format!(
                "nginx -t: {}, xray -test: {}",
                if nc == 0 { "ok" } else { "failed" },
                if xc == 0 { "ok" } else { "failed" }
            ),
            stdout: Self::redact_and_cap(&combined, secrets),
            stderr: String::new(),
        }
    }

    fn probe_live_handshake(
        &self,
        config: Option<&Config>,
        secrets: &SecretRedactor,
    ) -> DiagnosticProbeResult {
        let started = Instant::now();
        let Some(cfg) = config else {
            return DiagnosticProbeResult {
                probe: DiagnosticProbeKind::LiveHandshake.as_str().into(),
                ok: false,
                exit_code: 1,
                duration_ms: 0,
                summary: "node.toml not initialized".into(),
                stdout: String::new(),
                stderr: String::new(),
            };
        };
        let domain = cfg.node.domain.trim();
        let https_port = cfg.ports.https;
        let resolve = format!("{domain}:{https_port}:127.0.0.1");
        let url_nc = format!("https://{domain}:{https_port}/nc/");
        let mut out = String::new();

        // 1. Strict TLS 1.3 + HTTP/2 loopback probe against production domain
        let (c_h2, h2_out, h2_err) = self.run_captured(
            "curl",
            &[
                "--disable",
                "--silent",
                "--show-error",
                "--head",
                "--http2",
                "--tlsv1.3",
                "--max-time",
                "10",
                "--resolve",
                &resolve,
                &url_nc,
            ],
            15,
        );
        out.push_str(&format!(
            "=== HTTPS/H2 {url_nc} (exit {c_h2}) ===\n{h2_out}{h2_err}\n"
        ));

        // 2. Optional HTTP/3 QUIC loopback probe (best-effort if curl supports --http3-only)
        let (c_h3, h3_out, h3_err) = self.run_captured(
            "curl",
            &[
                "--disable",
                "--silent",
                "--show-error",
                "--head",
                "--http3-only",
                "--max-time",
                "8",
                "--resolve",
                &resolve,
                &url_nc,
            ],
            12,
        );
        out.push_str(&format!(
            "=== HTTP/3 {url_nc} (exit {c_h3}) ===\n{h3_out}{h3_err}\n"
        ));

        // 3. Share UDS portal check
        let (c_uds, uds_out, uds_err) = self.run_captured(
            "curl",
            &[
                "--disable",
                "--silent",
                "--show-error",
                "--head",
                "--max-time",
                "5",
                "--unix-socket",
                "/run/nodectl-share/api.sock",
                "http://localhost/nodes/",
            ],
            8,
        );
        out.push_str(&format!(
            "=== UDS /nodes/ (exit {c_uds}) ===\n{uds_out}{uds_err}\n"
        ));

        let h2_ok = c_h2 == 0 && (h2_out.contains("HTTP/2 200") || h2_out.contains("HTTP/1.1 200"));
        let uds_ok = !cfg.distributes() || (c_uds == 0 && uds_out.contains("200"));

        // 4. Camouflage site & companion loopback probes when web_services is enabled
        let web_cfg = cfg.web_services.as_ref().filter(|w| w.enabled);
        let mut web_ok = true;
        if let Some(web_cfg) = web_cfg {
            let url_root = format!("https://{domain}:{https_port}/");
            let (c_root, root_out, root_err) = self.run_captured(
                "curl",
                &[
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--http2",
                    "--tlsv1.3",
                    "--max-time",
                    "10",
                    "--resolve",
                    &resolve,
                    &url_root,
                ],
                15,
            );
            let has_network_lab = c_root == 0 && root_out.contains("Network Lab");
            out.push_str(&format!(
                "=== Camouflage / (exit {c_root}, Network Lab={has_network_lab}) ===\n{root_err}\n"
            ));

            let url_ls = format!("https://{domain}:{https_port}/librespeed/");
            let (c_ls, ls_out, ls_err) = self.run_captured(
                "curl",
                &[
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--head",
                    "--http2",
                    "--tlsv1.3",
                    "--max-time",
                    "10",
                    "--resolve",
                    &resolve,
                    &url_ls,
                ],
                15,
            );
            let ls_ok = c_ls == 0 && (ls_out.contains(" 200") || ls_out.contains("200 "));
            out.push_str(&format!(
                "=== HTTPS /librespeed/ (exit {c_ls}) ===\n{ls_out}{ls_err}\n"
            ));

            let url_getip = format!("https://{domain}:{https_port}/librespeed/getIP.php");
            let (c_ip, ip_out, ip_err) = self.run_captured(
                "curl",
                &[
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--head",
                    "--http2",
                    "--tlsv1.3",
                    "--max-time",
                    "10",
                    "--resolve",
                    &resolve,
                    &url_getip,
                ],
                15,
            );
            let getip_blocked = c_ip == 0 && ip_out.contains("404");
            out.push_str(&format!(
                "=== HTTPS /librespeed/getIP.php (exit {c_ip}, 404={getip_blocked}) ===\n{ip_out}{ip_err}\n"
            ));

            let ls_loopback = format!(
                "http://127.0.0.1:{}/librespeed/empty.php",
                web_cfg.librespeed_port
            );
            let (c_lsl, _, lsl_err) = self.run_captured(
                "curl",
                &[
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--max-time",
                    "5",
                    &ls_loopback,
                ],
                8,
            );
            out.push_str(&format!(
                "=== Loopback LibreSpeed {ls_loopback} (exit {c_lsl}) ===\n{lsl_err}\n"
            ));

            let ol_loopback = format!(
                "http://127.0.0.1:{}/api/public/settings",
                web_cfg.openlist_port
            );
            let (c_oll, oll_out, oll_err) = self.run_captured(
                "curl",
                &[
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--max-time",
                    "5",
                    &ol_loopback,
                ],
                8,
            );
            let ol_loopback_ok = c_oll == 0 && oll_out.contains("\"code\":200");
            out.push_str(&format!(
                "=== Loopback OpenList {ol_loopback} (exit {c_oll}, code200={ol_loopback_ok}) ===\n{oll_err}\n"
            ));

            let reality_domain = cfg.node.reality_domain.trim();
            let reality_resolve = format!("{reality_domain}:{https_port}:127.0.0.1");
            let url_files = format!("https://{reality_domain}:{https_port}/api/public/settings");
            let (c_files, files_out, files_err) = self.run_captured(
                "curl",
                &[
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--http2",
                    "--tlsv1.3",
                    "--max-time",
                    "10",
                    "--resolve",
                    &reality_resolve,
                    &url_files,
                ],
                15,
            );
            let files_ok = c_files == 0 && files_out.contains("\"code\":200");
            out.push_str(&format!(
                "=== HTTPS OpenList {url_files} (exit {c_files}, code200={files_ok}) ===\n{files_err}\n"
            ));

            web_ok = has_network_lab
                && ls_ok
                && getip_blocked
                && c_lsl == 0
                && ol_loopback_ok
                && files_ok;
        }

        // 5. Dedicated TCP inbound listener reachability checks on loopback
        let cat = nodectl_contracts::catalogue::adapt_legacy_v1_to_catalogue(cfg);
        let mut dedicated_tcp_ports = std::collections::BTreeSet::new();
        for ib in cat.inbounds.values() {
            if !ib.enabled || ib.port == 0 {
                continue;
            }
            let Some(stack) = ib.checked_stack() else {
                continue;
            };
            if stack.listener == nodectl_contracts::catalogue::Listener::Dedicated
                && !matches!(
                    ib.protocol,
                    nodectl_contracts::catalogue::Protocol::Hysteria2
                        | nodectl_contracts::catalogue::Protocol::Tuic
                        | nodectl_contracts::catalogue::Protocol::Wireguard
                        | nodectl_contracts::catalogue::Protocol::Amneziawg
                        | nodectl_contracts::catalogue::Protocol::Masque
                )
            {
                dedicated_tcp_ports.insert(ib.port);
            }
        }
        let mut dedicated_tcp_ok = true;
        if dedicated_tcp_ports.is_empty() {
            out.push_str("=== Dedicated TCP inbounds: none enabled ===\n");
        } else {
            for port in &dedicated_tcp_ports {
                let reachable = std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], *port)),
                    Duration::from_secs(2),
                )
                .is_ok();
                if !reachable {
                    dedicated_tcp_ok = false;
                }
                out.push_str(&format!(
                    "=== Dedicated TCP 127.0.0.1:{port} (reachable={reachable}) ===\n"
                ));
            }
        }

        let ok = h2_ok && uds_ok && web_ok && dedicated_tcp_ok;
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::LiveHandshake.as_str().into(),
            ok,
            exit_code: if ok { 0 } else { 1 },
            duration_ms: started.elapsed().as_millis() as u64,
            summary: format!(
                "HTTPS/H2: {}, HTTP/3: {}, UDS /nodes/: {}, Web camouflage: {}, Dedicated TCP: {}",
                if h2_ok { "ok" } else { "failed" },
                if c_h3 == 0 { "ok" } else { "n/a" },
                if uds_ok { "ok" } else { "failed" },
                if web_cfg.is_none() {
                    "disabled"
                } else if web_ok {
                    "ok"
                } else {
                    "failed"
                },
                if dedicated_tcp_ports.is_empty() {
                    "none"
                } else if dedicated_tcp_ok {
                    "ok"
                } else {
                    "failed"
                }
            ),
            stdout: Self::redact_and_cap(&out, secrets),
            stderr: String::new(),
        }
    }
}

impl HostDiagnosticsPort for HostDiagnosticsRunner {
    fn read_logs(
        &self,
        source: &str,
        lines: usize,
        config_dir: &Path,
        state_dir: &Path,
        managed_units: &[String],
    ) -> Result<DiagnosticLogReport, DomainError> {
        let count = lines.clamp(1, 500);
        let count_s = count.to_string();
        let available_sources = Self::available_log_sources(managed_units);
        let redactor = SecretRedactor::collect(config_dir, state_dir);

        let raw_lines: Vec<String> = if let Some(unit) = source.strip_prefix("journal:") {
            match unit {
                "cutover" => {
                    let (_, stdout, _) = self.run_captured(
                        "journalctl",
                        &[
                            "-u",
                            "nodectl-cutover-*",
                            "-n",
                            &count_s,
                            "--no-pager",
                            "--output=short-iso",
                        ],
                        10,
                    );
                    stdout.lines().map(str::to_owned).collect()
                }
                "self-update" => {
                    let (_, stdout, _) = self.run_captured(
                        "journalctl",
                        &[
                            "-u",
                            "nodectl-self-update-*",
                            "-n",
                            &count_s,
                            "--no-pager",
                            "--output=short-iso",
                        ],
                        10,
                    );
                    stdout.lines().map(str::to_owned).collect()
                }
                other if managed_units.iter().any(|u| u == other) => {
                    let (_, stdout, _) = self.run_captured(
                        "journalctl",
                        &[
                            "-u",
                            other,
                            "-n",
                            &count_s,
                            "--no-pager",
                            "--output=short-iso",
                        ],
                        10,
                    );
                    stdout.lines().map(str::to_owned).collect()
                }
                _ => {
                    return Err(DomainError::validation(format!(
                        "unsupported diagnostic log source `{source}`"
                    )));
                }
            }
        } else if let Some(file_key) = source.strip_prefix("file:") {
            let log_root = Self::load_config(config_dir)
                .map(|c| c.runtime.log_root)
                .unwrap_or_else(|| "/var/log".into());
            let path = match file_key {
                "nginx-error" => Path::new(&log_root).join("nginx/error.log"),
                "xray-error" => Path::new(&log_root).join("xray/error.log"),
                _ => {
                    return Err(DomainError::validation(format!(
                        "unsupported diagnostic log source `{source}`"
                    )));
                }
            };
            read_tail_lines_bounded(&path, count).unwrap_or_default()
        } else {
            return Err(DomainError::validation(format!(
                "unsupported diagnostic log source `{source}`"
            )));
        };

        // Run redaction once across the joined log block so multi-line PEM private keys cannot
        // escape across line boundaries, then cap each line without running a second redaction pass.
        let joined = raw_lines.join("\n");
        let scrubbed = redactor.redact(&joined);
        let redacted = if scrubbed.is_empty() {
            Vec::new()
        } else {
            scrubbed
                .lines()
                .map(|l| cap_bytes(l, MAX_OUTPUT_BYTES))
                .collect()
        };

        Ok(DiagnosticLogReport {
            source: source.to_owned(),
            lines: redacted,
            available_sources,
        })
    }

    fn run_probe(
        &self,
        probe: DiagnosticProbeKind,
        config_dir: &Path,
        state_dir: &Path,
        managed_units: &[String],
    ) -> Result<DiagnosticSuiteReport, DomainError> {
        let config = Self::load_config(config_dir);
        let redactor = SecretRedactor::collect(config_dir, state_dir);

        let kinds: Vec<DiagnosticProbeKind> = match probe {
            DiagnosticProbeKind::FullSmoke => vec![
                DiagnosticProbeKind::HostInfo,
                DiagnosticProbeKind::SystemdUnits,
                DiagnosticProbeKind::Listeners,
                DiagnosticProbeKind::Routes,
                DiagnosticProbeKind::TlsCerts,
                DiagnosticProbeKind::ConfigTest,
                DiagnosticProbeKind::LiveHandshake,
            ],
            single => vec![single],
        };

        let mut results = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let res = match kind {
                DiagnosticProbeKind::HostInfo => self.probe_host_info(config.as_ref(), &redactor),
                DiagnosticProbeKind::Listeners => self.probe_listeners(&redactor),
                DiagnosticProbeKind::Routes => self.probe_routes(config.as_ref(), &redactor),
                DiagnosticProbeKind::SystemdUnits => {
                    self.probe_systemd_units(managed_units, &redactor)
                }
                DiagnosticProbeKind::UnitFiles => self.probe_unit_files(config.as_ref(), &redactor),
                DiagnosticProbeKind::AptRepos => self.probe_apt_repos(&redactor),
                DiagnosticProbeKind::TlsCerts => {
                    self.probe_tls_certs(config.as_ref(), state_dir, &redactor)
                }
                DiagnosticProbeKind::ConfigTest => {
                    self.probe_config_test(config.as_ref(), &redactor)
                }
                DiagnosticProbeKind::LiveHandshake => {
                    self.probe_live_handshake(config.as_ref(), &redactor)
                }
                DiagnosticProbeKind::FullSmoke => unreachable!(),
            };
            results.push(res);
        }

        let all_ok = results.iter().all(|r| r.ok);
        Ok(DiagnosticSuiteReport {
            probe,
            ok: all_ok,
            ran_at: Self::now_secs(),
            results,
        })
    }

    fn run_safe_action(
        &self,
        action: SafeAdminAction,
        config_dir: &Path,
        state_dir: &Path,
    ) -> Result<SafeAdminActionResult, DomainError> {
        let started = Instant::now();
        let config = Self::load_config(config_dir);
        let redactor = SecretRedactor::collect(config_dir, state_dir);
        let nginx_bin = config
            .as_ref()
            .map(|c| c.runtime.nginx_binary.as_str())
            .unwrap_or("/usr/sbin/nginx");
        let xray_bin = config
            .as_ref()
            .map(|c| c.runtime.xray_binary.as_str())
            .unwrap_or("/usr/local/bin/xray");

        let (ok, exit_code, summary, stdout, stderr) = match action {
            SafeAdminAction::NginxTestAndReload => {
                let (tc, t_out, t_err) =
                    self.run_captured(nginx_bin, &["-t", "-c", "/etc/nginx/nginx.conf"], 15);
                if tc != 0 {
                    (
                        false,
                        tc,
                        format!("nginx -t failed with exit {tc}; reload skipped"),
                        t_out,
                        t_err,
                    )
                } else {
                    let (rc, r_out, r_err) =
                        self.run_captured("systemctl", &["reload", "nginx"], 15);
                    (
                        rc == 0,
                        rc,
                        if rc == 0 {
                            "nginx -t passed and nginx reloaded".into()
                        } else {
                            format!("nginx -t passed but systemctl reload failed (exit {rc})")
                        },
                        format!("{t_out}\n{r_out}"),
                        format!("{t_err}\n{r_err}"),
                    )
                }
            }
            SafeAdminAction::XrayConfigTest => {
                let (xc, x_out, x_err) = self.run_captured(
                    xray_bin,
                    &["run", "-test", "-config", "/etc/xray/config.json"],
                    15,
                );
                (
                    xc == 0,
                    xc,
                    if xc == 0 {
                        "xray configuration test passed".into()
                    } else {
                        format!("xray configuration test failed (exit {xc})")
                    },
                    x_out,
                    x_err,
                )
            }
            SafeAdminAction::DumpNftRules => {
                let (code, out, err) = self.run_captured("nft", &["list", "ruleset"], 15);
                (
                    code == 0,
                    code,
                    if code == 0 {
                        "nftables ruleset captured".into()
                    } else {
                        format!("nft list ruleset exited with {code}")
                    },
                    out,
                    err,
                )
            }
            SafeAdminAction::InspectWarpRouting => {
                let res = self.probe_routes(config.as_ref(), &redactor);
                (res.ok, res.exit_code, res.summary, res.stdout, res.stderr)
            }
            SafeAdminAction::VerifyAcmeCert => {
                let res = self.probe_tls_certs(config.as_ref(), state_dir, &redactor);
                (res.ok, res.exit_code, res.summary, res.stdout, res.stderr)
            }
            SafeAdminAction::FlushShareCache => {
                let cache_dir = state_dir.join("distribution/cache");
                let mut cleared = 0usize;
                if cache_dir.is_dir()
                    && let Ok(entries) = fs::read_dir(&cache_dir)
                {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_file() && fs::remove_file(&p).is_ok() {
                            cleared += 1;
                        }
                    }
                }
                let (code, out, err) =
                    self.run_captured("systemctl", &["reload-or-restart", "nodectl-share"], 15);
                (
                    code == 0,
                    code,
                    if code == 0 {
                        format!(
                            "cleared {cleared} cached share file(s) and refreshed nodectl-share"
                        )
                    } else {
                        format!(
                            "cleared {cleared} cached share file(s); nodectl-share refresh exited with {code}"
                        )
                    },
                    out,
                    err,
                )
            }
        };

        Ok(SafeAdminActionResult {
            action,
            ok,
            exit_code,
            duration_ms: started.elapsed().as_millis() as u64,
            summary: redactor.redact(&summary),
            stdout: Self::redact_and_cap(&stdout, &redactor),
            stderr: Self::redact_and_cap(&stderr, &redactor),
            ran_at: Self::now_secs(),
        })
    }

    fn build_bundle(
        &self,
        config_dir: &Path,
        state_dir: &Path,
        managed_units: &[String],
    ) -> Result<DiagnosticBundleReport, DomainError> {
        let redactor = SecretRedactor::collect(config_dir, state_dir);
        let mut doctor_summary = self.run_probe(
            DiagnosticProbeKind::FullSmoke,
            config_dir,
            state_dir,
            managed_units,
        )?;
        let raw_cfg = fs::read_to_string(config_dir.join("node.toml"))
            .unwrap_or_else(|_| "# node.toml not initialized\n".into());
        let first_pass_cfg = redactor.redact(&raw_cfg);

        let services_probe = self.probe_systemd_units(managed_units, &redactor);
        let first_pass_services = services_probe.stdout;

        let mut sources = vec![
            "journal:nodectl-admin".to_owned(),
            "journal:nginx".to_owned(),
            "journal:xray".to_owned(),
            "file:nginx-error".to_owned(),
            "file:xray-error".to_owned(),
        ];
        sources.retain(|src| {
            if let Some(u) = src.strip_prefix("journal:") {
                managed_units.iter().any(|m| m == u)
            } else {
                true
            }
        });

        let mut logs = Vec::new();
        for src in sources {
            if let Ok(mut rep) = self.read_logs(&src, 120, config_dir, state_dir, managed_units) {
                // Second-pass redaction guarantee on every log line.
                rep.lines = rep
                    .lines
                    .into_iter()
                    .map(|l| Self::redact_and_cap(&l, &redactor))
                    .collect();
                logs.push(rep);
            }
        }

        // Second-pass redaction across doctor summary, config, and services summary.
        for item in &mut doctor_summary.results {
            item.summary = redactor.redact(&item.summary);
            item.stdout = Self::redact_and_cap(&item.stdout, &redactor);
            item.stderr = Self::redact_and_cap(&item.stderr, &redactor);
        }
        let redacted_config = Self::redact_and_cap(&first_pass_cfg, &redactor);
        let services_summary = Self::redact_and_cap(&first_pass_services, &redactor);

        Ok(DiagnosticBundleReport {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            generated_at: Self::now_secs(),
            doctor_summary,
            redacted_config,
            services_summary,
            logs,
        })
    }

    fn build_bundle_tar(&self, bundle: &DiagnosticBundleReport) -> Result<Vec<u8>, DomainError> {
        let doctor_json = serde_json::to_vec_pretty(&bundle.doctor_summary).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode doctor summary").with_source(e)
        })?;
        let mut owned_entries: Vec<(String, Vec<u8>)> = vec![
            ("doctor-summary.json".into(), doctor_json),
            (
                "config.redacted.toml".into(),
                bundle.redacted_config.as_bytes().to_vec(),
            ),
            (
                "services.txt".into(),
                bundle.services_summary.as_bytes().to_vec(),
            ),
        ];
        for log in &bundle.logs {
            let safe_name: String = log
                .source
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            owned_entries.push((
                format!("logs/{safe_name}.log"),
                log.lines.join("\n").into_bytes(),
            ));
        }
        let refs: Vec<(&str, &[u8])> = owned_entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect();
        build_posix_tar(&refs)
    }

    fn redact_lines(&self, lines: Vec<String>, config_dir: &Path, state_dir: &Path) -> Vec<String> {
        let redactor = SecretRedactor::collect(config_dir, state_dir);
        let joined = lines.join("\n");
        let scrubbed = redactor.redact(&joined);
        if scrubbed.is_empty() {
            Vec::new()
        } else {
            scrubbed
                .lines()
                .map(|l| Self::redact_and_cap(l, &redactor))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::ports::CommandOutput;
    use std::io::Write;
    use std::sync::Mutex;

    struct MockRunner {
        seen: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl ProcessRunner for MockRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            self.seen
                .lock()
                .unwrap()
                .push((spec.program.clone(), spec.args.clone()));
            match spec.program.as_str() {
                "journalctl" => Ok(CommandOutput {
                    exit_code: 0,
                    stdout: b"line1 secret-token-123456\nAuthorization: Bearer supersecret\nCookie: __Secure-nodectl_nc=sess987654321\nX-CSRF-Token: csrf_secret_value\nX-Unlock-Ticket: unlock_secret_value\n"
                        .to_vec(),
                    stderr: Vec::new(),
                }),
                "ss" => Ok(CommandOutput {
                    exit_code: 0,
                    stdout: b"Netid State Local\ntcp LISTEN 0.0.0.0:443\n".to_vec(),
                    stderr: Vec::new(),
                }),
                _ => Ok(CommandOutput {
                    exit_code: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                }),
            }
        }
    }

    #[test]
    fn redacts_all_secret_sources_headers_and_pem_blocks() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(cfg_dir.join("credentials")).unwrap();
        fs::create_dir_all(state_dir.join("admin")).unwrap();
        fs::create_dir_all(state_dir.join("proxy-access")).unwrap();
        fs::write(
            cfg_dir.join("credentials/cloudflare-token"),
            b"secret-token-123456",
        )
        .unwrap();
        fs::write(
            cfg_dir.join("secrets.json"),
            serde_json::json!({
                "xhttp_uuid": "11111111-1111-1111-1111-111111111111",
                "ws_uuid": "22222222-2222-2222-2222-222222222222",
                "reality_uuid": "33333333-3333-3333-3333-333333333333",
                "reality_private_key": "reality-priv-key-abcdefgh",
                "reality_short_id": "deadbeef12345678",
                "upstreams": {
                    "relay-a": {
                        "password": "upstream-secret-password-999",
                        "nested": { "api_token": "upstream-nested-tok-777" }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            state_dir.join("admin/fleet.json"),
            serde_json::json!({
                "peers": [{ "token": "fleet-peer-secret-token-444" }],
                "grants": [{ "digest": "fleet-grant-digest-555" }]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            state_dir.join("proxy-access/access.json"),
            serde_json::json!({
                "accounts": { "u1": { "password_hash": "pa-hash-secret-666" } }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            cfg_dir.join("usque-cn.json"),
            serde_json::json!({ "private_key": "usque-wg-private-key-888" }).to_string(),
        )
        .unwrap();
        fs::write(
            state_dir.join("admin/openlist-initial-password"),
            b"openlist-init-pass-321",
        )
        .unwrap();

        let redactor = SecretRedactor::collect(&cfg_dir, &state_dir);
        let sample = "\
upstream=upstream-secret-password-999 nested=upstream-nested-tok-777
fleet=fleet-peer-secret-token-444 pa=pa-hash-secret-666
usque=usque-wg-private-key-888 openlist=openlist-init-pass-321
Cookie: __Secure-nodectl_nc=topsecretcookie
X-CSRF-Token: topsecretcsrf
X-Unlock-Ticket: topsecretunlock
Authorization: Bearer topsecretbearer
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC
-----END PRIVATE KEY-----
";
        let scrubbed = redactor.redact(sample);
        for leaked in [
            "upstream-secret-password-999",
            "upstream-nested-tok-777",
            "fleet-peer-secret-token-444",
            "pa-hash-secret-666",
            "usque-wg-private-key-888",
            "openlist-init-pass-321",
            "topsecretcookie",
            "topsecretcsrf",
            "topsecretunlock",
            "topsecretbearer",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "secret `{leaked}` leaked in redacted output:\n{scrubbed}"
            );
        }
        assert!(scrubbed.contains("[REDACTED PEM PRIVATE KEY]"));

        let diag = HostDiagnosticsRunner::new(Arc::new(MockRunner::new()));
        let units = vec!["nginx".into(), "xray".into()];
        let report = diag
            .read_logs("journal:nginx", 50, &cfg_dir, &state_dir, &units)
            .unwrap();
        assert_eq!(report.lines[0], "line1 [REDACTED]");
        assert!(!report.lines.join("\n").contains("supersecret"));
        assert!(!report.lines.join("\n").contains("sess987654321"));
        assert!(!report.lines.join("\n").contains("csrf_secret_value"));
        assert!(!report.lines.join("\n").contains("unlock_secret_value"));

        let err = diag
            .read_logs("journal:sshd", 50, &cfg_dir, &state_dir, &units)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        let err_file = diag
            .read_logs("file:../../etc/shadow", 50, &cfg_dir, &state_dir, &units)
            .unwrap_err();
        assert_eq!(err_file.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn reverse_chunk_tail_scanner_bounds_memory_on_multi_mib_log_file() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("huge-error.log");
        {
            let mut f = File::create(&log_path).unwrap();
            // Write > 3 MiB of synthetic log lines.
            for idx in 0..45_000usize {
                writeln!(
                    f,
                    "2026-12-30T12:00:00Z [error] synthetic log entry #{idx:06} padding-payload-0123456789abcdef"
                )
                .unwrap();
            }
        }
        let meta = fs::metadata(&log_path).unwrap();
        assert!(
            meta.len() > 3 * 1024 * 1024,
            "expected > 3 MiB synthetic log"
        );

        let tail = read_tail_lines_bounded(&log_path, 25).unwrap();
        assert_eq!(tail.len(), 25);
        assert!(tail.first().unwrap().contains("#044975"));
        assert!(tail.last().unwrap().contains("#044999"));

        // Requesting 10,000 lines is still strictly capped by the 56 KiB scan budget.
        let capped = read_tail_lines_bounded(&log_path, 10_000).unwrap();
        let total_bytes: usize = capped.iter().map(|l| l.len() + 1).sum();
        assert!(
            total_bytes <= MAX_TAIL_SCAN_BYTES,
            "tail scanner exceeded 56 KiB budget: {total_bytes}"
        );
        assert!(capped.last().unwrap().contains("#044999"));
    }

    #[test]
    fn runs_safe_admin_actions_strictly_via_argv_without_shell() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new());
        let diag = HostDiagnosticsRunner::new(Arc::clone(&runner) as Arc<dyn ProcessRunner>);

        let res = diag
            .run_safe_action(SafeAdminAction::NginxTestAndReload, tmp.path(), tmp.path())
            .unwrap();
        assert!(res.ok);
        let calls = runner.seen.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|(prog, _)| prog != "sh" && prog != "/bin/sh")
        );
        assert!(
            calls
                .iter()
                .any(|(prog, args)| prog.contains("nginx") && args.contains(&"-t".to_owned()))
        );
        assert!(
            calls
                .iter()
                .any(|(prog, args)| prog == "systemctl" && args == &["reload", "nginx"])
        );
    }

    #[test]
    fn builds_double_redacted_bundle_and_valid_posix_tar_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(
            cfg_dir.join("secrets.json"),
            serde_json::json!({
                "xhttp_uuid": "11111111-1111-1111-1111-111111111111",
                "ws_uuid": "22222222-2222-2222-2222-222222222222",
                "reality_uuid": "33333333-3333-3333-3333-333333333333",
                "reality_private_key": "super-secret-reality-key-1234",
                "reality_short_id": "abcd1234ef567890"
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            cfg_dir.join("node.toml"),
            "domain = \"example.com\"\n# leaked=super-secret-reality-key-1234\n",
        )
        .unwrap();

        let diag = HostDiagnosticsRunner::new(Arc::new(MockRunner::new()));
        let bundle = diag
            .build_bundle(&cfg_dir, &state_dir, &["nginx".into()])
            .unwrap();
        assert!(
            !bundle
                .redacted_config
                .contains("super-secret-reality-key-1234")
        );
        assert!(bundle.redacted_config.contains("[REDACTED]"));

        let tar = diag.build_bundle_tar(&bundle).unwrap();
        assert_eq!(tar.len() % 512, 0);
        assert!(tar.len() >= 2048);
        assert!(std::str::from_utf8(&tar[0..19]).unwrap() == "doctor-summary.json");
        assert!(std::str::from_utf8(&tar[257..262]).unwrap() == "ustar");
    }

    #[test]
    fn runs_listeners_probe_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let diag = HostDiagnosticsRunner::new(Arc::new(MockRunner::new()));
        let suite = diag
            .run_probe(
                DiagnosticProbeKind::Listeners,
                tmp.path(),
                tmp.path(),
                &["nginx".into()],
            )
            .unwrap();
        assert!(suite.ok);
        assert_eq!(suite.results.len(), 1);
        assert!(suite.results[0].stdout.contains("0.0.0.0:443"));
    }

    #[test]
    fn redacts_x_rescue_token_header_and_inline_values() {
        let tmp = tempfile::tempdir().unwrap();
        let redactor = SecretRedactor::collect(tmp.path(), tmp.path());
        let sample =
            "X-Rescue-Token: deadbeef1234567890\nlog line x-rescue-token=cafebabe9876543210 done\n";
        let redacted = redactor.redact(sample);
        assert!(!redacted.contains("deadbeef1234567890"));
        assert!(!redacted.contains("cafebabe9876543210"));
        assert!(redacted.contains("X-Rescue-Token: [REDACTED]"));
        assert!(redacted.contains("x-rescue-token=[REDACTED]"));
    }
}
