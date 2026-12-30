use crate::exec::HostProcessRunner;
use nodectl_contracts::{
    Config, Secrets,
    ports::{
        CommandSpec, DiagnosticLogReport, DiagnosticProbeKind, DiagnosticProbeResult,
        DiagnosticSuiteReport, HostDiagnosticsPort, ProcessRunner,
    },
};
use nodectl_kernel::DomainError;
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_OUTPUT_BYTES: usize = 48 * 1024;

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

    fn collect_secrets(config_dir: &Path, state_dir: &Path) -> Vec<String> {
        let mut secrets = Vec::new();
        if let Ok(raw) = fs::read(config_dir.join("secrets.json"))
            && let Ok(parsed) = serde_json::from_slice::<Secrets>(&raw)
        {
            for val in [
                parsed.xhttp_uuid,
                parsed.ws_uuid,
                parsed.reality_uuid,
                parsed.reality_private_key,
                parsed.reality_short_id,
            ] {
                if val.len() >= 8 {
                    secrets.push(val);
                }
            }
            if let Some(vless) = parsed.vless {
                for pair in [vless.xhttp, vless.ws, vless.reality] {
                    if pair.decryption.len() >= 8 {
                        secrets.push(pair.decryption);
                    }
                    if pair.encryption.len() >= 8 {
                        secrets.push(pair.encryption);
                    }
                }
            }
        }
        if let Ok(tok) = fs::read_to_string(config_dir.join("credentials/cloudflare-token")) {
            let trimmed = tok.trim();
            if trimmed.len() >= 8 {
                secrets.push(trimmed.to_owned());
            }
        }
        if let Ok(raw) = fs::read(state_dir.join("distribution/access.json"))
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
            && let Some(tok) = val["sealed_token"].as_str()
            && tok.len() >= 8
        {
            secrets.push(tok.to_owned());
        }
        secrets
    }

    fn load_config(config_dir: &Path) -> Option<Config> {
        let raw = fs::read_to_string(config_dir.join("node.toml")).ok()?;
        toml::from_str(&raw).ok()
    }

    fn redact_and_cap(input: &str, secrets: &[String]) -> String {
        let mut text = input.to_owned();
        for secret in secrets {
            if !secret.is_empty() {
                text = text.replace(secret, "[REDACTED]");
            }
        }
        let mut lines = Vec::new();
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.contains("authorization: bearer")
                || lower.contains("x-share-token:")
                || lower.contains("__secure-nodectl_nc=")
                || lower.contains("cf_token=")
            {
                lines.push("[REDACTED HEADER/CREDENTIAL LINE]".to_owned());
            } else {
                lines.push(line.to_owned());
            }
        }
        let joined = lines.join("\n");
        if joined.len() <= MAX_OUTPUT_BYTES {
            joined
        } else {
            let mut end = MAX_OUTPUT_BYTES;
            while end > 0 && !joined.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...\n[truncated]", &joined[..end])
        }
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
        secrets: &[String],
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

    fn probe_listeners(&self, secrets: &[String]) -> DiagnosticProbeResult {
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

    fn probe_routes(&self, config: Option<&Config>, secrets: &[String]) -> DiagnosticProbeResult {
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
        secrets: &[String],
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
        secrets: &[String],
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
            paths_to_stat.push(cfg.transport.xhttp.socket.clone());
            paths_to_stat.push(cfg.transport.ws.socket.clone());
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

    fn probe_apt_repos(&self, secrets: &[String]) -> DiagnosticProbeResult {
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
        secrets: &[String],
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
        secrets: &[String],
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
        secrets: &[String],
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

        // 5. REALITY TCP listener reachability check on loopback
        let reality_port = cfg.ports.reality;
        let reality_tcp_ok = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], reality_port)),
            Duration::from_secs(2),
        )
        .is_ok();
        out.push_str(&format!(
            "=== REALITY TCP 127.0.0.1:{reality_port} (reachable={reality_tcp_ok}) ===\n"
        ));

        let ok = h2_ok && uds_ok && web_ok && reality_tcp_ok;
        DiagnosticProbeResult {
            probe: DiagnosticProbeKind::LiveHandshake.as_str().into(),
            ok,
            exit_code: if ok { 0 } else { 1 },
            duration_ms: started.elapsed().as_millis() as u64,
            summary: format!(
                "HTTPS/H2: {}, HTTP/3: {}, UDS /nodes/: {}, Web camouflage: {}, REALITY TCP: {}",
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
                if reality_tcp_ok { "ok" } else { "failed" }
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
        let secrets = Self::collect_secrets(config_dir, state_dir);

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
            match fs::read_to_string(&path) {
                Ok(content) => {
                    let all: Vec<&str> = content.lines().collect();
                    let start = all.len().saturating_sub(count);
                    all[start..].iter().map(|s| (*s).to_owned()).collect()
                }
                Err(_) => Vec::new(),
            }
        } else {
            return Err(DomainError::validation(format!(
                "unsupported diagnostic log source `{source}`"
            )));
        };

        let redacted = raw_lines
            .into_iter()
            .map(|l| Self::redact_and_cap(&l, &secrets))
            .collect();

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
        let secrets = Self::collect_secrets(config_dir, state_dir);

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
                DiagnosticProbeKind::HostInfo => self.probe_host_info(config.as_ref(), &secrets),
                DiagnosticProbeKind::Listeners => self.probe_listeners(&secrets),
                DiagnosticProbeKind::Routes => self.probe_routes(config.as_ref(), &secrets),
                DiagnosticProbeKind::SystemdUnits => {
                    self.probe_systemd_units(managed_units, &secrets)
                }
                DiagnosticProbeKind::UnitFiles => self.probe_unit_files(config.as_ref(), &secrets),
                DiagnosticProbeKind::AptRepos => self.probe_apt_repos(&secrets),
                DiagnosticProbeKind::TlsCerts => {
                    self.probe_tls_certs(config.as_ref(), state_dir, &secrets)
                }
                DiagnosticProbeKind::ConfigTest => {
                    self.probe_config_test(config.as_ref(), &secrets)
                }
                DiagnosticProbeKind::LiveHandshake => {
                    self.probe_live_handshake(config.as_ref(), &secrets)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::ports::CommandOutput;
    use nodectl_kernel::ErrorCode;

    struct MockRunner;
    impl ProcessRunner for MockRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            match spec.program.as_str() {
                "journalctl" => Ok(CommandOutput {
                    exit_code: 0,
                    stdout: b"line1 secret-token-123456\nAuthorization: Bearer supersecret\n"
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
    fn redacts_secrets_and_rejects_unallowlisted_log_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(cfg_dir.join("credentials")).unwrap();
        fs::write(
            cfg_dir.join("credentials/cloudflare-token"),
            b"secret-token-123456",
        )
        .unwrap();

        let diag = HostDiagnosticsRunner::new(Arc::new(MockRunner));
        let units = vec!["nginx".into(), "xray".into()];
        let report = diag
            .read_logs("journal:nginx", 50, &cfg_dir, &state_dir, &units)
            .unwrap();
        assert_eq!(report.lines[0], "line1 [REDACTED]");
        assert_eq!(report.lines[1], "[REDACTED HEADER/CREDENTIAL LINE]");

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
    fn runs_listeners_probe_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let diag = HostDiagnosticsRunner::new(Arc::new(MockRunner));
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
}
