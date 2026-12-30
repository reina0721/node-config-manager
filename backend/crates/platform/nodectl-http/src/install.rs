use base64::{Engine, engine::general_purpose::STANDARD};
use nodectl_contracts::{AdminUnitSpec, ports::ProcessRunner};
use nodectl_kernel::{DomainError, ErrorCode, digest_bytes};
use nodectl_sys_host::{
    archive::{extract_targz_member, extract_targz_members_map},
    static_pub::publish_nonsecret_assets,
};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_CSP_SCRIPT_HASHES: usize = 200;
pub const DEFAULT_ADMIN_STATIC_ROOT: &str = "/usr/local/share/nodectl-admin";

#[derive(Deserialize)]
struct WebuiManifest {
    version: String,
    files: BTreeMap<String, String>,
}

fn is_safe_relative_asset_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\\')
        && !rel.contains('\0')
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// Extract, verify (`webui-manifest.json` SHA-256), and atomically publish static `/nc/` console
/// assets from a verified nodectl release archive.
pub fn install_from_archive(
    _runner: &dyn ProcessRunner,
    archive: &Path,
    static_root: &Path,
    execute: bool,
) -> Result<ConsoleInstallPlan, DomainError> {
    let manifest_bytes = extract_targz_member(archive, "webui-manifest.json", 2 * 1024 * 1024)?;
    let manifest: WebuiManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        DomainError::new(ErrorCode::ValidationFailed, "invalid webui-manifest.json").with_source(e)
    })?;
    if manifest.files.is_empty() {
        return Err(DomainError::validation("webui-manifest.json has no files"));
    }

    let mut wanted = BTreeSet::new();
    for (rel, expected_sha) in &manifest.files {
        if !is_safe_relative_asset_path(rel) || expected_sha.len() != 64 {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("unsafe webui manifest entry `{rel}`"),
            ));
        }
        wanted.insert(format!("webui/{rel}"));
    }

    // Single-pass bounded decompression eliminates O(N) redundant full gzip scans.
    let mut raw_members =
        extract_targz_members_map(archive, &wanted, 32 * 1024 * 1024, 8 * 1024 * 1024)?;

    let mut extracted = BTreeMap::new();
    for (rel, expected_sha) in &manifest.files {
        let member = format!("webui/{rel}");
        let bytes = raw_members.remove(&member).ok_or_else(|| {
            DomainError::new(
                ErrorCode::NotFound,
                format!("webui asset `{rel}` missing from archive"),
            )
        })?;
        if digest_bytes(&bytes) != *expected_sha {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("webui asset `{rel}` SHA-256 mismatch"),
            ));
        }
        extracted.insert(rel.clone(), bytes);
    }

    let csp_script_hashes = compute_html_script_csp_hashes(&extracted)?;
    let release_digest = digest_bytes(&manifest_bytes);
    if execute {
        let releases_root = static_root.join("releases");
        let current_link = static_root.join("current");
        publish_nonsecret_assets(&releases_root, &release_digest, &current_link, &extracted)?;
    }

    Ok(ConsoleInstallPlan {
        asset_prefix: format!("{}/current", static_root.display()),
        release_digest: format!("{}-{}", manifest.version, &release_digest[..12]),
        csp_script_hashes,
    })
}

/// Convenience wrapper using the host process runner for publishing static `/nc/` console assets.
pub fn publish_console_from_archive(
    archive: &Path,
    static_root: &Path,
    execute: bool,
) -> Result<ConsoleInstallPlan, DomainError> {
    install_from_archive(
        &nodectl_sys_host::HostProcessRunner,
        archive,
        static_root,
        execute,
    )
}

/// Render systemd unit for `nodectl-admin` from a typed `AdminUnitSpec`.
///
/// `nodectl-admin` is the root bare-metal host provisioner (invoking `apt-get`, `useradd`,
/// `systemctl`, and writing operator-configured TLS/Nginx/Xray paths), so it intentionally
/// omits `ProtectSystem=strict` / `NoNewPrivileges=true` / `PrivateTmp=true` while isolating
/// network exposure to `127.0.0.1:9080` in production mode behind Nginx TLS 1.3.
pub fn render_admin_service_unit(spec: &AdminUnitSpec) -> String {
    render_admin_service_unit_for_version(spec, true)
}

/// Render systemd unit for `nodectl-admin`, toggling `Type=notify` (`v0.24.0+`) vs
/// downgrade-safe `Type=simple` (`< v0.24.0`) so downgrades never stall on the 90s
/// systemd readiness timeout.
pub fn render_admin_service_unit_for_version(spec: &AdminUnitSpec, notify_capable: bool) -> String {
    let tls_args = match (&spec.tls_cert, &spec.tls_key) {
        (Some(c), Some(k)) => format!(" --tls-cert {c} --tls-key {k}"),
        _ => String::new(),
    };
    let service_type_block = if notify_capable {
        "Type=notify\nNotifyAccess=main\nWatchdogSec=30s"
    } else {
        "Type=simple"
    };
    format!(
        r#"[Unit]
Description=nodectl Admin API and Console
After=network-online.target
Wants=network-online.target

[Service]
{service_type_block}
ExecStart={bin} --config-dir {cfg} --state-dir {state} admin serve --origin {origin} --listen {listen} --static-dir {static_dir}{tls_args}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
"#,
        bin = spec.nodectl_binary,
        cfg = spec.config_dir,
        state = spec.state_dir,
        origin = spec.origin_arg,
        listen = spec.listen,
        static_dir = spec.static_dir,
    )
}

/// Compute inline `<script>` SHA-256 CSP hashes directly from an installed static console directory.
pub fn compute_static_dir_csp_hashes(root: &Path) -> Vec<String> {
    let mut files = BTreeMap::new();
    for name in ["200.html", "index.html", "404.html"] {
        let p = root.join(name);
        if let Ok(bytes) = std::fs::read(&p) {
            files.insert(name.to_owned(), bytes);
        }
    }
    compute_html_script_csp_hashes(&files).unwrap_or_default()
}

#[derive(Clone, Debug)]
pub struct ConsoleInstallPlan {
    pub asset_prefix: String,
    pub release_digest: String,
    pub csp_script_hashes: Vec<String>,
}

/// Extract deterministic `'sha256-...'` CSP hashes for every inline `<script>` block
/// across static HTML files (e.g. Nuxt static SPA zero-FOUC `boot-script`).
pub fn compute_html_script_csp_hashes(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<String>, DomainError> {
    let re = Regex::new(r"(?is)<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>").map_err(|e| {
        DomainError::new(ErrorCode::Internal, "compile script regex").with_source(e)
    })?;
    let mut hashes = BTreeSet::new();
    for (name, bytes) in files {
        if !name.ends_with(".html") {
            continue;
        }
        let html = std::str::from_utf8(bytes).map_err(|_| {
            DomainError::validation(format!("static HTML asset `{name}` is not valid UTF-8"))
        })?;
        for cap in re.captures_iter(html) {
            let attrs = cap.name("attrs").map_or("", |m| m.as_str());
            if attrs.to_ascii_lowercase().contains("src=") {
                continue;
            }
            let body = cap.name("body").map_or("", |m| m.as_str());
            if body.is_empty() {
                continue;
            }
            let digest = Sha256::digest(body.as_bytes());
            hashes.insert(format!("'sha256-{}'", STANDARD.encode(digest)));
        }
    }
    if hashes.len() > MAX_CSP_SCRIPT_HASHES {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!(
                "inline script CSP hash count ({}) exceeds limit {MAX_CSP_SCRIPT_HASHES}",
                hashes.len()
            ),
        ));
    }
    Ok(hashes.into_iter().collect())
}

/// Render Nginx location block for shared-443 `/nc/` pure static Nuxt SPA + loopback API proxy.
pub fn render_shared_nginx_conf(
    expected_host: &str,
    static_root: &str,
    csp_hashes: &[String],
) -> String {
    let script_src = if csp_hashes.is_empty() {
        "'self'".to_owned()
    } else {
        format!("'self' {}", csp_hashes.join(" "))
    };
    let csp = format!(
        "default-src 'none'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    format!(
        r#"# Managed by nodectl-http (shared HTTPS /nc/ static SPA console)
location ^~ /nc/api/ {{
    if ($ssl_server_name != "{expected_host}") {{ return 421; }}
    if ($host != "{expected_host}") {{ return 421; }}
    limit_req zone=nc_requests burst=40 nodelay;
    client_max_body_size 128k;
    proxy_http_version 1.1;
    proxy_pass http://127.0.0.1:9080;
    proxy_read_timeout 300s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Real-IP $remote_addr;
}}

location ^~ /admin/api/ {{
    if ($ssl_server_name != "{expected_host}") {{ return 421; }}
    if ($host != "{expected_host}") {{ return 421; }}
    limit_req zone=nc_requests burst=40 nodelay;
    client_max_body_size 128k;
    proxy_http_version 1.1;
    proxy_pass http://127.0.0.1:9080;
    proxy_read_timeout 300s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Real-IP $remote_addr;
}}

location = /nc {{
    return 301 /nc/;
}}

location = /nc/200.html {{
    if ($ssl_server_name != "{expected_host}") {{ return 421; }}
    if ($host != "{expected_host}") {{ return 421; }}
    alias {static_root}/200.html;
    add_header Content-Security-Policy "{csp}" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Cache-Control "no-store" always;
}}

location ^~ /nc/_nuxt/ {{
    if ($ssl_server_name != "{expected_host}") {{ return 421; }}
    if ($host != "{expected_host}") {{ return 421; }}
    alias {static_root}/_nuxt/;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Cache-Control "public, max-age=31536000, immutable" always;
}}

location ^~ /nc/ {{
    if ($ssl_server_name != "{expected_host}") {{ return 421; }}
    if ($host != "{expected_host}") {{ return 421; }}
    alias {static_root}/;
    add_header Content-Security-Policy "{csp}" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Cache-Control "no-store" always;
    try_files $uri /nc/200.html;
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_inline_boot_script_and_renders_spa_fallback() {
        let mut files = BTreeMap::new();
        files.insert(
            "index.html".into(),
            b"<html><head><script>document.documentElement.dataset.theme='dark'</script><script src=\"/nc/_nuxt/app.js\"></script></head></html>".to_vec(),
        );
        let hashes = compute_html_script_csp_hashes(&files).unwrap();
        assert_eq!(hashes.len(), 1);
        assert!(hashes[0].starts_with("'sha256-"));

        let conf = render_shared_nginx_conf(
            "node.example.com",
            "/usr/local/share/nodectl-admin/current",
            &hashes,
        );
        assert!(conf.contains("location = /nc/200.html"));
        assert!(conf.contains("try_files $uri /nc/200.html;"));
        assert!(!conf.contains("/nc/200.html =404"));
        assert!(conf.contains(&hashes[0]));

        let unit = render_admin_service_unit(&AdminUnitSpec {
            nodectl_binary: "/usr/local/bin/nodectl".into(),
            config_dir: "/etc/dmit-node".into(),
            state_dir: "/var/lib/dmit-node".into(),
            static_dir: "/usr/local/share/nodectl-admin/current".into(),
            listen: "127.0.0.1:9080".into(),
            origin_arg: "same-host".into(),
            tls_cert: None,
            tls_key: None,
        });
        assert!(!unit.contains("ProtectSystem=strict"));
        assert!(!unit.contains("PrivateTmp=true"));
        assert!(!unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("Type=notify"));
        assert!(unit.contains("NotifyAccess=main"));
        assert!(unit.contains("WatchdogSec=30s"));
        assert!(unit.contains("--listen 127.0.0.1:9080"));
    }

    #[test]
    fn allows_nuxt_catchall_slug_chunks_and_rejects_traversal() {
        assert!(is_safe_relative_asset_path("_nuxt/_...slug_-DYsX1fL3.js"));
        assert!(is_safe_relative_asset_path("200.html"));
        assert!(!is_safe_relative_asset_path("../etc/passwd"));
        assert!(!is_safe_relative_asset_path("_nuxt/../secret.js"));
        assert!(!is_safe_relative_asset_path("/etc/passwd"));
        assert!(!is_safe_relative_asset_path("_nuxt\\app.js"));
        assert!(!is_safe_relative_asset_path(""));
    }
}
