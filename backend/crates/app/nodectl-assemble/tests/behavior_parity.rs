use nodectl_assemble::Assembly;
use nodectl_contracts::{Config, PresetSeed, api_dto::SetupInitRequest, ports::SetupPort};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const FORBIDDEN_MARKERS: &[&str] = &["@@", "{{", "TODO", "FIXME", "UNIMPLEMENTED"];

/// Verify all out-of-the-box DMIT preset defaults so silent disabling of camouflage sites,
/// CN WARP policy routing, independent WARP, HTTP/3, or 80/15/5 + 5/3/2/1 weights is impossible.
fn verify_dmit_preset_invariants(
    cfg: &Config,
    require_vless_encryption: bool,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    if cfg.ports.http != 80 || cfg.ports.https != 443 || cfg.ports.reality != 8443 {
        errors.push(format!(
            "unexpected ports: http={}, https={}, reality={}",
            cfg.ports.http, cfg.ports.https, cfg.ports.reality
        ));
    }
    if cfg.tls.protocols != vec!["TLSv1.3".to_owned()] || !cfg.tls.http2 || !cfg.tls.http3 {
        errors.push(format!(
            "expected TLSv1.3 + http2 + http3, got protocols={:?}, http2={}, http3={}",
            cfg.tls.protocols, cfg.tls.http2, cfg.tls.http3
        ));
    }
    if cfg.clients.xhttp_weight != 80
        || cfg.clients.ws_weight != 15
        || cfg.clients.reality_weight != 5
    {
        errors.push(format!(
            "expected 80/15/5 client transport weights, got {}/{}/{}",
            cfg.clients.xhttp_weight, cfg.clients.ws_weight, cfg.clients.reality_weight
        ));
    }
    for (fp, expected_w) in [("chrome", 5), ("firefox", 3), ("ios", 2), ("qq", 1)] {
        let actual = cfg.clients.fingerprint_weights.get(fp).copied();
        if actual != Some(expected_w) {
            errors.push(format!(
                "expected fingerprint weight {fp}={expected_w}, got {actual:?}"
            ));
        }
    }
    if !cfg.warp.enabled || cfg.warp.take_over_default_route {
        errors.push(format!(
            "expected non-hijacking warp.enabled=true & take_over_default_route=false, got enabled={}, take_over={}",
            cfg.warp.enabled, cfg.warp.take_over_default_route
        ));
    }
    if !cfg.cn_warp.as_ref().is_some_and(|w| w.enabled) {
        errors.push("expected cn_warp.enabled == true".into());
    }
    match cfg.web_services.as_ref() {
        Some(web) if web.enabled => {
            if web.librespeed_port == 0 || web.openlist_port == 0 {
                errors.push("expected non-zero librespeed_port and openlist_port".into());
            }
        }
        _ => errors.push("expected web_services.enabled == true".into()),
    }
    if !cfg.distribution.as_ref().is_some_and(|d| d.enabled) {
        errors.push("expected distribution.enabled == true".into());
    }
    if require_vless_encryption && !cfg.vless.as_ref().is_some_and(|v| v.encryption) {
        errors.push("expected vless.encryption == true".into());
    }
    if !cfg.shared_console {
        errors.push("expected shared_console == true".into());
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn parse_librespeed_port(toml_text: &str) -> Option<u16> {
    for line in toml_text.lines() {
        if let Some(rest) = line.trim().strip_prefix("listen_port=")
            && let Ok(port) = rest.trim().parse::<u16>()
        {
            return Some(port);
        }
    }
    None
}

fn extract_share_socket_from_unit(unit_text: &str) -> Option<String> {
    for line in unit_text.lines() {
        if let Some(runtime_dir) = line.trim().strip_prefix("RuntimeDirectory=") {
            let dir = runtime_dir.trim();
            if !dir.is_empty() {
                return Some(format!("/run/{dir}/api.sock"));
            }
        }
    }
    for token in unit_text.split_whitespace() {
        if token.starts_with('/') && token.ends_with(".sock") {
            return Some(token.trim_matches('"').to_owned());
        }
    }
    None
}

fn collect_nginx_upstream_directives(nginx_text: &str) -> Vec<(String, String)> {
    let mut directives = Vec::new();
    for line in nginx_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        for stmt in trimmed.split(';') {
            let s = stmt.trim();
            for kw in ["proxy_pass ", "grpc_pass "] {
                if let Some(rest) = s.strip_prefix(kw) {
                    let target = rest.split_whitespace().next().unwrap_or("").to_owned();
                    if !target.is_empty() {
                        directives.push((kw.trim().to_owned(), target));
                    }
                }
            }
        }
    }
    directives
}

/// Cross-artifact referential integrity verifier across rendered `nginx.conf`, `xray.json`,
/// companion service configs (`web/librespeed.toml`), systemd units, camouflage web assets,
/// and shared console Nginx snippet.
fn verify_rendered_referential_integrity(
    cfg: &Config,
    files: &BTreeMap<String, Vec<u8>>,
    shared_console_conf: Option<&str>,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    for required in [
        "nginx.conf",
        "xray.json",
        "clients/profiles.json",
        "operations.json",
        "systemd/nginx.service",
        "systemd/xray.service",
        "systemd/usque-warp.service",
        "systemd/usque-cn.service",
        "systemd/nodectl-share.service",
        "systemd/librespeed.service",
        "systemd/openlist.service",
        "web/librespeed.toml",
        "website/index.html",
        "website/site.css",
        "website/speedtest.html",
        "website/test.js",
    ] {
        if !files.contains_key(required) {
            errors.push(format!("missing required rendered artifact `{required}`"));
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // 1. Zero unresolved placeholders across all rendered text files.
    for (name, bytes) in files {
        if let Ok(text) = std::str::from_utf8(bytes) {
            for marker in FORBIDDEN_MARKERS {
                if text.contains(marker) {
                    errors.push(format!(
                        "artifact `{name}` contains unresolved/forbidden marker `{marker}`"
                    ));
                }
            }
        }
    }
    if let Some(shared) = shared_console_conf {
        for marker in FORBIDDEN_MARKERS {
            if shared.contains(marker) {
                errors.push(format!(
                    "shared_console_conf contains unresolved/forbidden marker `{marker}`"
                ));
            }
        }
    }

    // 2. Collect real listening UDS sockets and loopback TCP ports from Xray & companion artifacts.
    let xray_val: Value = match serde_json::from_slice(&files["xray.json"]) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("invalid xray.json: {e}"));
            return Err(errors);
        }
    };

    let mut real_uds_sockets = BTreeSet::new();
    let mut reality_ports = BTreeSet::new();
    if let Some(inbounds) = xray_val["inbounds"].as_array() {
        for ib in inbounds {
            if let Some(listen) = ib["listen"].as_str()
                && listen.starts_with('/')
            {
                let sock = listen.split(',').next().unwrap_or(listen);
                real_uds_sockets.insert(sock.to_owned());
            }
            if let Some(port) = ib["port"].as_u64() {
                reality_ports.insert(port as u16);
            }
        }
    }
    if !reality_ports.contains(&cfg.ports.reality) {
        errors.push(format!(
            "xray.json missing REALITY inbound on port {}",
            cfg.ports.reality
        ));
    }

    let share_unit = String::from_utf8_lossy(&files["systemd/nodectl-share.service"]);
    if let Some(share_sock) = extract_share_socket_from_unit(&share_unit) {
        real_uds_sockets.insert(share_sock);
    } else {
        errors.push("systemd/nodectl-share.service missing UDS socket argument".into());
    }

    let mut real_loopback_ports = BTreeSet::new();
    let ls_toml = String::from_utf8_lossy(&files["web/librespeed.toml"]);
    match parse_librespeed_port(&ls_toml) {
        Some(port) => {
            if let Some(web) = &cfg.web_services
                && port != web.librespeed_port
            {
                errors.push(format!(
                    "web/librespeed.toml listen_port={port} disagrees with config librespeed_port={}",
                    web.librespeed_port
                ));
            }
            real_loopback_ports.insert(port);
        }
        None => errors.push("web/librespeed.toml missing listen_port".into()),
    }
    if let Some(web) = &cfg.web_services
        && web.enabled
        && files.contains_key("systemd/openlist.service")
    {
        real_loopback_ports.insert(web.openlist_port);
    }

    // 3. Parse every Nginx proxy_pass / grpc_pass target and verify 100% referential integrity.
    let nginx = String::from_utf8_lossy(&files["nginx.conf"]);
    let directives = collect_nginx_upstream_directives(&nginx);
    if directives.len() < 5 {
        errors.push(format!(
            "expected >= 5 upstream pass directives in nginx.conf, found {}",
            directives.len()
        ));
    }

    for (kw, target) in &directives {
        if let Some(unix_rest) = target
            .strip_prefix("http://unix:")
            .or_else(|| target.strip_prefix("grpc://unix:"))
            .or_else(|| target.strip_prefix("unix:"))
        {
            let sock = unix_rest.split(':').next().unwrap_or(unix_rest);
            if !real_uds_sockets.contains(sock) {
                errors.push(format!(
                    "dangling Nginx `{kw} {target}`: UDS socket `{sock}` not bound by Xray or nodectl-share (known: {real_uds_sockets:?})"
                ));
            }
        } else if let Some(host_rest) = target.strip_prefix("http://127.0.0.1:") {
            let port_str = host_rest.split('/').next().unwrap_or(host_rest);
            match port_str.parse::<u16>() {
                Ok(port) if real_loopback_ports.contains(&port) => {}
                Ok(port) => errors.push(format!(
                    "dangling Nginx `{kw} {target}`: loopback port {port} does not match any provisioned companion service (known: {real_loopback_ports:?})"
                )),
                Err(_) => errors.push(format!(
                    "malformed loopback port in Nginx `{kw} {target}`"
                )),
            }
        } else {
            errors.push(format!(
                "unexpected unverified Nginx upstream `{kw} {target}`"
            ));
        }
    }

    // 4. Verify 443 Network Lab camouflage landing page, /downloads/test.bin, and CSP headers.
    let https_ssl = format!("listen {} ssl", cfg.ports.https);
    let https_quic = format!("listen {} quic", cfg.ports.https);
    if !nginx.contains(&https_ssl) || !nginx.contains(&https_quic) {
        errors.push(format!(
            "nginx.conf missing dual SSL + QUIC HTTP/3 listeners on port {}",
            cfg.ports.https
        ));
    }
    if !nginx.contains(
        "location = / { root /var/www/nodectl-services/current; try_files /index.html =404;",
    ) {
        errors.push("nginx.conf missing 443 Network Lab camouflage root location".into());
    }
    let index_html = String::from_utf8_lossy(&files["website/index.html"]);
    if !index_html.contains("Network Lab") {
        errors.push("website/index.html missing Network Lab camouflage content".into());
    }
    if !nginx.contains("location = /downloads/test.bin") {
        errors.push("nginx.conf missing `/downloads/test.bin` camouflage route".into());
    }
    if !nginx.contains("Content-Security-Policy") {
        errors.push("nginx.conf missing Content-Security-Policy header".into());
    }
    if let Some(shared) = shared_console_conf
        && (!shared.contains("Content-Security-Policy") || !shared.contains("/nc/"))
    {
        errors.push("shared_console_conf missing `/nc/` route or Content-Security-Policy".into());
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn dmit_preset_default_materialization_and_setup_wizard_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    assert_eq!(app.default_preset_id(), "dmit");

    let dmit = app.deploy.default_preset().unwrap();
    let wd = dmit.wizard_defaults();
    let materialized = dmit.materialize(&PresetSeed {
        domain: format!("{}.example.com", wd.primary_prefix),
        reality_domain: format!("{}.example.com", wd.reality_prefix),
        ipv4: "203.0.113.10".into(),
        ipv6: "2001:db8::10".into(),
        enable_warp: wd.enable_warp,
        enable_cn_warp: wd.enable_cn_warp,
        enable_web_services: wd.enable_web_services,
        enable_distribution: wd.enable_distribution,
        enable_shared_console: wd.enable_shared_console,
        enable_vless_encryption: wd.enable_vless_encryption,
    });
    assert_eq!(materialized.node.domain, "speedtest.example.com");
    assert_eq!(materialized.node.reality_domain, "files.example.com");
    verify_dmit_preset_invariants(&materialized, true)
        .unwrap_or_else(|errs| panic!("DMIT direct materialization parity failed: {errs:#?}"));

    let init = app
        .deploy
        .initialize_minimal(&SetupInitRequest {
            domain: "example.com".into(),
            ipv4: Some("203.0.113.10".into()),
            ipv6: Some("2001:db8::10".into()),
            execute: false,
            ..Default::default()
        })
        .unwrap();

    assert_eq!(init.preset, "dmit");
    assert_eq!(init.config.node.domain, "speedtest.example.com");
    assert_eq!(init.config.node.reality_domain, "files.example.com");
    verify_dmit_preset_invariants(&init.config, false)
        .unwrap_or_else(|errs| panic!("DMIT setup wizard parity failed: {errs:#?}"));
}

#[test]
fn dmit_full_assembly_referential_integrity_camouflage_and_csp() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

    let dmit = app.deploy.default_preset().unwrap();
    let wd = dmit.wizard_defaults();
    let seed = PresetSeed {
        domain: format!("{}.example.com", wd.primary_prefix),
        reality_domain: format!("{}.example.com", wd.reality_prefix),
        ipv4: "203.0.113.10".into(),
        ipv6: "2001:db8::10".into(),
        enable_warp: wd.enable_warp,
        enable_cn_warp: wd.enable_cn_warp,
        enable_web_services: wd.enable_web_services,
        enable_distribution: wd.enable_distribution,
        enable_shared_console: wd.enable_shared_console,
        // Disable PQ keygen subprocess requirement in pure hostless render test while verifying
        // `wd.enable_vless_encryption == true` directly on wizard_defaults.
        enable_vless_encryption: false,
    };
    assert!(wd.enable_vless_encryption);

    let plan = app
        .deploy
        .initialize_from_preset(None, &seed, true)
        .unwrap();
    let release_id = app.deploy.render_current().unwrap();
    let rel_dir = app.store.release_path(&release_id).unwrap();

    let validated = app.store.load_validated_inputs().unwrap();
    let rendered = nodectl_render::render_files(
        &validated,
        &app.render_contributors,
        nodectl_render::TEMPLATE_VERSION,
    )
    .unwrap();

    // Confirm release store on disk matches in-memory rendered snapshot for key artifacts.
    assert_eq!(
        std::fs::read(rel_dir.join("nginx.conf")).unwrap(),
        rendered["nginx.conf"]
    );
    assert_eq!(
        std::fs::read(rel_dir.join("xray.json")).unwrap(),
        rendered["xray.json"]
    );

    let shared_conf = app.render_shared_nginx_conf(
        &plan.config.node.domain,
        Assembly::default_admin_static_root(),
        &["'sha256-deadbeef'".into()],
    );

    verify_rendered_referential_integrity(&plan.config, &rendered, Some(&shared_conf))
        .unwrap_or_else(|errs| panic!("referential integrity check failed: {errs:#?}"));
}

#[test]
fn negative_control_catches_flipped_dmit_preset_toggles() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    let base = app
        .deploy
        .initialize_minimal(&SetupInitRequest {
            domain: "example.com".into(),
            ipv4: Some("203.0.113.10".into()),
            ipv6: Some("2001:db8::10".into()),
            execute: false,
            ..Default::default()
        })
        .unwrap()
        .config;

    let mut no_web = base.clone();
    no_web.web_services.as_mut().unwrap().enabled = false;
    assert!(
        verify_dmit_preset_invariants(&no_web, false)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("web_services.enabled"))
    );

    let mut no_cn = base.clone();
    no_cn.cn_warp.as_mut().unwrap().enabled = false;
    assert!(
        verify_dmit_preset_invariants(&no_cn, false)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("cn_warp.enabled"))
    );

    let mut no_warp = base.clone();
    no_warp.warp.enabled = false;
    assert!(
        verify_dmit_preset_invariants(&no_warp, false)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("warp.enabled"))
    );

    let mut no_h3 = base.clone();
    no_h3.tls.http3 = false;
    assert!(
        verify_dmit_preset_invariants(&no_h3, false)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("http3"))
    );

    let mut drifted_weights = base;
    drifted_weights.clients.xhttp_weight = 60;
    drifted_weights.clients.ws_weight = 20;
    drifted_weights.clients.reality_weight = 20;
    assert!(
        verify_dmit_preset_invariants(&drifted_weights, false)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("80/15/5"))
    );
}

#[test]
fn negative_control_catches_dangling_uds_socket_port_mismatch_and_missing_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    let seed = PresetSeed {
        domain: "speedtest.example.com".into(),
        reality_domain: "files.example.com".into(),
        ipv4: "203.0.113.10".into(),
        ipv6: "2001:db8::10".into(),
        enable_warp: true,
        enable_cn_warp: true,
        enable_web_services: true,
        enable_distribution: true,
        enable_shared_console: true,
        enable_vless_encryption: false,
    };
    let plan = app
        .deploy
        .initialize_from_preset(None, &seed, true)
        .unwrap();
    let validated = app.store.load_validated_inputs().unwrap();
    let baseline = nodectl_render::render_files(
        &validated,
        &app.render_contributors,
        nodectl_render::TEMPLATE_VERSION,
    )
    .unwrap();

    // 1. Corrupting an Nginx UDS socket path must fail referential integrity against xray.json.
    let mut bad_uds = baseline.clone();
    let mutated_nginx = String::from_utf8_lossy(&bad_uds["nginx.conf"])
        .replace("/tmp/vless-xhttp.socket", "/tmp/vless-typo-unwired.socket");
    bad_uds.insert("nginx.conf".into(), mutated_nginx.into_bytes());
    let uds_errs = verify_rendered_referential_integrity(&plan.config, &bad_uds, None).unwrap_err();
    assert!(
        uds_errs
            .iter()
            .any(|e| e.contains("/tmp/vless-typo-unwired.socket")),
        "expected dangling UDS error, got {uds_errs:?}"
    );

    // 2. Drifting Nginx loopback proxy_pass port away from web/librespeed.toml must fail.
    let mut bad_port = baseline.clone();
    let port_nginx = String::from_utf8_lossy(&bad_port["nginx.conf"])
        .replace("http://127.0.0.1:8989", "http://127.0.0.1:19898");
    bad_port.insert("nginx.conf".into(), port_nginx.into_bytes());
    let port_errs =
        verify_rendered_referential_integrity(&plan.config, &bad_port, None).unwrap_err();
    assert!(
        port_errs.iter().any(|e| e.contains("19898")),
        "expected dangling loopback port error, got {port_errs:?}"
    );

    // 3. Removing `/downloads/test.bin`, CSP, or leaving an unresolved `{{ VAR }}` placeholder must fail.
    let mut stripped_guards = baseline;
    let guardless_nginx = String::from_utf8_lossy(&stripped_guards["nginx.conf"])
        .replace(
            "location = /downloads/test.bin",
            "location = /downloads/removed",
        )
        .replace("Content-Security-Policy", "X-Removed-Header")
        + "\n# {{ UNRESOLVED_MARKER }}\n";
    stripped_guards.insert("nginx.conf".into(), guardless_nginx.into_bytes());
    let guard_errs =
        verify_rendered_referential_integrity(&plan.config, &stripped_guards, None).unwrap_err();
    assert!(guard_errs.iter().any(|e| e.contains("/downloads/test.bin")));
    assert!(
        guard_errs
            .iter()
            .any(|e| e.contains("Content-Security-Policy"))
    );
    assert!(guard_errs.iter().any(|e| e.contains("{{")));
}
