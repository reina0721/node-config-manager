use nodectl_assemble::Assembly;
use nodectl_contracts::PresetSeed;
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[test]
fn dmit_default_and_generic_preset_both_render_deterministically() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

    // 1. Default DMIT preset initializes fully configured & renders clean snapshot.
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
    assert_eq!(plan.preset, "dmit");
    assert_eq!(plan.config.clients.xhttp_weight, 80);
    assert!(plan.config.shared_console);

    let release_id = app.deploy.render_current().unwrap();
    assert_eq!(release_id.len(), 32);

    // Verify rendered snapshot contains contributions from ALL autonomous domains!
    let rel_dir = app.store.release_path(&release_id).unwrap();
    let nginx = std::fs::read_to_string(rel_dir.join("nginx.conf")).unwrap();
    let xray = std::fs::read_to_string(rel_dir.join("xray.json")).unwrap();
    assert!(nginx.contains("/nodes/"), "dom-share contributed /nodes/");
    assert!(
        nginx.contains(
            "location = / { root /var/www/nodectl-services/current; try_files /index.html =404;"
        ),
        "dom-web-services contributed Network Lab camouflage landing page"
    );
    assert!(
        nginx.contains("proxy_pass http://127.0.0.1:8989;"),
        "dom-web-services contributed /librespeed/ loopback proxy without stripping url_base"
    );
    assert!(
        nginx.contains("server_name speedtest.example.com;"),
        "primary server excludes reality_domain when OpenList files server is active"
    );
    assert!(
        nginx.contains("server_name files.example.com;"),
        "dom-web-services contributed OpenList FILES_SERVER"
    );
    assert!(
        nginx.contains("shared.d/*.conf"),
        "shared console include present"
    );
    assert!(
        xray.contains("cn-warp") && xray.contains("\"dns-cn\"") && xray.contains("\"ForceIP\""),
        "dom-cn-warp contributed cn-warp outbound and tagged DNS routing"
    );
    assert!(rel_dir.join("systemd/usque-cn.service").exists());
    assert!(rel_dir.join("systemd/nodectl-share.service").exists());
    assert!(rel_dir.join("systemd/librespeed.service").exists());
    assert!(rel_dir.join("web/librespeed.toml").exists());
    assert!(rel_dir.join("website/index.html").exists());
    assert!(rel_dir.join("website/speedtest.html").exists());

    // 1b. Verify SetupInitRequest with default DMIT preset turns on full DMIT stack!
    let tmp_setup = tempfile::tempdir().unwrap();
    let app_setup =
        Assembly::build(tmp_setup.path().join("cfg"), tmp_setup.path().join("state")).unwrap();
    use nodectl_contracts::ports::SetupPort;
    let init_res = app_setup
        .deploy
        .initialize_minimal(&nodectl_contracts::api_dto::SetupInitRequest {
            domain: "speedtest-demo.example.com".into(),
            ipv4: Some("203.0.113.20".into()),
            execute: false,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(init_res.preset, "dmit");
    assert_eq!(init_res.config.node.domain, "speedtest-demo.example.com");
    assert_eq!(
        init_res.config.node.reality_domain,
        "files-demo.example.com"
    );
    assert!(init_res.config.warp.enabled);
    assert!(init_res.config.routes_cn());
    assert!(init_res.config.serves_web());
    assert!(init_res.config.distributes());
    assert!(init_res.config.shared_console);
    assert_eq!(init_res.config.ports.http, 80);
    assert_eq!(init_res.config.ports.https, 443);
    assert_eq!(init_res.config.ports.reality, 8443);

    // 2. Generic preset works identically without any DMIT coupling.
    let tmp2 = tempfile::tempdir().unwrap();
    let app2 = Assembly::build(tmp2.path().join("cfg"), tmp2.path().join("state")).unwrap();
    let gplan = app2
        .deploy
        .initialize_from_preset(Some("generic"), &seed, true)
        .unwrap();
    assert_eq!(gplan.preset, "generic");
    assert_eq!(gplan.config.clients.xhttp_weight, 60);
    let grel = app2.deploy.render_current().unwrap();
    assert_eq!(grel.len(), 32);
}

#[tokio::test]
async fn live_admin_http_auth_step_up_presets_and_dual_prefix_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    let seed = PresetSeed {
        domain: "speedtest.example.com".into(),
        reality_domain: "files.example.com".into(),
        ipv4: "203.0.113.10".into(),
        ipv6: String::new(),
        enable_warp: false,
        enable_cn_warp: false,
        enable_web_services: false,
        enable_distribution: true,
        enable_shared_console: true,
        enable_vless_encryption: false,
    };
    app.deploy
        .initialize_from_preset(None, &seed, true)
        .unwrap();
    let admin_token = app.admin_reset_token(false).unwrap().unwrap();

    let (router, _shutdown) = app.admin_router("http://127.0.0.1:3100".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // Helper using raw Tokio TCP HTTP/1.1 to avoid adding extra dev HTTP client deps.
    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    // 1. Login at /nc/api/login
    let login_body = serde_json::to_string(&json!({ "token": admin_token })).unwrap();
    let (status, hdrs, body) = http_req(
        addr,
        "POST",
        "/nc/api/login",
        &[("Origin", "http://127.0.0.1:3100")],
        Some(&login_body),
    )
    .await;
    assert_eq!(status, 200);
    let csrf = body["csrf"].as_str().unwrap().to_owned();
    let cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // 2. Dual-prefix backward compatibility: /admin/api/session works with same session!
    let (st_legacy, _, legacy_body) = http_req(
        addr,
        "GET",
        "/admin/api/session",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_legacy, 200);
    assert_eq!(legacy_body["csrf"], csrf);

    // 3. GET /nc/api/presets returns dmit (default) & generic
    let (st_presets, _, presets_body) =
        http_req(addr, "GET", "/nc/api/presets", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_presets, 200);
    assert_eq!(presets_body["default_preset"], "dmit");

    // 4. Protected field preview requires step-up unlock, returning structured ErrorCode (zero Chinese prose!)
    let (_, _, cfg_resp) =
        http_req(addr, "GET", "/nc/api/config", &[("Cookie", &cookie)], None).await;
    let mut edited = cfg_resp["config"].clone();
    edited["ports"]["reality"] = json!(9444);
    let preview_body = serde_json::to_string(&json!({ "config": edited })).unwrap();
    let (st_blocked, _, err_body) = http_req(
        addr,
        "POST",
        "/nc/api/config/preview",
        &[
            ("Origin", "http://127.0.0.1:3100"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&preview_body),
    )
    .await;
    assert_eq!(st_blocked, 403);
    assert_eq!(err_body["error"], "protected_field");

    // 5. Step-up unlock -> protected mutation succeeds!
    let unlock_body = serde_json::to_string(&json!({ "token": admin_token })).unwrap();
    let (st_unlock, _, unlock_resp) = http_req(
        addr,
        "POST",
        "/nc/api/unlock",
        &[
            ("Origin", "http://127.0.0.1:3100"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&unlock_body),
    )
    .await;
    assert_eq!(st_unlock, 200);
    let unlock_ticket = unlock_resp["unlock"].as_str().unwrap();

    let unlocked_preview =
        serde_json::to_string(&json!({ "config": edited, "unlock": unlock_ticket })).unwrap();
    let (st_ok, _, preview_resp) = http_req(
        addr,
        "POST",
        "/nc/api/config/preview",
        &[
            ("Origin", "http://127.0.0.1:3100"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&unlocked_preview),
    )
    .await;
    assert_eq!(st_ok, 200);
    assert!(!preview_resp["plan"].as_str().unwrap().is_empty());

    // 6. GET /nc/api/openapi returns live 3.1 contract
    let (st_oa, _, oa_body) =
        http_req(addr, "GET", "/nc/api/openapi", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_oa, 200);
    assert!(oa_body["paths"]["/presets"].is_object());
    assert!(oa_body["paths"]["/setup/status"].is_object());
    assert!(oa_body["paths"]["/setup/initialize"].is_object());

    // 7. GET /nc/api/clients/mihomo-weighted returns complete Clash/Mihomo profile
    let (st_mh, _, mh_body) = http_req(
        addr,
        "GET",
        "/nc/api/clients/mihomo-weighted",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_mh, 200);
    assert_eq!(mh_body["data"]["mode"], "rule");
    assert!(mh_body["data"]["proxies"].as_array().unwrap().len() >= 3);

    // 8. GET /nc/api/setup/status reports configured=true and phase=active on initialized node
    let (st_setup, _, setup_body) = http_req(
        addr,
        "GET",
        "/nc/api/setup/status",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_setup, 200);
    assert_eq!(setup_body["configured"], true);
    assert_eq!(setup_body["phase"], "active");
}

#[tokio::test]
async fn day0_claim_redeem_stepwise_setup_and_replay_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

    // Uninitialized node issues a single-use bootstrap claim.
    let claim = app.issue_setup_claim().unwrap();

    let (router, _shutdown) = app.admin_router("auto".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    // 1. Redeem single-use claim via POST /nc/api/setup/claim -> sets HttpOnly cookie & CSRF
    let claim_body = serde_json::to_string(&json!({ "claim": claim })).unwrap();
    let (st_claim, hdrs, claim_resp) = http_req(
        addr,
        "POST",
        "/nc/api/setup/claim",
        &[("Origin", "http://127.0.0.1")],
        Some(&claim_body),
    )
    .await;
    assert_eq!(st_claim, 200);
    let csrf = claim_resp["csrf"].as_str().unwrap().to_owned();
    let cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // 2. Replaying the same claim MUST fail (single-use enforcement)
    let (st_replay, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/setup/claim",
        &[("Origin", "http://127.0.0.1")],
        Some(&claim_body),
    )
    .await;
    assert_eq!(st_replay, 401);

    // 3. GET /nc/api/setup/status reports uninitialized phase & preset wizard_defaults
    let (st_status, _, status_body) = http_req(
        addr,
        "GET",
        "/nc/api/setup/status",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_status, 200);
    assert_eq!(status_body["configured"], false);
    assert_eq!(status_body["phase"], "uninitialized");
    let presets = status_body["presets"].as_array().unwrap();
    let dmit = presets.iter().find(|p| p["id"] == "dmit").unwrap();
    assert_eq!(dmit["wizard_defaults"]["primary_prefix"], "speedtest");
    assert_eq!(dmit["wizard_defaults"]["reality_prefix"], "files");

    // 4. POST /nc/api/setup/initialize in config_only mode runs 5-step pipeline & returns job_id
    let init_body = serde_json::to_string(&json!({
        "preset": "dmit",
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "tls_mode": "config_only",
        "execute": true
    }))
    .unwrap();
    let (st_init, _, init_resp) = http_req(
        addr,
        "POST",
        "/nc/api/setup/initialize",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&init_body),
    )
    .await;
    assert_eq!(st_init, 200);
    let job_id = init_resp["job_id"].as_str().unwrap();
    assert_eq!(
        init_resp["config"]["node"]["domain"],
        "speedtest.example.com"
    );
    assert_eq!(
        init_resp["config"]["node"]["reality_domain"],
        "files.example.com"
    );
    assert!(init_resp["release_id"].as_str().is_some());

    // 5. Inspect job steps via GET /nc/api/jobs/{job_id}
    let (st_job, _, job_resp) = http_req(
        addr,
        "GET",
        &format!("/nc/api/jobs/{job_id}"),
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_job, 200);
    assert_eq!(job_resp["ok"], true);
    let steps = job_resp["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 5);
    assert_eq!(steps[0]["id"], "config");
    assert_eq!(steps[0]["status"], "done");
    assert_eq!(steps[1]["id"], "dependencies");
    assert_eq!(steps[1]["status"], "skipped");
    assert_eq!(steps[3]["id"], "render_verify");
    assert_eq!(steps[3]["status"], "done");

    // 6. Export Mihomo weighted config succeeds immediately after setup
    let (st_mh, _, mh_body) = http_req(
        addr,
        "GET",
        "/nc/api/clients/mihomo-weighted",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_mh, 200);
    assert_eq!(mh_body["data"]["mode"], "rule");
    assert!(mh_body["data"]["proxies"].as_array().unwrap().len() >= 3);

    // 7. Every console domain GET endpoint responds 200 OK (zero 404s across all 6 console domains)
    for path in [
        "/nc/api/overview",
        "/nc/api/config",
        "/nc/api/presets",
        "/nc/api/proxy-access",
        "/nc/api/services",
        "/nc/api/operations",
        "/nc/api/fleet",
        "/nc/api/versions",
        "/nc/api/nodes",
        "/nc/api/network",
        "/nc/api/dns",
        "/nc/api/panel",
        "/nc/api/xray",
        "/nc/api/openapi",
    ] {
        let (st, _, _) = http_req(addr, "GET", path, &[("Cookie", &cookie)], None).await;
        assert_eq!(st, 200, "console endpoint {path} returned {st}");
    }

    // 7b. Self-update routes enforce session auth on GET /versions/check and StepUpWrite on POST /versions/upgrade
    let (st_unauth_check, _, _) = http_req(addr, "GET", "/nc/api/versions/check", &[], None).await;
    assert_eq!(st_unauth_check, 401);
    let (st_no_stepup_upgrade, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/versions/upgrade",
        &[("Cookie", &cookie), ("X-Nodectl-CSRF", &csrf)],
        Some("{}"),
    )
    .await;
    assert_eq!(st_no_stepup_upgrade, 403);

    // 8. POST /nc/api/routing/match works with CSRF
    let match_body = serde_json::to_string(&json!({
        "inbound": "xhttp",
        "domain": "example.com",
        "ip": "",
        "port": 443,
        "network": "tcp"
    }))
    .unwrap();
    let (st_rm, _, rm_body) = http_req(
        addr,
        "POST",
        "/nc/api/routing/match",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&match_body),
    )
    .await;
    assert_eq!(st_rm, 200);
    assert_eq!(rm_body["outbound"], "direct");
}

#[tokio::test]
async fn static_console_serves_spa_csp_with_inline_script_hashes() {
    let tmp = tempfile::tempdir().unwrap();
    let static_dir = tmp.path().join("webui");
    std::fs::create_dir_all(&static_dir).unwrap();
    std::fs::write(
        static_dir.join("200.html"),
        "<!doctype html><html><head><script>window.__NUXT__={};</script></head><body></body></html>",
    )
    .unwrap();

    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    let (router, _shutdown) = app.admin_router("auto".into(), true, Some(static_dir));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /nc/setup HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(body.contains("window.__NUXT__"));
    let csp = head
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with("content-security-policy:")
        })
        .expect("CSP header present");
    assert!(
        csp.contains("script-src 'self' 'sha256-"),
        "unexpected CSP: {csp}"
    );
    assert!(
        csp.contains("style-src 'self' 'unsafe-inline'"),
        "unexpected CSP: {csp}"
    );
}

#[tokio::test]
async fn zero_token_first_run_setup_creates_admin_account_and_password_login() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    let (router, _shutdown) = app.admin_router("same-host".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    // 1. Unauthenticated GET /nc/api/setup/status succeeds on fresh node
    let (st, _, status_body) = http_req(addr, "GET", "/nc/api/setup/status", &[], None).await;
    assert_eq!(st, 200);
    assert_eq!(status_body["configured"], false);

    // 2. Unauthenticated POST /nc/api/setup/initialize with username + password + domain
    let init_body = serde_json::to_string(&json!({
        "admin_username": "admin",
        "admin_password": "MyPassword123!",
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "tls_mode": "config_only",
        "execute": true
    }))
    .unwrap();
    let (st_init, hdrs, init_resp) = http_req(
        addr,
        "POST",
        "/nc/api/setup/initialize",
        &[("Origin", "http://127.0.0.1")],
        Some(&init_body),
    )
    .await;
    assert_eq!(st_init, 200);
    let csrf = init_resp["csrf"].as_str().unwrap().to_owned();
    let cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // 3. Immediately authenticated — GET /nc/api/overview works without logging in again
    let (st_ov, _, _) = http_req(
        addr,
        "GET",
        "/nc/api/overview",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_ov, 200);

    // 4. Re-running /nc/api/setup/initialize MUST fail with 409 Conflict
    let (st_again, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/setup/initialize",
        &[("Origin", "http://127.0.0.1")],
        Some(&init_body),
    )
    .await;
    assert_eq!(st_again, 409);

    // 5. Logout then login with username + password
    let (st_out, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/logout",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some("{}"),
    )
    .await;
    assert_eq!(st_out, 200);

    let bad_login = serde_json::to_string(&json!({
        "username": "admin",
        "password": "WrongPassword!"
    }))
    .unwrap();
    let (st_bad, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/login",
        &[("Origin", "http://127.0.0.1")],
        Some(&bad_login),
    )
    .await;
    assert_eq!(st_bad, 401);

    let good_login = serde_json::to_string(&json!({
        "username": "admin",
        "password": "MyPassword123!"
    }))
    .unwrap();
    let (st_good, hdrs2, login_resp) = http_req(
        addr,
        "POST",
        "/nc/api/login",
        &[("Origin", "http://127.0.0.1")],
        Some(&good_login),
    )
    .await;
    assert_eq!(st_good, 200);
    let csrf2 = login_resp["csrf"].as_str().unwrap();
    let cookie2 = hdrs2
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap();

    // 6. Step-up unlock with password succeeds
    let unlock_body = serde_json::to_string(&json!({ "password": "MyPassword123!" })).unwrap();
    let (st_un, _, un_resp) = http_req(
        addr,
        "POST",
        "/nc/api/unlock",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", cookie2),
            ("X-CSRF-Token", csrf2),
        ],
        Some(&unlock_body),
    )
    .await;
    assert_eq!(st_un, 200);
    assert!(!un_resp["unlock"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn autonomous_domains_end_to_end_fleet_proxy_access_share_backups_and_architecture() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
    let seed = PresetSeed {
        domain: "speedtest.example.com".into(),
        reality_domain: "files.example.com".into(),
        ipv4: "203.0.113.10".into(),
        ipv6: String::new(),
        enable_warp: false,
        enable_cn_warp: false,
        enable_web_services: false,
        enable_distribution: true,
        enable_shared_console: true,
        enable_vless_encryption: false,
    };
    app.deploy
        .initialize_from_preset(None, &seed, true)
        .unwrap();
    let admin_token = app.admin_reset_token(false).unwrap().unwrap();

    let (router, _shutdown) = app.admin_router("same-host".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    async fn req_json(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    // 1. Login & Step-Up unlock
    let (st, hdrs, login) = req_json(
        addr,
        "POST",
        "/nc/api/login",
        &[("Origin", "http://127.0.0.1")],
        Some(&serde_json::to_string(&json!({ "token": admin_token })).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let csrf = login["csrf"].as_str().unwrap().to_owned();
    let cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let (st_u, _, unlock_resp) = req_json(
        addr,
        "POST",
        "/nc/api/unlock",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&serde_json::to_string(&json!({ "token": admin_token })).unwrap()),
    )
    .await;
    assert_eq!(st_u, 200);
    let ticket = unlock_resp["unlock"].as_str().unwrap().to_owned();

    // 2. Microkernel Architecture Diagnostics returns real topological order & all modules
    let (st_arch, _, arch) = req_json(
        addr,
        "GET",
        "/nc/api/system/architecture",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_arch, 200);
    assert_eq!(arch["host_state"], "ready");
    assert!(arch["modules"].as_array().unwrap().len() >= 8);

    // 3. Fleet Grant + Incoming /peer/* Bearer Auth (Read vs Manage scope enforcement!)
    let (st_g1, _, grant_read) = req_json(
        addr,
        "POST",
        "/nc/api/fleet/grant",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&serde_json::to_string(&json!({ "name": "observer", "scope": "read" })).unwrap()),
    )
    .await;
    assert_eq!(st_g1, 200);
    let read_tok = grant_read["data"]["token"].as_str().unwrap().to_owned();
    let read_bearer = format!("Bearer {read_tok}");

    let (st_po, _, po) = req_json(
        addr,
        "GET",
        "/nc/api/peer/overview",
        &[("Authorization", &read_bearer)],
        None,
    )
    .await;
    assert_eq!(st_po, 200);
    assert_eq!(po["scope"], "read");

    let (st_denied, _, denied) = req_json(
        addr,
        "POST",
        "/nc/api/peer/operations",
        &[("Authorization", &read_bearer)],
        Some(
            &serde_json::to_string(&json!({ "operation": "status", "confirm": "status" })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st_denied, 403);
    assert_eq!(denied["error"], "peer_denied");

    // 4. Proxy-Access real CRUD -> device registration -> Xray client synthesis!
    let (st_en, _, _) = req_json(
        addr,
        "POST",
        "/nc/api/proxy-access",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &serde_json::to_string(
                &json!({ "action": "enable", "payload": { "ttl_seconds": 3600 } }),
            )
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_en, 200);

    let (st_ca, _, ca) = req_json(
        addr,
        "POST",
        "/nc/api/proxy-access",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &serde_json::to_string(&json!({
                "action": "create_account",
                "payload": { "username": "alice", "password": "strong-password", "device_limit": 2 }
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_ca, 200);
    let acct_id = ca["data"]["id"].as_str().unwrap().to_owned();

    let (st_rd, _, rd) = req_json(
        addr,
        "POST",
        "/nc/api/proxy-access",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &serde_json::to_string(&json!({
                "action": "register_device",
                "payload": { "account_id": acct_id, "label": "MacBook" }
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_rd, 200);
    let dev_id = rd["data"]["id"].as_str().unwrap().to_owned();

    let (st_dp, _, dp) = req_json(
        addr,
        "GET",
        &format!("/nc/api/proxy-access/profile/{dev_id}/mihomo"),
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_dp, 200);
    assert!(dp["data"]["content"].as_str().unwrap().contains("proxies:"));

    // 5. Share Admin Step-Up Rotation + Share Portal Router Fail-Closed verification!
    let (st_sr, _, sr) = req_json(
        addr,
        "POST",
        "/nc/api/share/rotate",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
            ("X-Unlock-Ticket", &ticket),
        ],
        Some("{}"),
    )
    .await;
    assert_eq!(st_sr, 200);
    let share_tok = sr["data"]["token"].as_str().unwrap().to_owned();

    let (share_router, _sd) = app.share_router();
    let share_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let share_addr = share_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(share_listener, share_router).await.unwrap();
    });

    let (st_sv, _, sv) = req_json(
        share_addr,
        "POST",
        "/nodes/api/verify",
        &[],
        Some(&serde_json::to_string(&json!({ "token": share_tok })).unwrap()),
    )
    .await;
    assert_eq!(st_sv, 200);
    assert_eq!(sv["ok"], true);

    // Dirty transaction.json causes Share Portal to Fail-Closed (409 interrupted_transaction)!
    std::fs::write(app.store.state_dir.join("transaction.json"), b"{}").unwrap();
    let (st_fc, _, fc) = req_json(
        share_addr,
        "POST",
        "/nodes/api/verify",
        &[],
        Some(&serde_json::to_string(&json!({ "token": share_tok })).unwrap()),
    )
    .await;
    assert_eq!(st_fc, 409);
    assert_eq!(fc["error"], "interrupted_transaction");
    std::fs::remove_file(app.store.state_dir.join("transaction.json")).unwrap();

    // 6. Real BackupStore create + list + transactional apply!
    let (st_bc, _, bc) = req_json(
        addr,
        "POST",
        "/nc/api/backups",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&serde_json::to_string(&json!({ "reason": "pre-upgrade" })).unwrap()),
    )
    .await;
    assert_eq!(st_bc, 200);
    let snap_id = bc["snapshot"]["id"].as_str().unwrap().to_owned();

    let (st_bl, _, bl) =
        req_json(addr, "GET", "/nc/api/backups", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_bl, 200);
    assert!(
        bl["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == snap_id)
    );

    // 7. Diagnostics logs allowlist, read-only probes (AuthedRead), SSE stream, safe actions & bundle (StepUpWrite), and StepUpWrite on POST /operations!
    let (st_dl_bad, _, dl_bad) = req_json(
        addr,
        "GET",
        "/nc/api/diagnostics/logs?source=journal:sshd",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_dl_bad, 400);
    assert_eq!(dl_bad["error"], "validation_failed");

    let (st_dl_ok, _, dl_ok) = req_json(
        addr,
        "GET",
        "/nc/api/diagnostics/logs?source=file:nginx-error&lines=20",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_dl_ok, 200);
    assert_eq!(dl_ok["source"], "file:nginx-error");

    // Read-only probe works with AuthedRead ONLY (no X-Unlock-Ticket required).
    let (st_dp_ok, _, dp_ok) = req_json(
        addr,
        "POST",
        "/nc/api/diagnostics/probe",
        &[("Cookie", &cookie)],
        Some(r#"{"probe":"host_info"}"#),
    )
    .await;
    assert_eq!(st_dp_ok, 200);
    assert_eq!(dp_ok["probe"], "host_info");

    let (st_dr_ok, _, dr_ok) = req_json(
        addr,
        "POST",
        "/nc/api/diagnostics/run",
        &[("Cookie", &cookie)],
        Some(r#"{"probe":"host_info"}"#),
    )
    .await;
    assert_eq!(st_dr_ok, 200);
    assert_eq!(dr_ok["probe"], "host_info");
    assert_eq!(dr_ok["results"].as_array().unwrap().len(), 1);

    // SSE log stream emits X-Accel-Buffering: no and text/event-stream.
    let (st_sse, sse_hdrs, _) = req_json(
        addr,
        "GET",
        "/nc/api/diagnostics/logs/stream?source=file:nginx-error&lines=10&once=true",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_sse, 200);
    assert!(
        sse_hdrs
            .iter()
            .any(|(k, v)| k == "x-accel-buffering" && v == "no"),
        "SSE stream must disable nginx proxy buffering"
    );
    assert!(
        sse_hdrs
            .iter()
            .any(|(k, v)| k == "content-type" && v.contains("text/event-stream"))
    );

    // Safe admin actions & bundle require StepUpWrite (rejected without unlock ticket, allowed with ticket).
    let (st_act_ok, _, act_ok) = req_json(
        addr,
        "POST",
        "/nc/api/diagnostics/actions",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
            ("X-Unlock-Ticket", &ticket),
        ],
        Some(r#"{"action":"inspect_warp_routing"}"#),
    )
    .await;
    assert_eq!(st_act_ok, 200);
    assert_eq!(act_ok["action"], "inspect_warp_routing");

    let (st_bun_ok, _, bun_ok) = req_json(
        addr,
        "GET",
        "/nc/api/diagnostics/bundle",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
            ("X-Unlock-Ticket", &ticket),
        ],
        None,
    )
    .await;
    assert_eq!(st_bun_ok, 200);
    assert!(bun_ok["doctor_summary"].is_object());

    // GET /versions/last-result works with AuthedRead.
    let (st_lr, _, lr) = req_json(
        addr,
        "GET",
        "/nc/api/versions/last-result",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_lr, 200);
    assert_eq!(lr["has_result"], false);
}

#[tokio::test]
async fn config_preset_defaults_enforces_step_up_and_preserves_host_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();

    // Initialize with minimal/disabled optional features to verify preset-defaults restores full DMIT stack.
    let seed = PresetSeed {
        domain: "speedtest.example.com".into(),
        reality_domain: "files.example.com".into(),
        ipv4: "203.0.113.10".into(),
        ipv6: "2001:db8::10".into(),
        enable_warp: false,
        enable_cn_warp: false,
        enable_web_services: false,
        enable_distribution: false,
        enable_shared_console: true,
        enable_vless_encryption: false,
    };
    app.deploy
        .initialize_from_preset(Some("generic"), &seed, true)
        .unwrap();

    // Direct domain check against real DmitPreset: verifies full DMIT defaults & host identity preservation.
    let (mut current_cfg, secrets) = app.store.load_raw_inputs().unwrap();
    current_cfg.node.aliases = vec!["alias.example.com".into()];
    let orig_xhttp_path = current_cfg.transport.xhttp.path.clone();
    let orig_ws_path = current_cfg.transport.ws.path.clone();
    let orig_reality_path = current_cfg.transport.reality.path.clone();
    let orig_domain_cert = current_cfg.tls.domain_cert_dir.clone();
    let validated =
        nodectl_contracts::ValidatedConfig::try_new(current_cfg.clone(), secrets).unwrap();
    app.store.save_inputs(&validated).unwrap();

    let merged = app
        .deploy
        .merge_preset_defaults(&current_cfg, "dmit")
        .unwrap();
    assert_eq!(merged.node.domain, "speedtest.example.com");
    assert_eq!(merged.node.reality_domain, "files.example.com");
    assert_eq!(merged.node.aliases, vec!["alias.example.com"]);
    assert_eq!(merged.transport.xhttp.path, orig_xhttp_path);
    assert_eq!(merged.transport.ws.path, orig_ws_path);
    assert_eq!(merged.transport.reality.path, orig_reality_path);
    assert_eq!(merged.tls.domain_cert_dir, orig_domain_cert);
    assert_eq!(merged.clients.xhttp_weight, 80);
    assert_eq!(merged.clients.ws_weight, 15);
    assert_eq!(merged.clients.reality_weight, 5);
    assert_eq!(merged.clients.fingerprint_weights.get("chrome"), Some(&5));
    assert_eq!(merged.clients.fingerprint_weights.get("firefox"), Some(&3));
    assert_eq!(merged.clients.fingerprint_weights.get("ios"), Some(&2));
    assert_eq!(merged.clients.fingerprint_weights.get("qq"), Some(&1));
    assert!(merged.warp.enabled);
    assert!(merged.routes_cn());
    assert!(merged.serves_web());
    assert!(merged.distributes());
    assert!(merged.encrypted());

    let admin_token = app.admin_reset_token(false).unwrap().unwrap();
    let (router, _shutdown) = app.admin_router("same-host".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    async fn req_json(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    // 1. Login
    let (st, hdrs, login) = req_json(
        addr,
        "POST",
        "/nc/api/login",
        &[("Origin", "http://127.0.0.1")],
        Some(&serde_json::to_string(&json!({ "token": admin_token })).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let csrf = login["csrf"].as_str().unwrap().to_owned();
    let cookie = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // 2. Without Step-Up unlock, POST /nc/api/config/preset-defaults MUST fail with 403 step_up_required
    let (st_no_stepup, _, err_body) = req_json(
        addr,
        "POST",
        "/nc/api/config/preset-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(r#"{"preset":"dmit","apply":false}"#),
    )
    .await;
    assert_eq!(st_no_stepup, 403);
    assert_eq!(err_body["error"], "step_up_required");

    // 3. Step-Up unlock -> preview returns valid staged plan & non-empty diff
    let (st_u, _, unlock_resp) = req_json(
        addr,
        "POST",
        "/nc/api/unlock",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&serde_json::to_string(&json!({ "token": admin_token })).unwrap()),
    )
    .await;
    assert_eq!(st_u, 200);
    let ticket = unlock_resp["unlock"].as_str().unwrap().to_owned();

    let (st_ok, _, preview_resp) = req_json(
        addr,
        "POST",
        "/nc/api/config/preset-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
            ("X-Unlock-Ticket", &ticket),
        ],
        Some(r#"{"preset":"dmit","apply":false}"#),
    )
    .await;
    assert_eq!(st_ok, 200);
    assert_eq!(preview_resp["preset"], "dmit");
    assert!(!preview_resp["plan"].as_str().unwrap().is_empty());
    assert!(!preview_resp["diff"].as_str().unwrap().is_empty());
    assert!(preview_resp["changes"].as_array().unwrap().len() >= 5);
    assert!(preview_resp["job"].is_null());

    // 4. apply=true without matching confirm is rejected with 400 validation_failed
    let (st_bad_confirm, _, bad_confirm) = req_json(
        addr,
        "POST",
        "/nc/api/config/preset-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
            ("X-Unlock-Ticket", &ticket),
        ],
        Some(r#"{"preset":"dmit","apply":true,"confirm":"wrong"}"#),
    )
    .await;
    assert_eq!(st_bad_confirm, 400);
    assert_eq!(bad_confirm["error"], "validation_failed");

    // 5. Unknown preset returns 404 not_found
    let (st_unknown, _, unknown_resp) = req_json(
        addr,
        "POST",
        "/nc/api/config/preset-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
            ("X-Unlock-Ticket", &ticket),
        ],
        Some(r#"{"preset":"nonexistent","apply":false}"#),
    )
    .await;
    assert_eq!(st_unknown, 404);
    assert_eq!(unknown_resp["error"], "not_found");
}

#[tokio::test]
async fn wave1_auth_persistence_sliding_sudo_redaction_and_telemetry_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let state_dir = tmp.path().join("state");
    let app = Assembly::build(cfg_dir.clone(), state_dir.clone()).unwrap();
    let seed = PresetSeed {
        domain: "node.example.com".into(),
        reality_domain: "files.example.com".into(),
        ipv4: "203.0.113.42".into(),
        ipv6: "2001:db8::42".into(),
        enable_warp: false,
        enable_cn_warp: false,
        enable_web_services: false,
        enable_distribution: false,
        enable_shared_console: true,
        enable_vless_encryption: true,
    };
    app.deploy
        .initialize_from_preset(Some("dmit"), &seed, true)
        .unwrap();
    app.admin_set_account("operator_one", "StrongPass123!")
        .unwrap();

    let (router, _shutdown) = app.admin_router("same-host".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    // 1. Public GET /nc/api/health succeeds unauthenticated.
    let (st_health, _, health) = http_req(addr, "GET", "/nc/api/health", &[], None).await;
    assert_eq!(st_health, 200);
    assert_eq!(health["ok"], true);
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));

    // 2. Unauthenticated GET /nc/api/setup/status returns 200 OK without leaking host secrets/domain.
    let (st_setup, _, setup) = http_req(addr, "GET", "/nc/api/setup/status", &[], None).await;
    assert_eq!(st_setup, 200);
    assert_eq!(setup["configured"], true);
    assert!(setup["current_domain"].is_null());

    // 3. Login with remember_me=true emits Max-Age=2592000 and real username.
    let (st_login, hdrs_login, login) = http_req(
        addr,
        "POST",
        "/nc/api/login",
        &[
            ("Origin", "http://127.0.0.1"),
            ("User-Agent", "Wave1TestBrowser/1.0"),
        ],
        Some(
            &serde_json::to_string(&json!({
                "username": "operator_one",
                "password": "StrongPass123!",
                "remember_me": true
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_login, 200);
    assert_eq!(login["expires_in"], 2_592_000);
    let set_cookie = hdrs_login
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .clone();
    assert!(set_cookie.contains("Max-Age=2592000"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let csrf = login["csrf"].as_str().unwrap().to_owned();

    // 4. GET /nc/api/session reports real username, remember_me, sudo_mode, sudo_ttl_secs.
    let (st_sess, _, sess) =
        http_req(addr, "GET", "/nc/api/session", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_sess, 200);
    assert_eq!(sess["username"], "operator_one");
    assert_eq!(sess["remember_me"], true);
    assert_eq!(sess["sudo_mode"], "sensitive");
    assert_eq!(sess["sudo_ttl_secs"], 1800);
    assert_eq!(sess["unlocked"], false);

    // 5. GET /nc/api/versions/last-result returns 200 OK with explicit result: null.
    let (st_lr, _, lr) = http_req(
        addr,
        "GET",
        "/nc/api/versions/last-result",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_lr, 200);
    assert_eq!(lr["has_result"], false);
    assert!(lr.as_object().unwrap().contains_key("result"));
    assert!(lr["result"].is_null());

    // 6. GET /nc/api/xray redacts sensitive fields when locked.
    let (st_xray_locked, _, xray_locked) =
        http_req(addr, "GET", "/nc/api/xray", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_xray_locked, 200);
    assert_eq!(xray_locked["redacted"], true);
    let xray_locked_str = serde_json::to_string(&xray_locked["configuration"]).unwrap();
    assert!(xray_locked_str.contains("***REDACTED***"));

    // 7. POST /nc/api/unlock enables server-bound sudo; GET /nc/api/xray is now unredacted.
    let (st_unlock, _, unlock) = http_req(
        addr,
        "POST",
        "/nc/api/unlock",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(r#"{"password":"StrongPass123!"}"#),
    )
    .await;
    assert_eq!(st_unlock, 200);
    assert_eq!(unlock["expires_in"], 1800);

    let (st_xray_open, _, xray_open) =
        http_req(addr, "GET", "/nc/api/xray", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_xray_open, 200);
    assert_eq!(xray_open["redacted"], false);

    // 8. Simulate server restart on the SAME state_dir: session AND sudo MUST survive!
    let restarted_app = Assembly::build(cfg_dir, state_dir).unwrap();
    let (restarted_router, _restarted_shutdown) =
        restarted_app.admin_router("same-host".into(), true, None);
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener2, restarted_router).await.unwrap();
    });

    let (st_sess2, _, sess2) = http_req(
        addr2,
        "GET",
        "/nc/api/session",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_sess2, 200);
    assert_eq!(sess2["unlocked"], true);
    assert_eq!(sess2["username"], "operator_one");

    // Step-Up write works WITHOUT X-Unlock-Ticket after restart via server-bound sudo_until!
    let (st_pol, _, pol) = http_req(
        addr2,
        "POST",
        "/nc/api/panel/auth-policy",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(r#"{"sudo_mode":"sensitive","sudo_ttl_secs":3600}"#),
    )
    .await;
    assert_eq!(st_pol, 200);
    assert_eq!(pol["sudo_ttl_secs"], 3600);

    // 9. GET /nc/api/sessions & GET /nc/api/overview/telemetry & GET /nc/api/panel
    let (st_list, _, list) = http_req(
        addr2,
        "GET",
        "/nc/api/sessions",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_list, 200);
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(list["sessions"][0]["current"], true);

    let (st_tel, _, tel) = http_req(
        addr2,
        "GET",
        "/nc/api/overview/telemetry",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_tel, 200);
    assert_eq!(tel["interval_secs"], 5);
    assert!(!tel["samples"].as_array().unwrap().is_empty());

    let (st_panel, _, panel) =
        http_req(addr2, "GET", "/nc/api/panel", &[("Cookie", &cookie)], None).await;
    assert_eq!(st_panel, 200);
    assert_eq!(panel["username"], "operator_one");
    assert_eq!(panel["active_sessions"], 1);
    assert_eq!(panel["auth_policy"]["sudo_ttl_secs"], 3600);

    // 10. POST /nc/api/lock immediately clears sudo.
    let (st_lock, _, _) = http_req(
        addr2,
        "POST",
        "/nc/api/lock",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        None,
    )
    .await;
    assert_eq!(st_lock, 200);
    let (st_sess3, _, sess3) = http_req(
        addr2,
        "GET",
        "/nc/api/session",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_sess3, 200);
    assert_eq!(sess3["unlocked"], false);
}

#[tokio::test]
async fn wave2_catalogue_hosts_seed_share_links_and_commit_e2e() {
    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Vec<(String, String)>, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let hdrs = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let json_val: Value = serde_json::from_str(body_str.trim()).unwrap_or(json!({}));
        (status, hdrs, json_val)
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let state_dir = tmp.path().join("state");
    let app = Assembly::build(cfg_dir, state_dir).unwrap();

    // Initialize node with default DMIT preset and render baseline release
    let seed = PresetSeed {
        domain: "speedtest.example.com".into(),
        reality_domain: "files.example.com".into(),
        ipv4: "203.0.113.10".into(),
        ipv6: String::new(),
        enable_warp: false,
        enable_cn_warp: false,
        enable_web_services: false,
        enable_distribution: true,
        enable_shared_console: false,
        enable_vless_encryption: false,
    };
    app.deploy
        .initialize_from_preset(None, &seed, true)
        .unwrap();
    let initial_rel = app.deploy.render_current().unwrap();
    app.store
        .set_pointer("current", Some(&initial_rel))
        .unwrap();

    // Set up admin account + start router
    app.admin_set_account("operator_w2", "StrongPass123!")
        .unwrap();
    let (router, _shutdown) = app.admin_router("same-host".into(), true, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // Login
    let (st_login, headers_login, login_body) = http_req(
        addr,
        "POST",
        "/nc/api/login",
        &[("Origin", "http://127.0.0.1")],
        Some(r#"{"username":"operator_w2","password":"StrongPass123!"}"#),
    )
    .await;
    assert_eq!(st_login, 200);
    let csrf = login_body["csrf"].as_str().unwrap().to_owned();
    let cookie = headers_login
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .unwrap();

    // 1. GET /catalogue/overview (unified v7 model: defaults materialized as ordinary equal rows)
    let (st_ov, _, ov) = http_req(
        addr,
        "GET",
        "/nc/api/catalogue/overview",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_ov, 200);
    assert_eq!(ov["using_implicit_hosts"], false);
    assert_eq!(ov["builtin_inbounds"].as_array().unwrap().len(), 0);
    assert_eq!(ov["implicit_hosts"].as_array().unwrap().len(), 0);
    assert_eq!(ov["builtin_outbounds"].as_array().unwrap().len(), 4);
    assert_eq!(ov["catalogue"]["inbounds"].as_object().unwrap().len(), 3);
    assert_eq!(ov["catalogue"]["hosts"].as_object().unwrap().len(), 6);
    for key in ["inbounds", "hosts", "groups", "upstreams", "rules"] {
        assert!(
            ov["catalogue"][key].is_object(),
            "catalogue.{key} must always serialize as a JSON object even when empty"
        );
    }
    let rev1 = ov["revision"].as_str().unwrap().to_owned();

    // 2. GET /catalogue/capabilities
    let (st_cap, _, cap) = http_req(
        addr,
        "GET",
        "/nc/api/catalogue/capabilities",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_cap, 200);
    assert!(!cap["combinations"].as_array().unwrap().is_empty());
    let real_fps: Vec<&str> = cap["reality_fingerprints"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(!real_fps.contains(&"qq"));
    assert!(!real_fps.contains(&"360"));
    assert_eq!(cap["uri_schemes"].as_array().unwrap().len(), 5);

    // 3. POST /catalogue/hosts/seed-defaults (already materialized on setup; overwrite=true resets & commits)
    let (st_seed_prev, _, seed_prev) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/hosts/seed-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "base_revision": rev1, "overwrite": false, "commit": false }).to_string()),
    )
    .await;
    assert_eq!(st_seed_prev, 200);
    assert_eq!(seed_prev["already_seeded"], true);
    assert!(seed_prev["job"].is_null());

    let (st_seed, _, seed_res) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/hosts/seed-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "base_revision": rev1, "overwrite": true, "commit": true }).to_string()),
    )
    .await;
    assert_eq!(st_seed, 200);
    let seed_job = seed_res["job"].as_str().unwrap().to_owned();
    for _ in 0..50 {
        let (st_j, _, j) = http_req(
            addr,
            "GET",
            &format!("/nc/api/jobs/{seed_job}"),
            &[("Cookie", &cookie)],
            None,
        )
        .await;
        assert_eq!(st_j, 200);
        if j["status"] == "done" {
            break;
        }
        assert_ne!(j["status"], "failed", "seed job failed: {j}");
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    // Second seed-defaults call must be idempotent (already_seeded: true, job: None)
    let (st_seed2, _, seed_res2) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/hosts/seed-defaults",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "overwrite": false, "commit": true }).to_string()),
    )
    .await;
    assert_eq!(st_seed2, 200);
    assert_eq!(seed_res2["already_seeded"], true);
    assert!(seed_res2["job"].is_null());

    // Overview now reports using_implicit_hosts == false and 6 explicit hosts
    let (st_ov2, _, ov2) = http_req(
        addr,
        "GET",
        "/nc/api/catalogue/overview",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_ov2, 200);
    assert_eq!(ov2["using_implicit_hosts"], false);
    assert_eq!(ov2["catalogue"]["hosts"].as_object().unwrap().len(), 6);
    let rev2 = ov2["revision"].as_str().unwrap().to_owned();

    // 4. POST /catalogue/share-links (NodeDefault + ProxyAccess device + revoked 403 + unknown 404)
    let (st_sl, _, sl) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "include_qr": true }).to_string()),
    )
    .await;
    assert_eq!(st_sl, 200);
    assert_eq!(sl["client_label"], "node-default");
    assert_eq!(sl["links"].as_array().unwrap().len(), 6);
    assert!(
        sl["links"][0]["uri"]
            .as_str()
            .unwrap()
            .starts_with("vless://")
    );
    assert!(sl["links"][0]["qr_svg"].as_str().unwrap().contains("<svg"));
    assert!(!sl["bundle_base64"].as_str().unwrap().is_empty());

    // Enroll a ProxyAccess account + device and verify device-scoped share links
    let (st_pa_create, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/proxy-access",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &json!({
                "action": "create_account",
                "payload": {
                    "username": "alice",
                    "password": "alice-pass-123",
                    "device_limit": 2,
                    "auth_mode": "device_claim",
                },
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st_pa_create, 200);
    let acct_id = app
        .proxy_access
        .snapshot()
        .unwrap()
        .accounts
        .into_iter()
        .find(|a| a.username == "alice")
        .unwrap()
        .id;
    let dev_id = app.proxy_access.register_device(acct_id, "iphone").unwrap();
    let (st_sl_dev, _, sl_dev) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "device_id": dev_id, "include_qr": false }).to_string()),
    )
    .await;
    assert_eq!(st_sl_dev, 200);
    assert_eq!(sl_dev["client_label"], "alice/iphone");
    assert_eq!(sl_dev["links"].as_array().unwrap().len(), 6);

    // Revoking device -> 403 Forbidden
    app.proxy_access.revoke_device(dev_id).unwrap();
    let (st_sl_rev, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "device_id": dev_id }).to_string()),
    )
    .await;
    assert_eq!(st_sl_rev, 403);

    // Unknown device -> 404 NotFound
    let (st_sl_404, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "device_id": "99999999-9999-4999-8999-999999999999" }).to_string()),
    )
    .await;
    assert_eq!(st_sl_404, 404);

    // 5. POST /catalogue/commit: dry-run Host edit -> symlink_flip (zero restarts), then real commit, then stale 409
    let new_host = json!({
        "kind": "host",
        "id": null,
        "value": {
            "remark": "cdn-edge",
            "inbound": "xhttp",
            "addresses": ["cdn.example.com"],
            "port": 443,
            "security": "tls",
            "weight": 10,
            "alpn": ["h2"]
        }
    });
    let (st_dry, _, dry) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/commit",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &json!({ "base_revision": rev2, "edits": [new_host.clone()], "dry_run": true })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(st_dry, 200);
    assert_eq!(dry["dry_run"], true);
    assert!(dry["job"].is_null());
    let actions: Vec<&str> = dry["impact_actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        actions.contains(&"symlink_flip"),
        "pure Host edit must use zero-restart symlink_flip, got: {actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|a| a.starts_with("restart:") || a.starts_with("reload:")),
        "pure Host edit must not restart/reload any service, got: {actions:?}"
    );

    // Real commit of the new Host
    let (st_commit, _, commit_res) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/commit",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "base_revision": rev2, "edits": [new_host], "dry_run": false }).to_string()),
    )
    .await;
    assert_eq!(st_commit, 200);
    let commit_job = commit_res["job"].as_str().unwrap().to_owned();
    for _ in 0..50 {
        let (st_j, _, j) = http_req(
            addr,
            "GET",
            &format!("/nc/api/jobs/{commit_job}"),
            &[("Cookie", &cookie)],
            None,
        )
        .await;
        assert_eq!(st_j, 200);
        if j["status"] == "done" {
            break;
        }
        assert_ne!(j["status"], "failed", "commit job failed: {j}");
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    // Stale base_revision returns 409 stale_revision
    let (st_stale, _, stale_body) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/commit",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({
            "base_revision": rev1,
            "edits": [{
                "kind": "group",
                "id": null,
                "value": { "name": "g1", "description": "", "enabled": true, "inbounds": [], "hosts": [] }
            }],
            "dry_run": true
        }).to_string()),
    )
    .await;
    assert_eq!(st_stale, 409);
    assert_eq!(stale_body["error"], "stale_revision");

    // 6. P1-2 & P1-3 E2E regression: add Trojan + WireGuard + custom VLESS inbounds & hosts
    let (_, _, ov3) = http_req(
        addr,
        "GET",
        "/nc/api/catalogue/overview",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    let rev3 = ov3["revision"].as_str().unwrap().to_owned();

    let (st_ib_commit, _, ib_commit_res) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/commit",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &json!({
                "base_revision": rev3,
                "edits": [
                    {
                        "kind": "inbound",
                        "id": null,
                        "value": {
                            "remark": "trojan-custom",
                            "protocol": "trojan",
                            "path": "",
                            "port": 14443,
                            "enabled": true,
                            "transport": "raw",
                            "security": "tls",
                            "listener": "dedicated"
                        }
                    },
                    {
                        "kind": "inbound",
                        "id": null,
                        "value": {
                            "remark": "wg-custom",
                            "protocol": "wireguard",
                            "path": "",
                            "port": 51821,
                            "enabled": true,
                            "transport": "wireguard",
                            "security": "none",
                            "listener": "dedicated"
                        }
                    },
                    {
                        "kind": "inbound",
                        "id": null,
                        "value": {
                            "remark": "vless-custom",
                            "protocol": "vless",
                            "path": "",
                            "port": 14444,
                            "enabled": true,
                            "transport": "raw",
                            "security": "tls",
                            "listener": "dedicated"
                        }
                    }
                ],
                "dry_run": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st_ib_commit, 200, "inbound commit failed: {ib_commit_res}");
    let tr_ib_id = ib_commit_res["resources"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let wg_ib_id = ib_commit_res["resources"][1]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vl_ib_id = ib_commit_res["resources"][2]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ib_job = ib_commit_res["job"].as_str().unwrap().to_owned();
    for _ in 0..50 {
        let (_, _, j) = http_req(
            addr,
            "GET",
            &format!("/nc/api/jobs/{ib_job}"),
            &[("Cookie", &cookie)],
            None,
        )
        .await;
        if j["status"] == "done" {
            break;
        }
        assert_ne!(j["status"], "failed", "ib job failed: {j}");
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    let (_, _, ov4) = http_req(
        addr,
        "GET",
        "/nc/api/catalogue/overview",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    let rev4 = ov4["revision"].as_str().unwrap().to_owned();

    let (st_h_commit, _, h_commit_res) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/commit",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &json!({
                "base_revision": rev4,
                "edits": [
                    {
                        "kind": "host",
                        "id": null,
                        "value": {
                            "remark": "trojan-edge",
                            "inbound": tr_ib_id,
                            "addresses": ["speedtest.example.com"],
                            "port": 14443
                        }
                    },
                    {
                        "kind": "host",
                        "id": null,
                        "value": {
                            "remark": "wg-edge",
                            "inbound": wg_ib_id,
                            "addresses": ["203.0.113.10"],
                            "port": 51821
                        }
                    },
                    {
                        "kind": "host",
                        "id": null,
                        "value": {
                            "remark": "vless-custom-edge",
                            "inbound": vl_ib_id,
                            "addresses": ["speedtest.example.com"],
                            "port": 14444
                        }
                    }
                ],
                "dry_run": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st_h_commit, 200, "host commit failed: {h_commit_res}");
    let tr_host_id = h_commit_res["resources"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let wg_host_id = h_commit_res["resources"][1]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let h_job = h_commit_res["job"].as_str().unwrap().to_owned();
    for _ in 0..50 {
        let (_, _, j) = http_req(
            addr,
            "GET",
            &format!("/nc/api/jobs/{h_job}"),
            &[("Cookie", &cookie)],
            None,
        )
        .await;
        if j["status"] == "done" {
            break;
        }
        assert_ne!(j["status"], "failed", "host job failed: {j}");
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    // P1-3: Unfiltered NodeDefault share-links succeeds even with WireGuard host present (skips WireGuard)
    let (st_unfilt, _, unfilt) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "include_qr": false }).to_string()),
    )
    .await;
    assert_eq!(
        st_unfilt, 200,
        "unfiltered share-links must skip WireGuard: {unfilt}"
    );
    let unfilt_links = unfilt["links"].as_array().unwrap();
    assert!(
        unfilt_links.iter().any(|l| l["scheme"] == "trojan"),
        "NodeDefault should include Trojan"
    );
    assert!(
        unfilt_links.iter().all(|l| l["remark"] != "wg-edge"),
        "WireGuard host must be skipped in unfiltered share-links"
    );

    // P1-3: Explicitly requesting WireGuard host returns 400 validation error
    let (st_wg_explicit, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "host_ids": [wg_host_id], "include_qr": false }).to_string()),
    )
    .await;
    assert_eq!(st_wg_explicit, 400);

    // P1-2: Register a new active device and verify contributor order + device-scoped filtering
    app.proxy_access
        .execute_action("enable", &json!({ "ttl_seconds": 3600 }))
        .unwrap();
    let dev2_id = app.proxy_access.register_device(acct_id, "ipad").unwrap();

    // Verify render_xray injects dev2's transit_uuid into the custom VLESS inbound (contributor order!)
    let validated = app.store.load_validated_inputs().unwrap();
    let xray_val = nodectl_render::render_xray(
        &validated,
        &app.render_contributors,
        nodectl_render::TEMPLATE_VERSION,
    )
    .unwrap();
    let dev2_view = nodectl_contracts::ports::ProxyClientLookupPort::get_client(
        app.proxy_access.as_ref(),
        dev2_id,
    )
    .unwrap()
    .unwrap();
    let custom_vless_tag = format!("managed-{}", vl_ib_id.replace('-', ""));
    let custom_vless_ib = xray_val["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ib| ib["tag"] == custom_vless_tag)
        .expect("custom VLESS inbound must exist in rendered xray");
    let custom_clients = custom_vless_ib["settings"]["clients"].as_array().unwrap();
    assert!(
        custom_clients
            .iter()
            .any(|c| c["id"] == dev2_view.transit_uuid.to_string()),
        "ProxyAccessRenderer must run AFTER CatalogueDomain and inject device transit_uuid into custom VLESS inbound"
    );

    // P1-2: Unfiltered device_id share-links skips Trojan and WireGuard (only VLESS returned)
    let (st_dev2, _, dev2_sl) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(&json!({ "device_id": dev2_id, "include_qr": false }).to_string()),
    )
    .await;
    assert_eq!(st_dev2, 200);
    let dev2_links = dev2_sl["links"].as_array().unwrap();
    assert!(
        dev2_links.iter().all(|l| l["scheme"] == "vless"),
        "device_id share-links must only emit VLESS links, got: {dev2_links:?}"
    );
    assert!(
        dev2_links
            .iter()
            .any(|l| l["remark"] == "vless-custom-edge"),
        "device_id share-links should include custom VLESS host"
    );

    // P1-2: Explicitly requesting Trojan host with device_id returns 400
    let (st_dev2_tr, _, _) = http_req(
        addr,
        "POST",
        "/nc/api/catalogue/share-links",
        &[
            ("Origin", "http://127.0.0.1"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        Some(
            &json!({ "device_id": dev2_id, "host_ids": [tr_host_id], "include_qr": false })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(st_dev2_tr, 400);
}
