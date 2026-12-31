use crate::{
    SHARE_APP_CSS, SHARE_APP_JS, SHARE_CLAIM_HTML, SHARE_CLAIM_JS, SHARE_INDEX_HTML, ShareDomain,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use nodectl_contracts::{
    catalogue::materialize_default_hosts,
    ports::{EnrolledClientView, EnrollmentPort, ProxyClientLookupPort},
};
use nodectl_http::{BlockingPool, error_response};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use nodectl_render::{
    ShareClientIdentity, compile_host_share_links, mihomo_proxies_yaml, mihomo_weighted_yaml,
    render_profiles,
};
use nodectl_sys_store::ReleaseStore;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

pub struct SharePortalState {
    pub store: ReleaseStore,
    pub enrollment: Option<Arc<dyn EnrollmentPort>>,
    pub clients: Option<Arc<dyn ProxyClientLookupPort>>,
    pub shutdown: ShutdownCoordinator,
    pub blocking: BlockingPool,
}

fn portal_asset(bytes: &'static [u8], content_type: &'static str) -> Response {
    let mut resp = ([(header::CONTENT_TYPE, content_type)], bytes).into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

fn extract_share_token(headers: &HeaderMap, query_token: Option<&str>) -> Option<String> {
    if let Some(tok) = headers
        .get("x-share-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok.to_owned());
    }
    if let Some(tok) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok.to_owned());
    }
    query_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn negotiate_format_from_ua(user_agent: Option<&str>) -> &'static str {
    let ua = user_agent.unwrap_or_default().to_ascii_lowercase();
    if ua.contains("clash")
        || ua.contains("mihomo")
        || ua.contains("flclash")
        || ua.contains("stash")
    {
        "mihomo-weighted"
    } else {
        "base64"
    }
}

fn format_subscription_userinfo(view: &EnrolledClientView) -> String {
    let total = view.quota_bytes.unwrap_or(0);
    let expire = view.expires_at.map_or(0i64, |ts| ts as i64);
    format!(
        "upload={}; download={}; total={}; expire={}",
        view.used_up_bytes, view.used_down_bytes, total, expire
    )
}

fn check_clean_release(store: &ReleaseStore) -> Result<(), DomainError> {
    for dirty in ["transaction.json", "deployment.json", "uninstall.json"] {
        if store.state_dir.join(dirty).exists() {
            return Err(DomainError::new(
                ErrorCode::InterruptedTransaction,
                "node distribution paused while recovery is pending",
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct VerifyTokenRequest {
    token: String,
}

async fn handle_verify(
    State(state): State<Arc<SharePortalState>>,
    Json(req): Json<VerifyTokenRequest>,
) -> Response {
    let store = state.store.clone();
    let res = state
        .blocking
        .run(move || {
            check_clean_release(&store)?;
            if !ShareDomain::verify_token(&store, req.token.trim()) {
                return Err(DomainError::new(
                    ErrorCode::Unauthorized,
                    "invalid distribution token",
                ));
            }
            let validated = store.load_validated_inputs()?;
            let c = validated.config();
            Ok(json!({
                "ok": true,
                "domain": c.node.domain,
                "weights": {
                    "xhttp": c.clients.xhttp_weight,
                    "ws": c.clients.ws_weight,
                    "reality": c.clients.reality_weight,
                },
                "formats": ["mihomo-weighted", "mihomo", "xray", "base64"],
            }))
        })
        .await;
    match res {
        Ok(val) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(val),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize, Default)]
struct ProfileQuery {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    device: Option<Uuid>,
    #[serde(default)]
    format: Option<String>,
}

async fn render_subscription_response(
    state: Arc<SharePortalState>,
    headers: HeaderMap,
    requested_format: String,
    query: ProfileQuery,
) -> Response {
    let Some(token) = extract_share_token(&headers, query.token.as_deref()) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing distribution token",
        ));
    };
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let effective_format = if requested_format == "auto" {
        query
            .format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| negotiate_format_from_ua(user_agent.as_deref()).to_owned())
    } else {
        requested_format
    };

    let store = state.store.clone();
    let clients = state.clients.clone();
    let device_id = query.device;

    let res = state
        .blocking
        .run(move || {
            check_clean_release(&store)?;
            if !ShareDomain::verify_token(&store, &token) {
                return Err(DomainError::new(
                    ErrorCode::Unauthorized,
                    "invalid distribution token",
                ));
            }
            let validated = store.load_validated_inputs()?;
            let mut secrets = validated.secrets().clone();
            let mut identity = ShareClientIdentity::NodeDefault;
            let mut userinfo_header: Option<String> = None;
            let mut device_groups: Vec<uuid::Uuid> = Vec::new();

            if let Some(dev_uuid) = device_id {
                let lookup = clients.as_ref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::DependencyMissing,
                        "proxy-access client lookup is unavailable",
                    )
                })?;
                let view = lookup.get_client(dev_uuid)?.ok_or_else(|| {
                    DomainError::new(ErrorCode::Forbidden, "device not found or revoked")
                })?;
                if !view.active {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "device account is disabled, expired, or over quota",
                    ));
                }
                let transit = view.transit_uuid.to_string();
                secrets.xhttp_uuid = transit.clone();
                secrets.ws_uuid = transit.clone();
                secrets.reality_uuid = transit.clone();
                identity = ShareClientIdentity::Device {
                    device_id: view.device_id.to_string(),
                    label: view.label.clone(),
                    transit_uuid: transit,
                };
                userinfo_header = Some(format_subscription_userinfo(&view));
                device_groups = view.groups.clone();
            }

            let (ct, body) = match effective_format.as_str() {
                "xray" => {
                    let profiles = render_profiles(validated.config(), &secrets)?;
                    let body = serde_json::to_string_pretty(&profiles).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "encode xray").with_source(e)
                    })?;
                    ("application/json; charset=utf-8", body)
                }
                "mihomo" => {
                    let bytes = mihomo_proxies_yaml(validated.config(), &secrets)?;
                    let body = String::from_utf8(bytes).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "decode mihomo YAML").with_source(e)
                    })?;
                    ("application/yaml; charset=utf-8", body)
                }
                "mihomo-weighted" => {
                    let bytes = mihomo_weighted_yaml(validated.config(), &secrets, None)?;
                    let body = String::from_utf8(bytes).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML")
                            .with_source(e)
                    })?;
                    ("application/yaml; charset=utf-8", body)
                }
                "base64" | "v2ray" | "links" => {
                    let cfg = validated.config();
                    let mut uris = Vec::new();
                    let managed_hosts: Option<
                        Vec<(uuid::Uuid, nodectl_contracts::catalogue::Host)>,
                    > = cfg
                        .management
                        .as_ref()
                        .filter(|m| !m.hosts.is_empty())
                        .map(|m| {
                            let allowed_host_ids: Option<std::collections::BTreeSet<uuid::Uuid>> =
                                if device_groups.is_empty() {
                                    None
                                } else {
                                    let mut ids = std::collections::BTreeSet::new();
                                    for gid in &device_groups {
                                        if let Some(g) = m.groups.get(gid) {
                                            for hid in &g.hosts {
                                                ids.insert(*hid);
                                            }
                                        }
                                    }
                                    Some(ids)
                                };
                            let mut list: Vec<(uuid::Uuid, nodectl_contracts::catalogue::Host)> = m
                                .hosts
                                .iter()
                                .filter(|(hid, h)| {
                                    h.enabled
                                        && !h.hidden
                                        && allowed_host_ids
                                            .as_ref()
                                            .is_none_or(|allowed| allowed.contains(hid))
                                })
                                .map(|(hid, h)| (*hid, h.clone()))
                                .collect();
                            match m.sub_sort_mode {
                                nodectl_contracts::catalogue::SubSortMode::HostOrder => {
                                    list.sort_by(|(aid, a), (bid, b)| {
                                        a.order.cmp(&b.order).then_with(|| aid.cmp(bid))
                                    });
                                }
                                nodectl_contracts::catalogue::SubSortMode::InboundGrouped => {
                                    list.sort_by(|(aid, a), (bid, b)| {
                                        a.inbound
                                            .cmp(&b.inbound)
                                            .then_with(|| a.order.cmp(&b.order))
                                            .then_with(|| aid.cmp(bid))
                                    });
                                }
                            }
                            list
                        });
                    let hosts_to_export: Vec<nodectl_contracts::catalogue::Host> =
                        match managed_hosts {
                            Some(list) => list.into_iter().map(|(_, h)| h).collect(),
                            None => materialize_default_hosts(cfg)
                                .into_iter()
                                .map(|(_, _, h)| h)
                                .filter(|h| h.enabled && !h.hidden)
                                .collect(),
                        };
                    for host in hosts_to_export {
                        if let Ok(compiled) =
                            compile_host_share_links(cfg, &secrets, &host, &identity, false)
                        {
                            for link in compiled {
                                uris.push(link.uri);
                            }
                        }
                    }
                    let encoded = BASE64_STANDARD.encode(uris.join("\n").as_bytes());
                    ("text/plain; charset=utf-8", encoded)
                }
                other => {
                    return Err(DomainError::validation(format!(
                        "unsupported subscription format `{other}`"
                    )));
                }
            };
            Ok((ct, body, userinfo_header))
        })
        .await;

    match res {
        Ok((ct, body, userinfo_header)) => {
            let mut resp = (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, ct),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response();
            if let Some(info) = userinfo_header
                && let Ok(val) = HeaderValue::from_str(&info)
            {
                resp.headers_mut()
                    .insert(HeaderName::from_static("subscription-userinfo"), val);
            }
            resp
        }
        Err(err) => error_response(err),
    }
}

async fn handle_profile(
    State(state): State<Arc<SharePortalState>>,
    headers: HeaderMap,
    Path(format): Path<String>,
    Query(query): Query<ProfileQuery>,
) -> Response {
    render_subscription_response(state, headers, format, query).await
}

async fn handle_sub(
    State(state): State<Arc<SharePortalState>>,
    headers: HeaderMap,
    Query(query): Query<ProfileQuery>,
) -> Response {
    render_subscription_response(state, headers, "auto".to_owned(), query).await
}

#[derive(Deserialize)]
struct ClaimAuthRequest {
    request: Uuid,
    username: String,
    password: String,
}

async fn handle_claim_auth(
    State(state): State<Arc<SharePortalState>>,
    Json(req): Json<ClaimAuthRequest>,
) -> Response {
    let Some(enroll) = state.enrollment.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "proxy-access enrollment is not enabled",
        ));
    };
    let res = state
        .blocking
        .run(move || enroll.claim_authenticate(req.request, &req.username, &req.password))
        .await;
    match res {
        Ok(val) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(val),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

/// Build the `/nodes/` Axum router served over `/run/nodectl-share/api.sock`.
pub fn build_share_router(state: Arc<SharePortalState>) -> Router {
    Router::new()
        .route(
            "/nodes",
            get(|| async { portal_asset(SHARE_INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/nodes/",
            get(|| async { portal_asset(SHARE_INDEX_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/nodes/app.js",
            get(|| async { portal_asset(SHARE_APP_JS, "application/javascript; charset=utf-8") }),
        )
        .route(
            "/nodes/app.css",
            get(|| async { portal_asset(SHARE_APP_CSS, "text/css; charset=utf-8") }),
        )
        .route(
            "/nodes/claim",
            get(|| async { portal_asset(SHARE_CLAIM_HTML, "text/html; charset=utf-8") }),
        )
        .route(
            "/nodes/claim.js",
            get(|| async { portal_asset(SHARE_CLAIM_JS, "application/javascript; charset=utf-8") }),
        )
        .route("/nodes/sub", get(handle_sub))
        .route("/nodes/api/verify", post(handle_verify))
        .route("/nodes/api/profiles/{format}", get(handle_profile))
        .route("/nodes/claim/authenticate", post(handle_claim_auth))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::config::{
        Clients, Config, Node, Ports, Reality, Runtime, Secrets, Tls, Transport, Warp, Website, Ws,
        Xhttp,
    };
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct StubClients {
        items: BTreeMap<Uuid, EnrolledClientView>,
    }

    impl ProxyClientLookupPort for StubClients {
        fn list_active_clients(&self) -> Result<Vec<EnrolledClientView>, DomainError> {
            Ok(self.items.values().filter(|v| v.active).cloned().collect())
        }

        fn get_client(&self, device_id: Uuid) -> Result<Option<EnrolledClientView>, DomainError> {
            Ok(self.items.get(&device_id).cloned())
        }
    }

    fn seed_store(tmp: &tempfile::TempDir) -> (ReleaseStore, String) {
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        fp.insert("firefox".into(), 3);
        fp.insert("ios".into(), 2);
        fp.insert("qq".into(), 1);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "sub.example.test".into(),
                aliases: Vec::new(),
                reality_domain: "reality.example.test".into(),
                ipv4: "198.51.100.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/site".into(),
                reserved_paths: Vec::new(),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log/nodectl".into(),
            },
            vless: None,
            cn_warp: None,
            web_services: None,
            distribution: None,
            auth_portal: None,
            shared_console: false,
            management: None,
            preset: None,
            policy: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            vless: None,
            upstreams: BTreeMap::new(),
        };
        let validated = nodectl_contracts::ValidatedConfig::try_new(cfg, secrets).unwrap();
        store.save_inputs(&validated).unwrap();
        let token = ShareDomain::rotate_token(&store).unwrap();
        (store, token)
    }

    async fn http_get(
        addr: std::net::SocketAddr,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
    ) -> (u16, BTreeMap<String, String>, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: sub.example.test\r\nConnection: close\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, headers, body.to_owned())
    }

    #[tokio::test]
    async fn query_token_ua_negotiation_device_personalization_and_userinfo_header() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, token) = seed_store(&tmp);

        let active_dev_id = Uuid::new_v4();
        let active_transit = Uuid::new_v4();
        let inactive_dev_id = Uuid::new_v4();
        let mut items = BTreeMap::new();
        items.insert(
            active_dev_id,
            EnrolledClientView {
                device_id: active_dev_id,
                account_id: Uuid::new_v4(),
                username: "alice".into(),
                label: "Alice-Phone".into(),
                transit_uuid: active_transit,
                active: true,
                groups: Vec::new(),
                used_up_bytes: 1234,
                used_down_bytes: 5678,
                quota_bytes: Some(100_000),
                expires_at: Some(1_900_000_000),
            },
        );
        items.insert(
            inactive_dev_id,
            EnrolledClientView {
                device_id: inactive_dev_id,
                account_id: Uuid::new_v4(),
                username: "expired_bob".into(),
                label: "Bob-Laptop".into(),
                transit_uuid: Uuid::new_v4(),
                active: false,
                groups: Vec::new(),
                used_up_bytes: 999,
                used_down_bytes: 999,
                quota_bytes: Some(500),
                expires_at: Some(1),
            },
        );

        let shutdown = ShutdownCoordinator::new();
        let state = Arc::new(SharePortalState {
            store,
            enrollment: None,
            clients: Some(Arc::new(StubClients { items })),
            shutdown: shutdown.clone(),
            blocking: BlockingPool::new(shutdown),
        });
        let router = build_share_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. Missing or wrong ?token= returns 401
        let (st, _, _) = http_get(addr, "/nodes/sub", &[]).await;
        assert_eq!(st, 401);
        let (st, _, _) = http_get(addr, "/nodes/sub?token=wrong", &[]).await;
        assert_eq!(st, 401);

        // 2. Clash/Mihomo UA on /nodes/sub?token=... returns YAML (mihomo-weighted)
        let (st, hdrs, body) = http_get(
            addr,
            &format!("/nodes/sub?token={token}"),
            &[("User-Agent", "ClashMeta/1.18.0")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/yaml"));
        assert!(body.contains("proxies:"));

        // 3. Non-Clash UA on /nodes/sub?token=... returns base64 share links
        let (st, hdrs, body) = http_get(
            addr,
            &format!("/nodes/sub?token={token}"),
            &[("User-Agent", "v2rayNG/1.8.5")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("text/plain"));
        let decoded = String::from_utf8(BASE64_STANDARD.decode(body.trim()).unwrap()).unwrap();
        assert!(decoded.contains("vless://"), "decoded links: {decoded}");

        // 4. ?format=xray overrides UA negotiation
        let (st, hdrs, body) = http_get(
            addr,
            &format!("/nodes/sub?token={token}&format=xray"),
            &[("User-Agent", "ClashMeta/1.18.0")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/json"));
        assert!(body.trim_start().starts_with('{'));

        // 5. ?device=<active> personalizes transit_uuid AND emits Subscription-Userinfo header!
        let (st, hdrs, body) = http_get(
            addr,
            &format!("/nodes/api/profiles/auto?token={token}&device={active_dev_id}"),
            &[("User-Agent", "FlClash/0.8")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(
            body.contains(&active_transit.to_string()),
            "personalized profile must contain device transit_uuid"
        );
        assert_eq!(
            hdrs.get("subscription-userinfo").map(String::as_str),
            Some("upload=1234; download=5678; total=100000; expire=1900000000")
        );

        // 6. ?device=<inactive> is rejected with 403
        let (st, _, _) = http_get(
            addr,
            &format!("/nodes/sub?token={token}&device={inactive_dev_id}"),
            &[("User-Agent", "FlClash/0.8")],
        )
        .await;
        assert_eq!(st, 403);

        srv.abort();
    }
}
