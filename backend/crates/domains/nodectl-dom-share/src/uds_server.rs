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
    Config,
    catalogue::{Protocol, adapt_legacy_v1_to_catalogue},
    config::SubDefaultFormat,
    ports::{
        EnrolledClientView, EnrollmentPort, ProxyAuthMode, ProxyClientLookupPort,
        SubscriptionClientView,
    },
};
use nodectl_http::{BlockingPool, error_response};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use nodectl_render::{
    ShareClientIdentity,
    client_export::{
        mihomo_proxies_yaml_for_client, mihomo_weighted_yaml_for_client, singbox_config_doc,
        singbox_config_doc_for_client, xray_profiles_for_client,
    },
    compile_host_share_links, mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles,
    share_uri::{collect_hosts_with_direct_fallback, compile_client_share_links},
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

fn sub_default_format_str(fmt: Option<SubDefaultFormat>) -> Option<&'static str> {
    match fmt {
        Some(SubDefaultFormat::MihomoWeighted) => Some("mihomo-weighted"),
        Some(SubDefaultFormat::Mihomo) => Some("mihomo"),
        Some(SubDefaultFormat::Singbox) => Some("singbox"),
        Some(SubDefaultFormat::Base64) => Some("base64"),
        Some(SubDefaultFormat::Xray) => Some("xray"),
        Some(SubDefaultFormat::Auto) | None => None,
    }
}

fn negotiate_format_from_ua(
    user_agent: Option<&str>,
    default_format: Option<SubDefaultFormat>,
) -> &'static str {
    let ua = user_agent.unwrap_or_default().to_ascii_lowercase();
    if ua.contains("clash")
        || ua.contains("mihomo")
        || ua.contains("flclash")
        || ua.contains("stash")
    {
        "mihomo-weighted"
    } else if ua.contains("sing-box")
        || ua.contains("singbox")
        || ua.contains("sfa")
        || ua.contains("sfi")
        || ua.contains("hiddify")
    {
        "singbox"
    } else {
        match default_format {
            Some(SubDefaultFormat::MihomoWeighted) => "mihomo-weighted",
            Some(SubDefaultFormat::Mihomo) => "mihomo",
            Some(SubDefaultFormat::Singbox) => "singbox",
            Some(SubDefaultFormat::Xray) => "xray",
            Some(SubDefaultFormat::Base64) | Some(SubDefaultFormat::Auto) | None => "base64",
        }
    }
}

fn negotiate_direct_sub_format(
    user_agent: Option<&str>,
    accept: Option<&str>,
    default_format: Option<SubDefaultFormat>,
) -> &'static str {
    let ua = user_agent.unwrap_or_default().to_ascii_lowercase();
    let acc = accept.unwrap_or_default().to_ascii_lowercase();

    if ua.contains("clash")
        || ua.contains("mihomo")
        || ua.contains("stash")
        || ua.contains("flclash")
        || ua.contains("verge")
    {
        return "mihomo-weighted";
    }
    if ua.contains("sing-box")
        || ua.contains("singbox")
        || ua.contains("sfa")
        || ua.contains("sfi")
        || ua.contains("hiddify")
    {
        return "singbox";
    }
    let is_proxy_ua = ua.contains("v2ray")
        || ua.contains("shadowrocket")
        || ua.contains("streisand")
        || ua.contains("nekobox")
        || ua.contains("nekoray")
        || ua.contains("karing")
        || ua.contains("loon")
        || ua.contains("surge")
        || ua.contains("quantumult")
        || ua.contains("curl")
        || ua.contains("wget");
    if !is_proxy_ua && acc.contains("text/html") {
        return "html";
    }
    sub_default_format_str(default_format).unwrap_or("base64")
}

struct DistributionHeaders {
    profile_title: String,
    update_interval: String,
    support_url: Option<String>,
}

fn build_distribution_headers(cfg: &Config, username: &str) -> DistributionHeaders {
    let dist = cfg.distribution.as_ref();
    let raw_title = dist
        .and_then(|d| d.profile_title.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|tpl| {
            tpl.replace("{NODE}", &cfg.node.domain)
                .replace("{USERNAME}", username)
        })
        .unwrap_or_else(|| username.to_owned());
    let profile_title = format!("base64:{}", BASE64_STANDARD.encode(raw_title.as_bytes()));

    let interval_hours = dist
        .and_then(|d| d.update_interval_hours)
        .filter(|&h| h > 0)
        .unwrap_or(12);
    let update_interval = interval_hours.to_string();

    let support_url = dist
        .and_then(|d| d.support_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    DistributionHeaders {
        profile_title,
        update_interval,
        support_url,
    }
}

fn apply_distribution_headers(hdrs: &mut HeaderMap, dist: &DistributionHeaders) {
    if let Ok(val) = HeaderValue::from_str(&dist.update_interval) {
        hdrs.insert(HeaderName::from_static("profile-update-interval"), val);
    }
    if let Ok(val) = HeaderValue::from_str(&dist.profile_title) {
        hdrs.insert(HeaderName::from_static("profile-title"), val);
    }
    if let Some(url) = &dist.support_url
        && let Ok(val) = HeaderValue::from_str(url)
    {
        hdrs.insert(HeaderName::from_static("support-url"), val);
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

fn format_direct_subscription_userinfo(view: &SubscriptionClientView) -> String {
    let total = view.quota_bytes.unwrap_or(0);
    let expire = view.expires_at.unwrap_or(0);
    format!(
        "upload={}; download={}; total={}; expire={}",
        view.used_up_bytes, view.used_down_bytes, total, expire
    )
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "subscription".to_owned()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_bytes_human(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn render_direct_sub_html(
    cfg: &Config,
    client: &SubscriptionClientView,
    sub_id: &str,
    uris: &[String],
) -> String {
    let safe_name = escape_html(&client.name);
    let safe_sub_id = escape_html(sub_id);
    let base_url = cfg.public_subscription_base_url();
    let sub_href_base = if base_url.trim().is_empty() {
        format!("/nodes/sub/{safe_sub_id}")
    } else {
        format!("{}/nodes/sub/{safe_sub_id}", escape_html(&base_url))
    };
    let used_up = format_bytes_human(client.used_up_bytes);
    let used_down = format_bytes_human(client.used_down_bytes);
    let quota_str = match client.quota_bytes {
        Some(q) if q > 0 => format_bytes_human(q),
        _ => "Unlimited".to_owned(),
    };
    let expire_str = match client.expires_at {
        Some(ts) if ts > 0 => format!("Unix {ts}"),
        _ => "Never".to_owned(),
    };
    let links_block = escape_html(&uris.join("\n"));

    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>{safe_name} - Subscription</title>\n\
<style>\n\
body{{font-family:system-ui,-apple-system,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#111;background:#fafafa}}\n\
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:1.25rem;margin-bottom:1rem}}\n\
.links a{{display:inline-block;margin:0 .5rem .5rem 0;padding:.45rem .8rem;border-radius:6px;background:#111;color:#fff;text-decoration:none;font-size:.9rem}}\n\
pre{{background:#f3f4f6;padding:.75rem;border-radius:6px;overflow-x:auto;font-size:.82rem;white-space:pre-wrap;word-break:break-all}}\n\
</style>\n\
</head>\n\
<body>\n\
<div class=\"card\">\n\
<h1>{safe_name}</h1>\n\
<p>Upload: {used_up} &middot; Download: {used_down} &middot; Quota: {quota_str} &middot; Expire: {expire_str}</p>\n\
<div class=\"links\">\n\
<a href=\"{sub_href_base}?format=mihomo-weighted\">Clash / Mihomo (YAML)</a>\n\
<a href=\"{sub_href_base}?format=singbox\">sing-box (JSON)</a>\n\
<a href=\"{sub_href_base}?format=base64\">v2rayN / Shadowrocket (Base64)</a>\n\
<a href=\"{sub_href_base}?format=xray\">Xray (JSON)</a>\n\
</div>\n\
</div>\n\
<div class=\"card\">\n\
<h2>Share URIs ({count})</h2>\n\
<pre>{links_block}</pre>\n\
</div>\n\
</body>\n\
</html>\n",
        count = uris.len()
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
                "formats": ["mihomo-weighted", "mihomo", "singbox", "xray", "base64"],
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
    let explicit_format = if requested_format == "auto" {
        query
            .format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    } else {
        Some(requested_format)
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
            let effective_format = explicit_format.unwrap_or_else(|| {
                let default_fmt = validated
                    .config()
                    .distribution
                    .as_ref()
                    .and_then(|d| d.default_format);
                negotiate_format_from_ua(user_agent.as_deref(), default_fmt).to_owned()
            });
            let mut secrets = validated.secrets().clone();
            let mut identity = ShareClientIdentity::NodeDefault;
            let mut userinfo_header: Option<String> = None;
            let mut device_groups: Vec<uuid::Uuid> = Vec::new();
            let mut username_for_title = validated.config().node.domain.clone();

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
                let cat = adapt_legacy_v1_to_catalogue(validated.config());
                for (ib_id, ib) in &cat.inbounds {
                    if matches!(
                        ib.protocol,
                        Protocol::Vless | Protocol::Xhttp | Protocol::Ws | Protocol::Reality
                    ) {
                        secrets.inbounds.entry(*ib_id).or_default().client_uuid =
                            Some(transit.clone());
                    }
                }
                identity = ShareClientIdentity::Device {
                    device_id: view.device_id.to_string(),
                    label: view.label.clone(),
                    transit_uuid: transit,
                };
                username_for_title = view.label.clone();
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
                "singbox" | "sing-box" => {
                    let doc = singbox_config_doc(validated.config(), &secrets)?;
                    let body = serde_json::to_string_pretty(&doc).map_err(|e| {
                        DomainError::new(ErrorCode::Internal, "encode sing-box JSON").with_source(e)
                    })?;
                    ("application/json; charset=utf-8", body)
                }
                "base64" | "v2ray" | "links" => {
                    let cfg = validated.config();
                    let cat = adapt_legacy_v1_to_catalogue(cfg);
                    let mut uris = Vec::new();
                    let group_filter: Option<(
                        std::collections::BTreeSet<String>,
                        std::collections::BTreeSet<String>,
                    )> = if device_groups.is_empty() {
                        None
                    } else {
                        let mut host_ids = std::collections::BTreeSet::new();
                        let mut inbound_ids = std::collections::BTreeSet::new();
                        for gid in &device_groups {
                            if let Some(g) = cat.groups.get(gid)
                                && g.enabled
                            {
                                for hid in &g.hosts {
                                    host_ids.insert(hid.to_string());
                                }
                                for ib_id in &g.inbounds {
                                    inbound_ids.insert(ib_id.to_string());
                                }
                            }
                        }
                        Some((host_ids, inbound_ids))
                    };
                    for (hid_opt, host) in collect_hosts_with_direct_fallback(cfg) {
                        let Some(target) =
                            nodectl_contracts::catalogue::Catalogue::resolve_inbound_target(
                                cfg,
                                &host.inbound,
                            )
                        else {
                            continue;
                        };
                        if let Some((allowed_hosts, allowed_inbounds)) = &group_filter {
                            let in_hosts = hid_opt
                                .as_ref()
                                .is_some_and(|id| allowed_hosts.contains(id));
                            let in_inbounds = allowed_inbounds.contains(&target.id)
                                || allowed_inbounds.contains(&host.inbound);
                            if !in_hosts && !in_inbounds {
                                continue;
                            }
                        }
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
            let dist_headers = build_distribution_headers(validated.config(), &username_for_title);
            Ok((ct, body, userinfo_header, dist_headers))
        })
        .await;

    match res {
        Ok((ct, body, userinfo_header, dist_headers)) => {
            let mut resp = (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, ct),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response();
            let hdrs = resp.headers_mut();
            if let Some(info) = userinfo_header
                && let Ok(val) = HeaderValue::from_str(&info)
            {
                hdrs.insert(HeaderName::from_static("subscription-userinfo"), val);
            }
            apply_distribution_headers(hdrs, &dist_headers);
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

#[derive(Deserialize, Default)]
struct DirectSubQuery {
    #[serde(default)]
    format: Option<String>,
}

async fn render_direct_sub_response(
    state: Arc<SharePortalState>,
    headers: HeaderMap,
    sub_id: String,
    explicit_format: Option<String>,
) -> Response {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let explicit_clean = explicit_format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let store = state.store.clone();
    let clients = state.clients.clone();
    let sub_id_clean = sub_id.trim().to_owned();

    let res = state
        .blocking
        .run(move || {
            check_clean_release(&store)?;
            let lookup = clients.as_ref().ok_or_else(|| {
                DomainError::new(
                    ErrorCode::DependencyMissing,
                    "proxy-access client lookup is unavailable",
                )
            })?;
            let client = lookup
                .get_client_by_sub_id(&sub_id_clean)?
                .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "subscription not found"))?;
            if client.auth_mode != ProxyAuthMode::Direct {
                return Err(DomainError::new(
                    ErrorCode::Forbidden,
                    "subscription endpoint is only available for direct accounts",
                ));
            }
            if !client.active || !client.enabled {
                return Err(DomainError::new(
                    ErrorCode::Forbidden,
                    "subscription is disabled, expired, or over quota",
                ));
            }
            let validated = store.load_validated_inputs()?;
            let cfg = validated.config();
            let secrets = validated.secrets();
            let effective_format = explicit_clean.unwrap_or_else(|| {
                let default_fmt = cfg.distribution.as_ref().and_then(|d| d.default_format);
                negotiate_direct_sub_format(user_agent.as_deref(), accept.as_deref(), default_fmt)
                    .to_owned()
            });

            let collect_uris = || -> Result<Vec<String>, DomainError> {
                let mut uris: Vec<String> =
                    compile_client_share_links(cfg, secrets, &client, false)?
                        .into_iter()
                        .map(|link| link.uri)
                        .collect();
                for ext in &client.external_links {
                    let trimmed = ext.trim();
                    if !trimmed.is_empty() {
                        uris.push(trimmed.to_owned());
                    }
                }
                Ok(uris)
            };

            let (ct, body, ext_opt): (&'static str, String, Option<&'static str>) =
                match effective_format.as_str() {
                    "base64" | "v2ray" | "links" => {
                        let uris = collect_uris()?;
                        let encoded = BASE64_STANDARD.encode(uris.join("\n").as_bytes());
                        ("text/plain; charset=utf-8", encoded, Some("txt"))
                    }
                    "mihomo" => {
                        let bytes = mihomo_proxies_yaml_for_client(cfg, secrets, &client)?;
                        let body = String::from_utf8(bytes).map_err(|e| {
                            DomainError::new(ErrorCode::Internal, "decode mihomo YAML")
                                .with_source(e)
                        })?;
                        ("application/yaml; charset=utf-8", body, Some("yaml"))
                    }
                    "mihomo-weighted" => {
                        let bytes = mihomo_weighted_yaml_for_client(cfg, secrets, &client, None)?;
                        let body = String::from_utf8(bytes).map_err(|e| {
                            DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML")
                                .with_source(e)
                        })?;
                        ("application/yaml; charset=utf-8", body, Some("yaml"))
                    }
                    "singbox" | "sing-box" => {
                        let doc = singbox_config_doc_for_client(cfg, secrets, &client)?;
                        let body = serde_json::to_string_pretty(&doc).map_err(|e| {
                            DomainError::new(ErrorCode::Internal, "encode sing-box JSON")
                                .with_source(e)
                        })?;
                        ("application/json; charset=utf-8", body, Some("json"))
                    }
                    "xray" => {
                        let doc = xray_profiles_for_client(cfg, secrets, &client)?;
                        let body = serde_json::to_string_pretty(&doc).map_err(|e| {
                            DomainError::new(ErrorCode::Internal, "encode xray JSON").with_source(e)
                        })?;
                        ("application/json; charset=utf-8", body, Some("json"))
                    }
                    "html" => {
                        let uris = collect_uris()?;
                        let html = render_direct_sub_html(cfg, &client, &sub_id_clean, &uris);
                        ("text/html; charset=utf-8", html, None)
                    }
                    other => {
                        return Err(DomainError::validation(format!(
                            "unsupported subscription format `{other}`"
                        )));
                    }
                };

            let userinfo = format_direct_subscription_userinfo(&client);
            let dist_headers = build_distribution_headers(cfg, &client.name);
            let disposition = ext_opt.map(|ext| {
                format!(
                    "attachment; filename=\"{}.{ext}\"",
                    sanitize_filename(&client.name)
                )
            });
            Ok((
                ct,
                body,
                userinfo,
                dist_headers,
                disposition,
                ext_opt.is_none(),
            ))
        })
        .await;

    match res {
        Ok((ct, body, userinfo, dist_headers, disposition, is_html)) => {
            let mut resp = (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, ct),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                body,
            )
                .into_response();
            let hdrs = resp.headers_mut();
            if let Ok(val) = HeaderValue::from_str(&userinfo) {
                hdrs.insert(HeaderName::from_static("subscription-userinfo"), val);
            }
            apply_distribution_headers(hdrs, &dist_headers);
            if let Some(disp) = disposition
                && let Ok(val) = HeaderValue::from_str(&disp)
            {
                hdrs.insert(header::CONTENT_DISPOSITION, val);
            }
            if is_html {
                hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
                hdrs.insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
                hdrs.insert(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
                );
            }
            resp
        }
        Err(err) => error_response(err),
    }
}

async fn handle_direct_sub(
    State(state): State<Arc<SharePortalState>>,
    headers: HeaderMap,
    Path(sub_id): Path<String>,
    Query(query): Query<DirectSubQuery>,
) -> Response {
    render_direct_sub_response(state, headers, sub_id, query.format).await
}

async fn handle_direct_sub_with_format(
    State(state): State<Arc<SharePortalState>>,
    headers: HeaderMap,
    Path((sub_id, format)): Path<(String, String)>,
) -> Response {
    render_direct_sub_response(state, headers, sub_id, Some(format)).await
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
        .route("/nodes/sub/{sub_id}", get(handle_direct_sub))
        .route(
            "/nodes/sub/{sub_id}/{format}",
            get(handle_direct_sub_with_format),
        )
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
        sub_clients: BTreeMap<String, SubscriptionClientView>,
    }

    impl ProxyClientLookupPort for StubClients {
        fn list_active_clients(&self) -> Result<Vec<EnrolledClientView>, DomainError> {
            Ok(self.items.values().filter(|v| v.active).cloned().collect())
        }

        fn get_client(&self, device_id: Uuid) -> Result<Option<EnrolledClientView>, DomainError> {
            Ok(self.items.get(&device_id).cloned())
        }

        fn get_client_by_sub_id(
            &self,
            sub_id: &str,
        ) -> Result<Option<SubscriptionClientView>, DomainError> {
            Ok(self.sub_clients.get(sub_id).cloned())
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
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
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
            clients: Some(Arc::new(StubClients {
                items,
                sub_clients: BTreeMap::new(),
            })),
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

    #[tokio::test]
    async fn direct_sub_id_zero_header_auth_ua_negotiation_headers_and_external_links() {
        use nodectl_contracts::ports::ProxyAuthMode;

        let tmp = tempfile::tempdir().unwrap();
        let (store, _token) = seed_store(&tmp);
        // Revoke global distribution token to prove /nodes/sub/{sub_id} does NOT need it!
        ShareDomain::revoke_token(&store).unwrap();

        let active_uuid = Uuid::new_v4();
        let mut sub_clients = BTreeMap::new();
        sub_clients.insert(
            "secret_sub_alice".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "Alice Team".into(),
                auth_mode: ProxyAuthMode::Direct,
                uuid: active_uuid,
                password: "alice-password".into(),
                flow: Some("xtls-rprx-vision".into()),
                sub_id: "secret_sub_alice".into(),
                enabled: true,
                active: true,
                groups: Vec::new(),
                inbounds: Vec::new(),
                used_up_bytes: 1024,
                used_down_bytes: 2048,
                quota_bytes: Some(10_000_000),
                expires_at: Some(1_950_000_000),
                external_links: vec!["vless://ext-node@example.org:443#ExternalBackup".into()],
            },
        );
        sub_clients.insert(
            "disabled_sub".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "Disabled".into(),
                auth_mode: ProxyAuthMode::Direct,
                uuid: Uuid::new_v4(),
                password: "pw".into(),
                flow: None,
                sub_id: "disabled_sub".into(),
                enabled: false,
                active: true,
                groups: Vec::new(),
                inbounds: Vec::new(),
                used_up_bytes: 0,
                used_down_bytes: 0,
                quota_bytes: None,
                expires_at: None,
                external_links: Vec::new(),
            },
        );
        sub_clients.insert(
            "overquota_sub".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "OverQuota".into(),
                auth_mode: ProxyAuthMode::Direct,
                uuid: Uuid::new_v4(),
                password: "pw".into(),
                flow: None,
                sub_id: "overquota_sub".into(),
                enabled: true,
                active: false,
                groups: Vec::new(),
                inbounds: Vec::new(),
                used_up_bytes: 999,
                used_down_bytes: 999,
                quota_bytes: Some(100),
                expires_at: None,
                external_links: Vec::new(),
            },
        );
        sub_clients.insert(
            "device_claim_sub".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "DeviceClaimUser".into(),
                auth_mode: ProxyAuthMode::DeviceClaim,
                uuid: Uuid::new_v4(),
                password: "pw".into(),
                flow: None,
                sub_id: "device_claim_sub".into(),
                enabled: true,
                active: true,
                groups: Vec::new(),
                inbounds: Vec::new(),
                used_up_bytes: 0,
                used_down_bytes: 0,
                quota_bytes: None,
                expires_at: None,
                external_links: Vec::new(),
            },
        );

        let shutdown = ShutdownCoordinator::new();
        let state = Arc::new(SharePortalState {
            store,
            enrollment: None,
            clients: Some(Arc::new(StubClients {
                items: BTreeMap::new(),
                sub_clients,
            })),
            shutdown: shutdown.clone(),
            blocking: BlockingPool::new(shutdown),
        });
        let router = build_share_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. Unknown sub_id -> 404
        let (st, _, _) = http_get(addr, "/nodes/sub/does_not_exist", &[]).await;
        assert_eq!(st, 404);

        // 2. Disabled, inactive, or DeviceClaim client -> 403
        let (st, _, _) = http_get(addr, "/nodes/sub/disabled_sub", &[]).await;
        assert_eq!(st, 403);
        let (st, _, _) = http_get(addr, "/nodes/sub/overquota_sub", &[]).await;
        assert_eq!(st, 403);
        let (st, _, _) = http_get(addr, "/nodes/sub/device_claim_sub", &[]).await;
        assert_eq!(st, 403);

        let expected_title = format!("base64:{}", BASE64_STANDARD.encode(b"Alice Team"));

        // 3. Clash Verge UA -> mihomo-weighted YAML + standard 3x-ui/Clash headers
        let (st, hdrs, body) = http_get(
            addr,
            "/nodes/sub/secret_sub_alice",
            &[("User-Agent", "Clash-Verge/2.0.1")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/yaml"));
        assert_eq!(
            hdrs.get("subscription-userinfo").map(String::as_str),
            Some("upload=1024; download=2048; total=10000000; expire=1950000000")
        );
        assert_eq!(
            hdrs.get("profile-update-interval").map(String::as_str),
            Some("12")
        );
        assert_eq!(
            hdrs.get("profile-title").map(String::as_str),
            Some(expected_title.as_str())
        );
        assert_eq!(
            hdrs.get("content-disposition").map(String::as_str),
            Some("attachment; filename=\"Alice_Team.yaml\"")
        );
        assert!(body.contains(&active_uuid.to_string()));

        // 4. Hiddify / sing-box UA -> singbox JSON
        let (st, hdrs, body) = http_get(
            addr,
            "/nodes/sub/secret_sub_alice",
            &[("User-Agent", "HiddifyNext/2.1.0")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/json"));
        assert_eq!(
            hdrs.get("content-disposition").map(String::as_str),
            Some("attachment; filename=\"Alice_Team.json\"")
        );
        let sb: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(sb["outbounds"].as_array().unwrap().len() >= 3);

        // 5. Browser Accept: text/html -> HTML preview (no Content-Disposition attachment)
        let (st, hdrs, body) = http_get(
            addr,
            "/nodes/sub/secret_sub_alice",
            &[
                ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
                ("Accept", "text/html,application/xhtml+xml"),
            ],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("text/html"));
        assert!(!hdrs.contains_key("content-disposition"));
        assert_eq!(
            hdrs.get("referrer-policy").map(String::as_str),
            Some("no-referrer")
        );
        assert_eq!(
            hdrs.get("content-security-policy").map(String::as_str),
            Some("default-src 'none'; style-src 'unsafe-inline'")
        );
        assert!(body.contains("Alice Team"));
        assert!(body.contains("ExternalBackup"));

        // 6. Default (v2rayNG / curl) -> base64 including client.external_links
        let (st, hdrs, body) = http_get(
            addr,
            "/nodes/sub/secret_sub_alice",
            &[("User-Agent", "v2rayNG/1.8.23")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("text/plain"));
        assert_eq!(
            hdrs.get("content-disposition").map(String::as_str),
            Some("attachment; filename=\"Alice_Team.txt\"")
        );
        let decoded = String::from_utf8(BASE64_STANDARD.decode(body.trim()).unwrap()).unwrap();
        assert!(decoded.contains(&active_uuid.to_string()));
        assert!(decoded.contains("vless://ext-node@example.org:443#ExternalBackup"));

        // 7. Path suffix /{format} overrides UA
        let (st, hdrs, body) = http_get(
            addr,
            "/nodes/sub/secret_sub_alice/xray",
            &[("User-Agent", "ClashMeta/1.18")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/json"));
        let xray: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(xray["client"], "Alice Team");

        srv.abort();
    }

    #[tokio::test]
    async fn direct_sub_id_renders_standalone_inbounds_with_direct_host_fallback_and_ss2022_user_key()
     {
        use nodectl_contracts::{
            catalogue::{
                Catalogue, Inbound, Listener, Protocol, Security, Transport as CatTransport,
                derive_ss2022_user_key,
            },
            ports::ProxyAuthMode,
        };

        let tmp = tempfile::tempdir().unwrap();
        let (store, _) = seed_store(&tmp);
        let (mut cfg, secrets) = store.load_raw_inputs().unwrap();

        let ib_ss22 = Uuid::new_v4();
        let ib_trojan = Uuid::new_v4();
        let mut cat = Catalogue {
            materialized_builtins: true,
            ..Default::default()
        };
        cat.inbounds.insert(
            ib_ss22,
            Inbound {
                remark: "standalone-ss22".into(),
                protocol: Protocol::Shadowsocks2022,
                path: String::new(),
                port: 10446,
                enabled: true,
                transport: Some(CatTransport::Raw),
                security: Some(Security::None),
                listener: Some(Listener::Dedicated),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: None,
                uds_socket: None,
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        );
        cat.inbounds.insert(
            ib_trojan,
            Inbound {
                remark: "standalone-trojan".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 10445,
                enabled: true,
                transport: Some(CatTransport::Raw),
                security: Some(Security::Tls),
                listener: Some(Listener::Dedicated),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: None,
                uds_socket: None,
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        );
        cfg.management = Some(cat);
        let validated = nodectl_contracts::ValidatedConfig::try_new(cfg, secrets).unwrap();
        store.save_inputs(&validated).unwrap();

        let mut sub_clients = BTreeMap::new();
        sub_clients.insert(
            "scoped_ss22_only".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "ScopedUser".into(),
                auth_mode: ProxyAuthMode::Direct,
                uuid: Uuid::new_v4(),
                password: "user-ss22-pass".into(),
                flow: None,
                sub_id: "scoped_ss22_only".into(),
                enabled: true,
                active: true,
                groups: Vec::new(),
                inbounds: vec![ib_ss22],
                used_up_bytes: 0,
                used_down_bytes: 0,
                quota_bytes: None,
                expires_at: None,
                external_links: Vec::new(),
            },
        );

        let shutdown = ShutdownCoordinator::new();
        let state = Arc::new(SharePortalState {
            store,
            enrollment: None,
            clients: Some(Arc::new(StubClients {
                items: BTreeMap::new(),
                sub_clients,
            })),
            shutdown: shutdown.clone(),
            blocking: BlockingPool::new(shutdown),
        });
        let router = build_share_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let expected_user_key = derive_ss2022_user_key("user-ss22-pass", "2022-blake3-aes-128-gcm");

        // sing-box includes only scoped standalone-ss22 via Direct Host fallback
        let (st, _, body) = http_get(
            addr,
            "/nodes/sub/scoped_ss22_only",
            &[("User-Agent", "sing-box 1.11.0")],
        )
        .await;
        assert_eq!(st, 200);
        let sb: serde_json::Value = serde_json::from_str(&body).unwrap();
        let outbounds = sb["outbounds"].as_array().unwrap();
        let ss_ob = outbounds
            .iter()
            .find(|o| o["type"] == "shadowsocks")
            .expect("must contain standalone SS-2022 outbound");
        assert_eq!(ss_ob["tag"], "standalone-ss22");
        assert!(
            ss_ob["password"]
                .as_str()
                .unwrap()
                .ends_with(&format!(":{expected_user_key}"))
        );
        assert!(
            !outbounds.iter().any(|o| o["type"] == "trojan"),
            "unbound trojan inbound must be excluded"
        );

        // mihomo-weighted YAML also contains standalone-ss22 and derived user key
        let (st, _, body) =
            http_get(addr, "/nodes/sub/scoped_ss22_only/mihomo-weighted", &[]).await;
        assert_eq!(st, 200);
        assert!(body.contains("standalone-ss22"));
        assert!(body.contains(&expected_user_key));
        assert!(!body.contains("standalone-trojan"));

        srv.abort();
    }

    #[tokio::test]
    async fn direct_sub_and_profile_honor_custom_distribution_metadata() {
        use nodectl_contracts::config::{Distribution, SubDefaultFormat};

        let tmp = tempfile::tempdir().unwrap();
        let (store, token) = seed_store(&tmp);
        let (mut cfg, secrets) = store.load_raw_inputs().unwrap();
        cfg.distribution = Some(Distribution {
            enabled: true,
            profile_title: Some("Edge-{NODE} ({USERNAME})".into()),
            update_interval_hours: Some(6),
            default_format: Some(SubDefaultFormat::Xray),
            public_base_url: None,
            support_url: Some("https://support.example.test/help".into()),
        });
        let validated = nodectl_contracts::ValidatedConfig::try_new(cfg, secrets).unwrap();
        store.save_inputs(&validated).unwrap();

        let mut sub_clients = BTreeMap::new();
        sub_clients.insert(
            "custom_meta_sub".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "Bob".into(),
                auth_mode: ProxyAuthMode::Direct,
                uuid: Uuid::new_v4(),
                password: "bob-password".into(),
                flow: None,
                sub_id: "custom_meta_sub".into(),
                enabled: true,
                active: true,
                groups: Vec::new(),
                inbounds: Vec::new(),
                used_up_bytes: 0,
                used_down_bytes: 0,
                quota_bytes: None,
                expires_at: None,
                external_links: Vec::new(),
            },
        );

        let shutdown = ShutdownCoordinator::new();
        let state = Arc::new(SharePortalState {
            store,
            enrollment: None,
            clients: Some(Arc::new(StubClients {
                items: BTreeMap::new(),
                sub_clients,
            })),
            shutdown: shutdown.clone(),
            blocking: BlockingPool::new(shutdown),
        });
        let router = build_share_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let expected_title = format!(
            "base64:{}",
            BASE64_STANDARD.encode(b"Edge-sub.example.test (Bob)")
        );

        // Generic UA without ?format= falls back to configured default_format (xray JSON)
        let (st, hdrs, body) = http_get(
            addr,
            "/nodes/sub/custom_meta_sub",
            &[("User-Agent", "curl/8.5.0")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/json"));
        let xray: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(xray["client"], "Bob");
        assert_eq!(
            hdrs.get("profile-title").map(String::as_str),
            Some(expected_title.as_str())
        );
        assert_eq!(
            hdrs.get("profile-update-interval").map(String::as_str),
            Some("6")
        );
        assert_eq!(
            hdrs.get("support-url").map(String::as_str),
            Some("https://support.example.test/help")
        );

        // /nodes/api/profiles/auto also honors distribution headers and default_format
        let expected_node_title = format!(
            "base64:{}",
            BASE64_STANDARD.encode(b"Edge-sub.example.test (sub.example.test)")
        );
        let (st, hdrs, body) = http_get(
            addr,
            &format!("/nodes/api/profiles/auto?token={token}"),
            &[("User-Agent", "curl/8.5.0")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/json"));
        assert!(body.trim_start().starts_with('{'));
        assert_eq!(
            hdrs.get("profile-title").map(String::as_str),
            Some(expected_node_title.as_str())
        );
        assert_eq!(
            hdrs.get("profile-update-interval").map(String::as_str),
            Some("6")
        );
        assert_eq!(
            hdrs.get("support-url").map(String::as_str),
            Some("https://support.example.test/help")
        );

        srv.abort();
    }

    #[tokio::test]
    async fn sub_supports_singbox_format_direct_host_fallback_and_public_base_url() {
        use nodectl_contracts::{
            catalogue::{
                Inbound, Listener, Protocol, Security, Transport as CatTransport,
                materialize_legacy_v1_into_catalogue,
            },
            config::{Distribution, SubDefaultFormat},
        };

        let tmp = tempfile::tempdir().unwrap();
        let (store, token) = seed_store(&tmp);
        let (mut cfg, secrets) = store.load_raw_inputs().unwrap();
        materialize_legacy_v1_into_catalogue(&mut cfg);
        let standalone_tr_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa99".parse().unwrap();
        cfg.management.as_mut().unwrap().inbounds.insert(
            standalone_tr_id,
            Inbound {
                remark: "standalone-tr-direct".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 10449,
                enabled: true,
                transport: Some(CatTransport::Raw),
                security: Some(Security::Tls),
                listener: Some(Listener::Dedicated),
                xhttp_mode: None,
                flow: None,
                vless_encryption: None,
                fallback_parent: None,
                expires: None,
                tunnel: None,
                tun: None,
                sniffing: None,
                tag: Some("standalone-tr-direct".into()),
                uds_socket: None,
                reality_server_names: None,
                reality_target: None,
                xver: None,
                listen: None,
                sniffing_override: None,
                route_only: None,
                stream_extra: None,
                sniffing_metadata_only: None,
                sniffing_domains_excluded: Vec::new(),
                sniffing_ips_excluded: Vec::new(),
                protocol_settings: None,
                transport_settings: None,
                security_settings: None,
            },
        );
        cfg.distribution = Some(Distribution {
            enabled: true,
            profile_title: None,
            update_interval_hours: None,
            default_format: Some(SubDefaultFormat::Singbox),
            public_base_url: Some("https://cdn-sub.example.test/".into()),
            support_url: None,
        });
        let validated = nodectl_contracts::ValidatedConfig::try_new(cfg, secrets).unwrap();
        store.save_inputs(&validated).unwrap();

        let mut sub_clients = BTreeMap::new();
        sub_clients.insert(
            "pub_base_sub".to_owned(),
            SubscriptionClientView {
                account_id: Uuid::new_v4(),
                name: "Carol".into(),
                auth_mode: ProxyAuthMode::Direct,
                uuid: Uuid::new_v4(),
                password: "carol-password".into(),
                flow: None,
                sub_id: "pub_base_sub".into(),
                enabled: true,
                active: true,
                groups: Vec::new(),
                inbounds: Vec::new(),
                used_up_bytes: 0,
                used_down_bytes: 0,
                quota_bytes: None,
                expires_at: None,
                external_links: Vec::new(),
            },
        );

        let shutdown = ShutdownCoordinator::new();
        let state = Arc::new(SharePortalState {
            store,
            enrollment: None,
            clients: Some(Arc::new(StubClients {
                items: BTreeMap::new(),
                sub_clients,
            })),
            shutdown: shutdown.clone(),
            blocking: BlockingPool::new(shutdown),
        });
        let router = build_share_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. ?format=singbox returns valid sing-box JSON including standalone Trojan Direct Host fallback
        let (st, hdrs, body) = http_get(
            addr,
            &format!("/nodes/sub?token={token}&format=singbox"),
            &[],
        )
        .await;
        assert_eq!(st, 200);
        assert!(hdrs["content-type"].starts_with("application/json"));
        let sb: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            sb["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == "standalone-tr-direct")
        );

        // 2. sing-box UA & SubDefaultFormat::Singbox negotiate singbox on /nodes/sub
        let (st, _, body) = http_get(
            addr,
            &format!("/nodes/sub?token={token}"),
            &[("User-Agent", "sing-box/1.12.0")],
        )
        .await;
        assert_eq!(st, 200);
        let sb_ua: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sb_ua["route"]["final"], "proxy");

        // 3. ?format=base64 on /nodes/sub includes standalone Trojan via Direct Host fallback
        let (st, _, body) = http_get(
            addr,
            &format!("/nodes/sub?token={token}&format=base64"),
            &[],
        )
        .await;
        assert_eq!(st, 200);
        let decoded = String::from_utf8(BASE64_STANDARD.decode(body.trim()).unwrap()).unwrap();
        assert!(decoded.contains("trojan://"));
        assert!(decoded.contains("#standalone-tr-direct"));

        // 4. HTML preview honors Distribution.public_base_url
        let (st, _, body) = http_get(
            addr,
            "/nodes/sub/pub_base_sub",
            &[("User-Agent", "Mozilla/5.0"), ("Accept", "text/html")],
        )
        .await;
        assert_eq!(st, 200);
        assert!(
            body.contains("https://cdn-sub.example.test/nodes/sub/pub_base_sub?format=singbox")
        );

        srv.abort();
    }
}
