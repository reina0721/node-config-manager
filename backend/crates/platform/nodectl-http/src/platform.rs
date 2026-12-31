use crate::{
    auth::{AdminAuth, with_task_client_ip},
    blocking::BlockingPool,
    extractors::{extract_session_id, verify_origin},
    http_policy::{MAX_API_BODY_BYTES, error_response, security_headers},
    install::compute_html_script_csp_hashes,
    jobs::{JobRunner, PlanCache},
};
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use nodectl_contracts::{
    DomainDescriptorSnapshot, OriginPolicy, PresetDescriptor,
    api_dto::{ApiErrorResponse, ApiFieldError},
    ports::{
        DnsTlsProvisionPort, FleetAuthPort, FleetForwardPort, HostDiagnosticsPort,
        HostProvisionerPort, ManagedUnitsPort, PolicyReconcilerPort, SelfUpdatePort, SetupPort,
        SystemdPort, TrafficMeterPort,
    },
    spi::{HealthContributor, LifecycleContributor, RenderContributor, RuntimeAdapter},
};
use nodectl_kernel::{DomainError, ErrorCode, HostDiagnostics, ShutdownCoordinator};
use nodectl_sys_host::HostMeter;
use nodectl_sys_store::{AuditLog, ReleaseStore};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use utoipa::{
    Modify, OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme},
};
use uuid::Uuid;

/// Static implementation of `ManagedUnitsPort` constructed from enabled `DomainModule`s.
pub struct StaticManagedUnits {
    units: Vec<String>,
}

impl StaticManagedUnits {
    pub fn new(units: impl IntoIterator<Item = String>) -> Self {
        let set: BTreeSet<String> = units.into_iter().collect();
        Self {
            units: set.into_iter().collect(),
        }
    }
}

impl ManagedUnitsPort for StaticManagedUnits {
    fn managed_units(&self) -> Vec<String> {
        self.units.clone()
    }
}

/// Trait implemented by every autonomous domain crate that exposes HTTP endpoints and OpenAPI specs.
///
/// Removing a domain via Cargo features removes BOTH its live Axum routes AND its OpenAPI paths.
pub trait DomainHttpContributor: Send + Sync {
    fn id(&self) -> &'static str;

    /// Mount admin routes relative to `/nc/api` (and `/admin/api`).
    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router;

    /// Optional incoming peer federation routes relative to `/nc/api/peer`.
    fn mount_peer(&self, _http: Arc<HttpRuntime>) -> Option<Router> {
        None
    }

    /// Compile-time derived OpenAPI 3.1 fragment containing ONLY this domain's real `#[utoipa::path]` handlers.
    fn openapi(&self) -> utoipa::openapi::OpenApi;
}

/// Shared Q2 platform runtime injected into all domain routers via `DomainState<D>`.
///
/// Holds zero concrete domain types — communicates across domain boundaries strictly through
/// narrow ports declared in `nodectl-contracts`.
pub struct HttpRuntime {
    pub store: ReleaseStore,
    pub origin_policy: OriginPolicy,
    pub development: bool,
    pub presets: Vec<PresetDescriptor>,
    pub default_preset: String,
    pub render_contributors: Vec<Arc<dyn RenderContributor>>,
    pub lifecycle_contributors: Vec<Arc<dyn LifecycleContributor>>,
    pub health_contributors: Vec<Arc<dyn HealthContributor>>,
    pub runtime_adapters: Vec<Arc<dyn RuntimeAdapter>>,
    pub setup: Option<Arc<dyn SetupPort>>,
    pub systemd: Option<Arc<dyn SystemdPort>>,
    pub provisioner: Option<Arc<dyn HostProvisionerPort>>,
    pub host_diagnostics_port: Option<Arc<dyn HostDiagnosticsPort>>,
    pub self_updater: Option<Arc<dyn SelfUpdatePort>>,
    pub dns_tls: Option<Arc<dyn DnsTlsProvisionPort>>,
    pub fleet_auth: Option<Arc<dyn FleetAuthPort>>,
    pub fleet_forward: Option<Arc<dyn FleetForwardPort>>,
    pub traffic_meter: Option<Arc<dyn TrafficMeterPort>>,
    pub policy_reconciler: Option<Arc<dyn PolicyReconcilerPort>>,
    pub managed_units: Arc<dyn ManagedUnitsPort>,
    pub module_snapshots: Vec<DomainDescriptorSnapshot>,
    pub host_diagnostics: Option<HostDiagnostics>,
    pub openapi_json: Arc<String>,
    pub static_dir: Option<PathBuf>,
    pub static_csp: Option<HeaderValue>,
    pub shutdown: ShutdownCoordinator,
    pub blocking: BlockingPool,
    pub auth: Mutex<AdminAuth>,
    pub meter: Mutex<HostMeter>,
    pub plans: Mutex<PlanCache>,
    pub jobs: Mutex<JobRunner>,
    pub audit: AuditLog,
}

impl HttpRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: ReleaseStore,
        origin_policy: OriginPolicy,
        development: bool,
        presets: Vec<PresetDescriptor>,
        default_preset: String,
        render_contributors: Vec<Arc<dyn RenderContributor>>,
        lifecycle_contributors: Vec<Arc<dyn LifecycleContributor>>,
        health_contributors: Vec<Arc<dyn HealthContributor>>,
        runtime_adapters: Vec<Arc<dyn RuntimeAdapter>>,
        managed_units: Arc<dyn ManagedUnitsPort>,
    ) -> Self {
        let admin_dir = store.state_dir.join("admin");
        let shutdown = ShutdownCoordinator::new();
        let blocking = BlockingPool::new(shutdown.clone());
        let auth = Mutex::new(AdminAuth::load_from_store(&store));
        Self {
            jobs: Mutex::new(JobRunner::load(admin_dir.clone())),
            audit: AuditLog::new(admin_dir),
            store,
            origin_policy,
            development,
            presets,
            default_preset,
            render_contributors,
            lifecycle_contributors,
            health_contributors,
            runtime_adapters,
            setup: None,
            systemd: None,
            provisioner: None,
            host_diagnostics_port: None,
            self_updater: None,
            dns_tls: None,
            fleet_auth: None,
            fleet_forward: None,
            traffic_meter: None,
            policy_reconciler: None,
            managed_units,
            module_snapshots: Vec::new(),
            host_diagnostics: None,
            openapi_json: Arc::new("{}".into()),
            static_dir: None,
            static_csp: None,
            shutdown,
            blocking,
            auth,
            meter: Mutex::new(HostMeter::default()),
            plans: Mutex::new(PlanCache::default()),
        }
    }

    pub fn with_setup(mut self, setup: Option<Arc<dyn SetupPort>>) -> Self {
        self.setup = setup;
        self
    }

    pub fn with_systemd(mut self, systemd: Option<Arc<dyn SystemdPort>>) -> Self {
        self.systemd = systemd;
        self
    }

    pub fn with_provisioner(mut self, provisioner: Option<Arc<dyn HostProvisionerPort>>) -> Self {
        self.provisioner = provisioner;
        self
    }

    pub fn with_host_diagnostics(
        mut self,
        host_diagnostics_port: Option<Arc<dyn HostDiagnosticsPort>>,
    ) -> Self {
        self.host_diagnostics_port = host_diagnostics_port;
        self
    }

    pub fn with_self_updater(mut self, self_updater: Option<Arc<dyn SelfUpdatePort>>) -> Self {
        self.self_updater = self_updater;
        self
    }

    pub fn with_dns_tls(mut self, dns_tls: Option<Arc<dyn DnsTlsProvisionPort>>) -> Self {
        self.dns_tls = dns_tls;
        self
    }

    pub fn with_fleet(
        mut self,
        auth: Option<Arc<dyn FleetAuthPort>>,
        forward: Option<Arc<dyn FleetForwardPort>>,
    ) -> Self {
        self.fleet_auth = auth;
        self.fleet_forward = forward;
        self
    }

    pub fn with_traffic_meter(mut self, meter: Option<Arc<dyn TrafficMeterPort>>) -> Self {
        self.traffic_meter = meter;
        self
    }

    pub fn with_policy_reconciler(
        mut self,
        reconciler: Option<Arc<dyn PolicyReconcilerPort>>,
    ) -> Self {
        self.policy_reconciler = reconciler;
        self
    }

    pub fn with_diagnostics(
        mut self,
        modules: Vec<DomainDescriptorSnapshot>,
        host: Option<HostDiagnostics>,
    ) -> Self {
        self.module_snapshots = modules;
        self.host_diagnostics = host;
        self
    }

    pub fn with_openapi_json(mut self, json: String) -> Self {
        self.openapi_json = Arc::new(json);
        self
    }

    pub fn with_static_dir(mut self, static_dir: Option<PathBuf>) -> Self {
        self.static_csp = static_dir.as_deref().and_then(build_static_csp_header);
        self.static_dir = static_dir;
        self
    }
}

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("__Secure-nodectl_nc"))),
        );
        components.add_security_scheme(
            "csrf",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-CSRF-Token"))),
        );
        components.add_security_scheme(
            "peer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Scoped fleet pairing token for /peer/* routes over HTTPS",
                    ))
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "nodectl Admin API",
        description = "Transactional bare-metal node configuration, proxy access, and fleet control-plane API."
    ),
    servers((url = "/nc/api", description = "Shared HTTPS /nc/ console API")),
    modifiers(&SecurityAddon),
    components(schemas(ApiErrorResponse, ApiFieldError))
)]
struct BaseApiDoc;

/// Deterministic OpenAPI 3.1 composer merging only enabled domain fragments.
pub struct OpenApiComposer;

impl OpenApiComposer {
    pub fn compose(contributors: &[Arc<dyn DomainHttpContributor>]) -> utoipa::openapi::OpenApi {
        let mut doc = BaseApiDoc::openapi();
        let mut ordered: Vec<&Arc<dyn DomainHttpContributor>> = contributors.iter().collect();
        ordered.sort_by_key(|c| c.id());
        for contributor in ordered {
            doc.merge(contributor.openapi());
        }
        doc
    }

    pub fn to_json_pretty(
        contributors: &[Arc<dyn DomainHttpContributor>],
    ) -> Result<String, DomainError> {
        let doc = Self::compose(contributors);
        doc.to_pretty_json().map_err(|e| {
            DomainError::new(ErrorCode::Internal, "serialize composed OpenAPI").with_source(e)
        })
    }
}

fn is_local_only_path(subpath: &str) -> bool {
    let p = subpath.trim_start_matches('/');
    matches!(
        p,
        "login" | "logout" | "session" | "unlock" | "lock" | "health" | "openapi"
    ) || p.starts_with("setup/")
        || p == "sessions"
        || p.starts_with("sessions/")
        || p == "fleet"
        || p.starts_with("fleet/")
        || p.starts_with("peer/")
}

/// Transparently forward requests carrying `X-Nodectl-Peer: <peer_uuid>` to the paired peer's
/// `/nc/api/peer/*` API after verifying local session & CSRF/Origin.
async fn peer_forward_middleware(
    State(http): State<Arc<HttpRuntime>>,
    req: Request,
    next: Next,
) -> Response {
    let peer_header = req
        .headers()
        .get("x-nodectl-peer")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "local")
        .map(str::to_owned);

    let Some(raw_peer) = peer_header else {
        return next.run(req).await;
    };

    let path = req.uri().path().to_owned();
    let subpath = path
        .strip_prefix("/nc/api")
        .or_else(|| path.strip_prefix("/admin/api"))
        .unwrap_or(&path)
        .to_owned();

    if is_local_only_path(&subpath) {
        return next.run(req).await;
    }

    let Ok(peer_id) = Uuid::parse_str(&raw_peer) else {
        return error_response(DomainError::validation("invalid X-Nodectl-Peer UUID"));
    };

    let method = req.method().clone();
    let is_write = !matches!(method, Method::GET | Method::HEAD);
    if is_write && let Err(err) = verify_origin(&http, req.headers()) {
        return error_response(err);
    }
    let Some(sid) = extract_session_id(req.headers(), http.development) else {
        return error_response(DomainError::new(
            ErrorCode::Unauthorized,
            "missing session cookie",
        ));
    };
    let csrf = is_write.then(|| {
        req.headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    });
    {
        let Ok(mut auth) = http.auth.lock() else {
            return error_response(DomainError::new(
                ErrorCode::Internal,
                "authentication state lock poisoned",
            ));
        };
        if let Err(err) = auth.validate_session(&http.store, &sid, csrf.as_deref()) {
            return error_response(err);
        }
    }

    let Some(forwarder) = http.fleet_forward.clone() else {
        return error_response(DomainError::new(
            ErrorCode::DependencyMissing,
            "fleet forwarding is not enabled in this build",
        ));
    };

    let query = req.uri().query().map(str::to_owned);
    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_API_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return error_response(DomainError::new(
                ErrorCode::BadRequest,
                "request body exceeds limit",
            ));
        }
    };
    let method_str = method.as_str().to_owned();
    let res = http
        .blocking
        .run_peer(move || {
            let body_slice = (!body_bytes.is_empty()).then_some(body_bytes.as_ref());
            forwarder.forward_with_query(
                peer_id,
                &method_str,
                &subpath,
                query.as_deref(),
                body_slice,
            )
        })
        .await;

    match res {
        Ok((status_code, payload)) => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut resp = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            security_headers(resp.headers_mut());
            resp
        }
        Err(err) => error_response(err),
    }
}

/// Transport-layer peer identity attached by `server.rs` so proxy headers (`X-Real-IP` /
/// `X-Forwarded-For`) are trusted ONLY from local loopback or Unix-socket reverse proxies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTransport {
    Tcp(SocketAddr),
    Unix,
}

fn is_trusted_loopback(ip: IpAddr) -> bool {
    ip.is_loopback()
        || matches!(
            ip,
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        )
}

fn extract_forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return Some(real_ip);
    }
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
}

fn extract_client_ip(headers: &HeaderMap, peer: Option<PeerTransport>) -> Option<IpAddr> {
    match peer {
        Some(PeerTransport::Unix) => extract_forwarded_ip(headers),
        Some(PeerTransport::Tcp(addr)) if is_trusted_loopback(addr.ip()) => {
            extract_forwarded_ip(headers).or(Some(addr.ip()))
        }
        Some(PeerTransport::Tcp(addr)) => Some(addr.ip()),
        None => None,
    }
}

/// Normalize HTTP/2 `:authority` into a `Host` header when `Host` is absent, and scope
/// the request's client IP into task-local context for per-IP unauthenticated login rate limiting.
async fn normalize_h2_host(mut req: Request, next: Next) -> Response {
    if !req.headers().contains_key(header::HOST)
        && let Some(authority) = req.uri().authority()
        && let Ok(val) = HeaderValue::from_str(authority.as_str())
    {
        req.headers_mut().insert(header::HOST, val);
    }
    let peer = req
        .extensions()
        .get::<PeerTransport>()
        .copied()
        .or_else(|| {
            req.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| PeerTransport::Tcp(*addr))
        });
    let client_ip = extract_client_ip(req.headers(), peer);
    with_task_client_ip(client_ip, next.run(req)).await
}

fn static_content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn build_static_csp_header(root: &Path) -> Option<HeaderValue> {
    let mut files = BTreeMap::new();
    for name in ["200.html", "index.html", "404.html"] {
        let p = root.join(name);
        if let Ok(bytes) = std::fs::read(&p) {
            files.insert(name.to_owned(), bytes);
        }
    }
    let hashes = compute_html_script_csp_hashes(&files).unwrap_or_default();
    let script_src = if hashes.is_empty() {
        "'self'".to_owned()
    } else {
        format!("'self' {}", hashes.join(" "))
    };
    let csp = format!(
        "default-src 'none'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    HeaderValue::from_str(&csp).ok()
}

fn static_security_headers(headers: &mut HeaderMap, csp: Option<&HeaderValue>, is_html: bool) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    if is_html {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(val) = csp {
            headers.insert(header::CONTENT_SECURITY_POLICY, val.clone());
        } else {
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
                ),
            );
        }
    } else {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
}

fn load_static_console_asset(
    root: PathBuf,
    rel: String,
) -> Result<(PathBuf, Vec<u8>), DomainError> {
    let mut target = root.join(&rel);
    if rel.is_empty() || target.is_dir() || !target.is_file() {
        target = root.join("200.html");
        if !target.is_file() {
            target = root.join("index.html");
        }
    }
    let bytes = std::fs::read(&target).map_err(|e| DomainError::io("read static asset", e))?;
    Ok((target, bytes))
}

async fn handle_static_console(State(http): State<Arc<HttpRuntime>>, req: Request) -> Response {
    let Some(root) = http.static_dir.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let rel = req
        .uri()
        .path()
        .strip_prefix("/nc/")
        .or_else(|| req.uri().path().strip_prefix("/nc"))
        .unwrap_or("")
        .trim_start_matches('/')
        .to_owned();
    if !rel.is_empty()
        && !rel
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains('\\'))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let csp = http.static_csp.clone();
    let read_res = http
        .blocking
        .run_static(move || load_static_console_asset(root, rel))
        .await;

    match read_res {
        Ok((path, bytes)) => {
            let ct = static_content_type(&path);
            let is_html = ct.starts_with("text/html");
            let mut resp = ([(header::CONTENT_TYPE, ct)], bytes).into_response();
            static_security_headers(resp.headers_mut(), csp.as_ref(), is_html);
            resp
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Assemble the complete platform Axum router from all enabled `DomainHttpContributor`s.
///
/// Mounts both `/nc/api/*` (primary) and `/admin/api/*` (backward-compatible alias), plus
/// incoming `/nc/api/peer/*` routes and optional pure-static `/nc/` SPA hosting.
pub fn build_platform_router(
    http: Arc<HttpRuntime>,
    contributors: &[Arc<dyn DomainHttpContributor>],
) -> Router {
    let mut api = Router::new();
    let mut peer_api = Router::new();
    let mut has_peer_routes = false;

    for contributor in contributors {
        api = api.merge(contributor.mount_admin(Arc::clone(&http)));
        if let Some(peer_router) = contributor.mount_peer(Arc::clone(&http)) {
            peer_api = peer_api.merge(peer_router);
            has_peer_routes = true;
        }
    }
    if has_peer_routes {
        api = api.nest("/peer", peer_api);
    }

    let api = api
        .layer(middleware::from_fn_with_state(
            Arc::clone(&http),
            peer_forward_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES));

    let static_router = Router::new()
        .route("/nc", get(handle_static_console))
        .route("/nc/", get(handle_static_console))
        .route("/nc/{*path}", get(handle_static_console))
        .with_state(http);

    Router::new()
        .nest("/nc/api", api.clone())
        .nest("/admin/api", api)
        .merge(static_router)
        .layer(middleware::from_fn(normalize_h2_host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_client_ip_ignores_spoofed_headers_from_public_tcp_and_trusts_loopback_or_unix() {
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-real-ip", HeaderValue::from_static("198.51.100.77"));
        spoofed.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.88, 127.0.0.1"),
        );

        // Public bootstrap HTTPS peer cannot spoof X-Real-IP / X-Forwarded-For.
        let public_peer: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&spoofed, Some(PeerTransport::Tcp(public_peer))),
            Some("203.0.113.5".parse().unwrap())
        );

        // Loopback IPv4, IPv6, and IPv4-mapped IPv6 peers trust X-Real-IP from local Nginx.
        for loopback in ["127.0.0.1:41234", "[::1]:41234", "[::ffff:127.0.0.1]:41234"] {
            let addr: SocketAddr = loopback.parse().unwrap();
            assert_eq!(
                extract_client_ip(&spoofed, Some(PeerTransport::Tcp(addr))),
                Some("198.51.100.77".parse().unwrap())
            );
            assert_eq!(
                extract_client_ip(&HeaderMap::new(), Some(PeerTransport::Tcp(addr))),
                Some(addr.ip())
            );
        }

        // Unix Domain Socket reverse proxy trusts X-Real-IP / X-Forwarded-For.
        assert_eq!(
            extract_client_ip(&spoofed, Some(PeerTransport::Unix)),
            Some("198.51.100.77".parse().unwrap())
        );

        // Unknown transport fails closed and ignores forwarded headers.
        assert_eq!(extract_client_ip(&spoofed, None), None);
    }
}
