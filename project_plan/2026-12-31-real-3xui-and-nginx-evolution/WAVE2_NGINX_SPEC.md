# Wave 2 Architecture Specification: Nginx Visual Edge Gateway & Deep 3x-ui Fusion (`v0.31.0`)

Target release: `v0.31.0`  
Template version: `TEMPLATE_VERSION = "8"` (with `v1`–`v7` byte-identical snapshot preservation)  
Prerequisite baseline: Wave 1 (`v0.30.0`, including `POST /catalogue/keygen` and immutable `Secrets.master_seed`)

---

## 1. Four-Quadrant Crate Placement

### Decision
Evolve `backend/crates/domains/nodectl-dom-web-services` into the **Nginx Edge Gateway & Companion Web Services** autonomous domain rather than creating a new `nodectl-dom-edge` crate, paired with pure contracts in `nodectl-contracts` (Layer 0) and a deterministic Nginx compiler in `nodectl-render` (Layer 2).

### Layer-by-Layer Placement

| Layer | Crate / Module | Responsibility |
|---|---|---|
| **Layer 0 (Pure Contracts)** | `backend/crates/kernel/nodectl-contracts/src/edge.rs` | `EdgeConfig`, `EdgeSite`, `EdgeLocation`, `EdgeBackend`, `EdgeEdit`, `Effective443Route`, `Effective443RouteMap`, `RouteConflict`, `adapt_legacy_v1_to_edge`, `materialize_legacy_v1_into_edge`, `validate_edge`, `compute_effective_443_routes`. Zero I/O, zero subprocesses, zero HTTP/Axum. |
| **Layer 0 (Pure Contracts)** | `backend/crates/kernel/nodectl-contracts/src/config.rs` | Add `edge: Option<EdgeConfig>` and `xray: Option<XrayRuntimeConfig>` (both `#[serde(default, skip_serializing_if = "Option::is_none")]`) to `Config`; call `edge::validate_edge` and `validate_xray_runtime` inside `validate_with_policy`. |
| **Layer 0 (Pure Contracts)** | `backend/crates/kernel/nodectl-contracts/src/policy.rs` | Allow safe editing of `edge.*` and `xray.*` in `SafetyPolicy::is_safe_editable` while enforcing immutable filesystem/port boundaries in `evaluate_mutation`. |
| **Layer 2 (Render Platform)** | `backend/crates/platform/nodectl-render/src/edge_compile.rs` | Pure deterministic `nginx.conf` compiler for `TEMPLATE_VERSION = "8"`, parallel to `inbound_compile.rs`. Compiles `adapt_legacy_v1_to_edge(c)` + Tier-1 invariants + `compile_nginx_transports(c)` + `NginxFragments.share_route`. |
| **Layer 2 (Render Platform)** | `backend/crates/platform/nodectl-render/src/engine.rs` | Bump `TEMPLATE_VERSION` to `"8"`, add `edge_sites_enabled(v)`, update `unified_inbounds_enabled` / `xray_stats_enabled` / `trusted_transport_origin` for `"8"`, gate `edge_compile` and `Config.xray` emission on `"8"` so `v1`–`v7` `verify_release` snapshots stay byte-identical. |
| **Layer 3 (Autonomous Domain)** | `backend/crates/domains/nodectl-dom-web-services/src/{lib.rs,dto.rs,http.rs}` | Keep `DomainDescriptor::id = "dom.web_services"`, expand `config_sections: &["web_services", "edge"]`. Add `WebServicesHttpContributor` (`DomainHttpContributor`) exposing `/web/nginx/*` endpoints and `WebServicesApiDoc` (`#[derive(OpenApi)]`). Skip legacy `NginxFragments` splicing when `edge_sites_enabled(ctx.template_version)` is true; keep emitting `website/*`, `web/librespeed.toml`, and systemd units via `contribute_files`. |
| **Layer 3 (Autonomous Domain)** | `backend/crates/domains/nodectl-dom-egress/src/{dto.rs,http.rs}` | Add `POST /catalogue/egress/probe` alongside existing `/outbounds/test` (preserved for backward compatibility) and `/routing/match`. |
| **Layer 3 (Preset)** | `backend/crates/presets/nodectl-preset-dmit/src/lib.rs` | Call `materialize_legacy_v1_into_edge(&mut cfg)` inside `DmitPreset::materialize` and `GenericPreset::materialize`; set `cfg.edge = None` in `DmitPreset::example_config()` so `examples/node.example.toml` remains unchanged. |
| **Composition Root** | `backend/crates/app/nodectl-assemble/{Cargo.toml,src/lib.rs}` | Upgrade feature `dom-web-services = ["dep:nodectl-dom-web-services", "http-platform"]` and register `WebServicesHttpContributor` in `Assembly::build`. |

### Architectural Justification (DAG & Zero Cross-Leaf Rules)
1. **Single Owner of Port-443 Sites & Companion Web Services**: `nodectl-dom-web-services` already owns the primary Network Lab site, `/librespeed/`, `/downloads/test.bin`, and the companion `reality_domain` OpenList virtual host (`config_sections: &["web_services"]`). Creating a sibling `nodectl-dom-edge` crate would either split Nginx virtual-host ownership across two domains or require a forbidden cross-leaf dependency between `dom-edge` and `dom-web-services` (violating `xtask arch-check` rule `Layer::Domain -> Layer::Domain`).
2. **Zero Cross-Leaf Dependencies**: `nodectl-dom-web-services/Cargo.toml` adds strictly downward dependencies (`axum`, `nodectl-http`, `nodectl-sys-store`, `nodectl-tx`, `utoipa`, `uuid`), identical to `nodectl-dom-catalogue`. It reads `SharedHttps` inbounds via pure `nodectl_contracts::catalogue::adapt_legacy_v1_to_catalogue`, inspects certs via `HttpRuntime.dns_tls`, runs `nginx -t` via `HttpRuntime.provisioner`, and commits atomically via `nodectl_tx::Transaction`. Zero imports of `dom-catalogue`, `dom-share`, `dom-deploy`, `dom-egress`, or `dom-admin`.
3. **O(1) Physical Leaf Removability (`cold-check`)**: Keeping `dom-web-services` as one feature leaf preserves all 4 `xtask cold-check` profiles (`minimal`, `no-fleet`, `no-proxy-access`, `full`) without workspace crate bloat. Disabling `dom-web-services` removes its HTTP routes, OpenAPI paths, static assets, and `librespeed`/`openlist` managed units in one feature toggle, while `nodectl-render::edge_compile` continues compiling `Config.edge` cleanly with zero domain dependency.

---

## 2. Rust Contract Types

All types below live in `backend/crates/kernel/nodectl-contracts/src/edge.rs` (re-exported in `nodectl-contracts/src/lib.rs`) and `config.rs`, deriving `Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema` with `#[serde(deny_unknown_fields)]` on all persisted structs.

### 2.1 `Config` Extensions (`config.rs`)

```rust
// Inside `model!(Config { ... })` in `nodectl-contracts/src/config.rs`:
#[serde(default, skip_serializing_if = "Option::is_none")]
edge: Option<EdgeConfig>,
#[serde(default, skip_serializing_if = "Option::is_none")]
xray: Option<XrayRuntimeConfig>,
```

### 2.2 Declarative Nginx Edge Model (`edge.rs`)

```rust
pub const EDGE_MAX_SITES: usize = 32;
pub const EDGE_MAX_LOCATIONS_PER_SITE: usize = 64;
pub const EDGE_MAX_HOSTNAMES_PER_SITE: usize = 32;
pub const ALLOWED_STATIC_ROOT_PREFIX: &str = "/var/www/";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EdgeConfig {
    /// Once `true`, default primary/companion/IP sites have been materialized into `sites`
    /// and deleted default sites/locations are never resurrected.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub materialized_edge: bool,
    /// Ordered list of declarative HTTPS virtual hosts rendered into `nginx.conf`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<EdgeSite>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeSiteKind {
    /// Primary node domain virtual host (carries `/nc/` anti-lockout when `shared_console` is true).
    Primary,
    /// Companion virtual host (e.g. secondary `reality_domain` OpenList site).
    Companion,
    /// Operator-added virtual host sharing port 443 via SNI.
    Custom,
    /// Catch-all IP / unknown-SNI `default_server` block (owns single `quic reuseport` per address family).
    IpDefault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeCertRef {
    /// Uses `config.tls.domain_cert_dir/{fullchain,privkey}.pem`.
    Domain,
    /// Uses `config.tls.ip_cert_dir/{fullchain,privkey}.pem`.
    Ip,
    /// Emits `ssl_reject_handshake on; return 421;` (no TLS cert presented).
    RejectHandshake,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeLogPolicy {
    /// Standard Nginx access/error logging under `config.runtime.log_root`.
    #[default]
    Standard,
    /// Query-stripping `node_safe` access log format + `error_log /dev/null;`.
    Safe,
    /// `access_log off; error_log /dev/null;`.
    Off,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EdgeSite {
    pub id: Uuid,
    pub enabled: bool,
    pub name: String,
    /// Lowercase DNS hostnames (or `["_"]` exclusively for `EdgeSiteKind::IpDefault`).
    pub hostnames: Vec<String>,
    pub certificate_ref: EdgeCertRef,
    pub site_kind: EdgeSiteKind,
    /// When `true`, mounts all enabled `Listener::SharedHttps` Xray UDS transport locations on this server block.
    pub attach_shared_inbounds: bool,
    /// When `true` and `config.tls.http3` is enabled, emits `Alt-Svc: h3=":443"; ma=...`.
    pub http3_alt_svc: bool,
    #[serde(default)]
    pub log_policy: EdgeLogPolicy,
    #[serde(default)]
    pub locations: Vec<EdgeLocation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeMatchKind {
    /// `location = <path>` (highest precedence).
    Exact,
    /// `location ^~ <path>` (prefix priority, stops regex evaluation).
    PrefixPriority,
    /// `location <path>` (standard prefix / fallback `/`).
    Prefix,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LoopbackProxyProfile {
    /// Hardened standard HTTP/1.1 loopback reverse proxy (`127.0.0.1:<port>`).
    #[default]
    Standard,
    /// Hardened LibreSpeed profile (`limit_conn`, `gzip off`, `no-store`, `/getIP*` privacy 404 guards).
    Librespeed,
    /// Hardened OpenList profile (web-guard 503 check, sandboxed download CSP sub-locations, auth rate-limit).
    Openlist,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EdgeBackend {
    /// Serves static files strictly under `/var/www/...` via safe `root` + `try_files` (never prefix `alias`).
    StaticDir {
        root: String,
        /// Optional single file relative to `root` (valid ONLY when `match_kind == Exact`, e.g. `"site.css"` or `"downloads/test.bin"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file: Option<String>,
        #[serde(default = "default_static_index")]
        index: String,
        #[serde(default)]
        spa_fallback: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_filename: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_ranges: Option<u8>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disable_gzip: bool,
    },
    /// Reverse-proxies strictly to `http://127.0.0.1:<upstream_port>` (zero external SSRF hosts).
    LoopbackProxy {
        upstream_port: u16,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        strip_prefix: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        websocket: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        streaming: bool,
        /// `Some(0)` -> `client_max_body_size 0;` (unlimited); `None` -> default `64m`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_body_mib: Option<u32>,
        /// Clamped to `5..=3600` seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_timeout_secs: Option<u32>,
        #[serde(default)]
        profile: LoopbackProxyProfile,
    },
    /// Emits `return <status> <target_url>;`.
    Redirect {
        /// Allowed values: `301`, `302`, `307`, `308`.
        status: u16,
        /// Strictly validated `https://...` or absolute `/...` URL (zero whitespace/quotes/semicolons/newlines).
        target_url: String,
    },
    /// Emits `return <code>;` or `default_type <ct>; return <code> '<escaped_body>';`.
    Status {
        /// Allowed values: `200`, `204`, `403`, `404`, `410`, `421`, `451`, `503`.
        code: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EdgeLocation {
    pub id: Uuid,
    pub enabled: bool,
    pub match_kind: EdgeMatchKind,
    /// Normalized absolute URL path starting with `/` (e.g. `/`, `/app/`, `/api/health`).
    pub path: String,
    pub backend: EdgeBackend,
}

fn default_static_index() -> String {
    "index.html".to_owned()
}
```

### 2.3 Security & Anti-Injection Invariants (`validate_edge` + `edge_compile.rs`)

1. **Zero Raw Nginx Directive Injection**: Neither `EdgeSite` nor `EdgeLocation` accepts arbitrary nginx config strings or user-supplied regexes (`~` / `~*`). Every emitted token is validated against strict character sets:
   - `path`: starts with `/`, length `1..=256`, no `..`, no `//`, bytes strictly in `[A-Za-z0-9/._-]` (zero whitespace, `;`, `{`, `}`, `$`, `"`, `'`, `\`, control chars).
   - `StaticDir.root`: MUST satisfy `config::abs_path(root)` AND (`root == "/var/www"` or `root.starts_with("/var/www/")`), zero `..`, zero overlap with `tls.domain_cert_dir`, `tls.ip_cert_dir`, `warp.config_file`, `cn_warp.*`, `web_services.openlist_{data,files}_dir`, `/etc/`, or `/var/lib/dmit-node/`.
   - `StaticDir.file`: allowed ONLY when `match_kind == EdgeMatchKind::Exact`; relative path without leading `/`, zero `..`, bytes in `[A-Za-z0-9/._-]`. Compiler emits `root <root>; try_files /<file> =404;` (never `alias`).
   - **Alias-Traversal Elimination**: `edge_compile.rs` NEVER emits Nginx `alias` for prefix locations. For `StaticDir` on `Prefix` / `PrefixPriority`:
     - If `path == "/"`: emits `root <root>; index <index>; try_files $uri $uri/ <spa_fallback ? /index.html : =404>;`.
     - If `path != "/"`: requires `path.ends_with('/')` and emits `root <root>; index <index>; try_files $uri $uri/ <spa_fallback ? <path>index.html : =404>;`.
   - `StaticDir.cache_control`: closed allowlist or strict RFC token bytes `[A-Za-z0-9,= -]` length `<= 96` (zero `;`, `'`, `"`, `{`, `}`, `\r`, `\n`).
   - `StaticDir.attachment_filename`: basename only `[A-Za-z0-9._-]`, length `1..=64` (zero `/`, `\`, `"`, `;`).
   - `LoopbackProxy.upstream_port`: `>= 1024`, MUST NOT be in `policy.reserved_ports` (`22, 9080, 9443`), MUST NOT equal `ports.http`, `ports.https`, or any enabled dedicated inbound TCP port. Always emits `proxy_pass http://127.0.0.1:<port><strip_prefix ? "/" : "">;`.
   - `Redirect.target_url`: MUST start with `https://` or `/`, length `1..=512`, bytes strictly printable ASCII excluding whitespace, `;`, `{`, `}`, `"`, `'`, `\`, `$`.
   - `Status.body`: max 256 UTF-8 bytes, zero control chars (`\r`, `\n`), zero `'`, `"`, `;`, `{`, `}`, `$`, `\`.
   - `Status.content_type`: closed allowlist `["text/plain", "text/html", "application/json"]`.
2. **Tier-1 Anti-Lockout & System Route Protection**:
   - No `EdgeLocation` on any enabled site may equal or overlap `/.well-known/`.
   - When `config.shared_console == true`, no `EdgeLocation` on the `Primary` site may equal or overlap `/nc/`.
   - When `config.distributes() == true`, no `EdgeLocation` on a site carrying `/nodes/` may equal or overlap `/nodes/`.
   - When `site.attach_shared_inbounds == true`, no enabled `EdgeLocation` on that site may overlap any enabled `Listener::SharedHttps` inbound path (`config::overlap(&loc.path, &ib.path)`).
   - No duplicate hostname across enabled non-`IpDefault` sites; at most one enabled `IpDefault` site; `auth_portal` hostname (`c.auth_domain()`) cannot be claimed by an `EdgeSite`.
   - If `config.shared_console == true`, at least one enabled `EdgeSite` with `site_kind == EdgeSiteKind::Primary` containing `config.node.domain` MUST exist so the `/nc/` console can never be locked out.

### 2.4 Effective Port-443 Route Map & Conflict Detection (`edge.rs`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EffectiveRouteSource {
    SystemConsole,
    SystemAcme,
    SystemShare,
    SystemAuthPortal,
    SharedInbound,
    EdgeLocation,
    SiteDefaultFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RouteConflictSeverity {
    Error,
    Warning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RouteConflictKind {
    PathShadowed,
    DuplicateHostname,
    ReservedPathCollision,
    MissingPrimarySite,
    OrphanedSharedInbound,
    CertificateMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct Effective443Route {
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<Uuid>,
    pub site_name: String,
    pub match_kind: EdgeMatchKind,
    pub path: String,
    /// Lower number = higher Nginx evaluation precedence (`1 = Exact`, `2 = PrefixPriority`, `3 = Prefix`, `4 = Fallback /`).
    pub priority_rank: u8,
    pub source: EffectiveRouteSource,
    /// Concise machine-friendly target descriptor (e.g. `"unix:/tmp/vless-xhttp.socket"`, `"127.0.0.1:8989"`, `"/var/www/html"`, `"302 -> https://..."`, `"status:404"`).
    pub target_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_id: Option<Uuid>,
    /// `true` for Tier-1 system routes (`/nc/`, `/.well-known/`, `/nodes/`, `SharedHttps` UDS mounts, `auth_portal`).
    pub locked: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct RouteConflict {
    pub severity: RouteConflictSeverity,
    pub kind: RouteConflictKind,
    pub hostname: String,
    pub path: String,
    pub source_a: String,
    pub source_b: String,
    /// Stable i18n code (e.g. `"edge.conflict.path_shadowed"`) — zero hardcoded Chinese prose.
    pub detail_code: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct Effective443RouteMap {
    pub https_port: u16,
    pub http_port: u16,
    pub routes: Vec<Effective443Route>,
    pub conflicts: Vec<RouteConflict>,
}
```

`compute_effective_443_routes(c: &Config) -> Effective443RouteMap` merges:
1. Port 80 implicit `/.well-known/acme-challenge/` (`SystemAcme`, `locked: true`) and HTTPS `301` redirect;
2. `auth_portal` `421` sinkhole host (`SystemAuthPortal`, `locked: true`) if configured;
3. Every `EdgeSite` from `adapt_legacy_v1_to_edge(c)`:
   - Tier-1 `/nc/` (`SystemConsole`, `locked: true`) on `Primary` when `c.shared_console`;
   - Tier-1 `/nodes/` (`SystemShare`, `locked: true`) on `Primary` (and `/nodes/sub/{xray,mihomo}` + `/nodes/` 302 on `Companion` when `c.serves_web()` & `c.distributes()`);
   - All enabled `Listener::SharedHttps` inbounds from `adapt_legacy_v1_to_catalogue(c)` (`SharedInbound`, `locked: true`, `inbound_id: Some(id)`) on sites with `attach_shared_inbounds == true`;
   - All `site.locations` (`EdgeLocation`, `locked: false`, `location_id: Some(loc.id)`);
4. Runs deterministic pairwise overlap/duplicate/orphan conflict detection:
   - `Error` conflicts block `POST /web/nginx/sites/commit` (`dry_run == false`) and `validate_edge`.
   - `Warning` conflicts (e.g., `OrphanedSharedInbound` when a `SharedHttps` inbound exists but all sites have `attach_shared_inbounds == false`, or `CertificateMismatch` when a `Custom` site adds a hostname outside `config.domains()` without updated SANs) surface in UI banners without blocking save.

### 2.5 Idempotent Adapter, Materialization & `TEMPLATE_VERSION = "8"` Gating

Deterministic seed UUID helpers (mirroring `seed_inbound_uuid` / `seed_host_uuid`):
- `seed_edge_site_uuid(slot: &str) -> Uuid` (`"nodectl:seed-edge-site:v1:{slot}"`)
  - Slots: `"ip-default"`, `"primary"`, `"companion-openlist"`
- `seed_edge_location_uuid(slot: &str) -> Uuid` (`"nodectl:seed-edge-loc:v1:{slot}"`)
  - Slots: `"ip-root"`, `"primary-root"`, `"netlab-index"`, `"netlab-css"`, `"librespeed-page"`, `"librespeed-js"`, `"librespeed-proxy"`, `"netlab-testbin"`, `"openlist-root"`

**`adapt_legacy_v1_to_edge(c: &Config) -> EdgeConfig`**:
1. If `let Some(edge) = &c.edge` and `edge.materialized_edge` is `true`, return `edge.clone()` verbatim. Deleted default sites/locations are never resurrected.
2. Otherwise synthesize:
   - **Site 1 (`ip-default`)**: `EdgeSiteKind::IpDefault`, `hostnames: ["_"]`, `certificate_ref: Ip`, `attach_shared_inbounds: false`, `http3_alt_svc: c.tls.http3`, `log_policy`: `Safe` if `c.distributes() || c.serves_web()` else `Standard`, single fallback `/` -> `StaticDir { root: c.website.root, index: "index.html", spa_fallback: true }`.
   - **Site 2 (`primary`)**: `EdgeSiteKind::Primary`, `hostnames`: `c.domains()` excluding `c.node.reality_domain` when `c.serves_web()`, `certificate_ref: Domain`, `attach_shared_inbounds: true`, `http3_alt_svc: c.tls.http3`, `log_policy`: `Safe` if `c.distributes() || c.serves_web()` else `Standard`.
     - If `c.serves_web()` (`web = c.web_services`): materializes Network Lab `=` `/`, `=` `/site.css`, `=` `/librespeed/`, `=` `/librespeed/test.js`, `^~` `/librespeed/` (`LoopbackProxy { upstream_port: web.librespeed_port, streaming: true, max_body_mib: Some(64), read_timeout_secs: Some(60), profile: Librespeed }`), `=` `/downloads/test.bin` (`StaticDir { root: "/var/www/nodectl-services", file: Some("downloads/test.bin"), attachment_filename: Some("test.bin"), max_ranges: Some(1), disable_gzip: true }`), and `/` fallback (`StaticDir { root: c.website.root, spa_fallback: true }`).
     - Else: single `/` fallback (`StaticDir { root: c.website.root, spa_fallback: true }`).
   - **Site 3 (`companion-openlist`)** (only when `c.serves_web()`): `EdgeSiteKind::Companion`, `hostnames: [c.node.reality_domain]`, `certificate_ref: Domain`, `attach_shared_inbounds: true`, `http3_alt_svc: c.tls.http3`, `log_policy: Safe`, location `/` -> `LoopbackProxy { upstream_port: web.openlist_port, streaming: true, max_body_mib: Some(0), read_timeout_secs: Some(3600), profile: Openlist }`.

**`materialize_legacy_v1_into_edge(c: &mut Config)`**:
- Idempotent: if `c.edge.as_ref().is_some_and(|e| e.materialized_edge)` is true, no-op. Otherwise sets `let mut e = adapt_legacy_v1_to_edge(c); e.materialized_edge = true; c.edge = Some(e);`.

**`TEMPLATE_VERSION = "8"` Snapshot Compatibility Gate (`nodectl-render/src/engine.rs`)**:
```rust
pub const TEMPLATE_VERSION: &str = "8";

pub fn trusted_transport_origin(template_version: &str) -> bool {
    matches!(template_version, "5" | "6" | "7" | "8")
}
pub fn xray_stats_enabled(template_version: &str) -> bool {
    matches!(template_version, "6" | "7" | "8")
}
pub fn unified_inbounds_enabled(template_version: &str) -> bool {
    matches!(template_version, "7" | "8")
}
pub fn edge_sites_enabled(template_version: &str) -> bool {
    template_version == "8"
}
```
- When `!edge_sites_enabled(template_version)` (`"1"`..=`"7"`): `render_files` executes the exact historical `nginx.conf.tpl` path and `WebServicesDomain::contribute_nginx` emits its exact historical `NginxFragments`. `render_xray` ignores `c.xray`. Every historical `verify_release` digest in `v1`–`v7` remains **100% byte-identical**.
- When `edge_sites_enabled(template_version)` (`"8"`):
  - `WebServicesDomain::contribute_nginx` returns `Ok(())` (no raw string splicing).
  - `render_files` calls `edge_compile::compile_nginx_conf(validated, &fragments)` which emits:
    - `user`, `worker_processes auto`, `pid`, `error_log`, `events`, `http { types { ... } }`
    - `log_format node_safe` when any site uses `Safe` or `distribution` is enabled
    - Rate-limit zones (`node_distribution`, `nc_requests`/`nc_login`, `website_connections`/`website_auth` whenever any location uses `Librespeed` or `Openlist` profile)
    - Single-emission `quic reuseport` strictly on the `IpDefault` `default_server` per address family (IPv4 and optional IPv6); all other server blocks emit `listen <port> quic;` without `reuseport`
    - Port 80 ACME `/.well-known/acme-challenge/` + `301` HTTPS redirect server
    - Optional `auth_portal` `421` server
    - Every enabled `EdgeSite` compiled in deterministic order with its Tier-1 routes (`/nc/` include on `Primary`, `/nodes/` share route, `compile_nginx_transports(c)` when `attach_shared_inbounds == true`) followed by its enabled `EdgeLocation`s sorted by precedence (`Exact` -> `PrefixPriority` -> `Prefix` longest-path-first -> fallback `/`).

### 2.6 `XrayRuntimeConfig` for Xray Multi-Tab Workbench (`config.rs`)

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum XrayLogLevel {
    Debug,
    Info,
    #[default]
    Warning,
    Error,
    None,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub enum XrayDomainStrategy {
    AsIs,
    #[default]
    IPIfNonMatch,
    IPOnDemand,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum XrayDomainMatcher {
    #[default]
    Hybrid,
    Linear,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub enum XrayDnsQueryStrategy {
    #[default]
    UseIP,
    UseIPv4,
    UseIPv6,
    UseSystem,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct XrayDnsServer {
    /// IP (`1.1.1.1`), DoH (`https://1.1.1.1/dns-query`), DoT (`tls://1.1.1.1`), or `"localhost"`.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expect_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_fallback: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayDnsConfig {
    pub enabled: bool,
    #[serde(default)]
    pub query_strategy: XrayDnsQueryStrategy,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_cache: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_fallback: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_fallback_if_match: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<XrayDnsServer>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct XrayRuntimeConfig {
    #[serde(default)]
    pub log_level: XrayLogLevel,
    #[serde(default)]
    pub domain_strategy: XrayDomainStrategy,
    #[serde(default)]
    pub domain_matcher: XrayDomainMatcher,
    #[serde(default = "default_true_bool")]
    pub stats_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<XrayDnsConfig>,
}
```
In `render_xray` (gated on `edge_sites_enabled(template_version)` i.e. `"8"`):
- Applies `c.xray.log_level` to `rendered["log"]["loglevel"]`;
- Applies `domain_strategy` & `domain_matcher` to `rendered["routing"]` (when routing exists or explicitly configured);
- Emits `rendered["dns"]` when `c.xray.dns.enabled == true` (with validated servers/hosts/queryStrategy);
- Preserves existing `v1`–`v7` `render_xray` output byte-for-byte.

---

## 3. OpenAPI Endpoints

All new endpoints follow `nodectl-http` compile-time extractor security (`AuthedRead` / `AuthedWrite`), structured `ApiErrorResponse` (`ErrorCode` only, zero hardcoded CJK strings), and `#[utoipa::path]` registration in their owning domain's `OpenApi` struct.

### 3.1 `nodectl-dom-web-services` (`tag = "web"`)

#### `GET /web/nginx/overview`
- **Auth**: `AuthedRead` (`security(("session" = []))`)
- **Response `200`**: `NginxOverviewResponse`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  pub struct NginxCertificatesSummary {
      pub domain_cert_dir: String,
      pub domain_cert_present: bool,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub domain_cert_info: Option<TlsCertInfo>,
      pub ip_cert_dir: String,
      pub ip_cert_present: bool,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub ip_cert_info: Option<TlsCertInfo>,
  }

  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  pub struct NginxOverviewResponse {
      pub revision: String,
      pub template_version: String,
      pub http_port: u16,
      pub https_port: u16,
      pub http2: bool,
      pub http3: bool,
      pub alt_svc_max_age: u32,
      pub shared_console: bool,
      pub distribution_enabled: bool,
      pub web_services_enabled: bool,
      pub nginx_service_active: bool,
      pub domain: String,
      pub reality_domain: String,
      pub aliases: Vec<String>,
      pub edge: EdgeConfig,
      pub route_map: Effective443RouteMap,
      pub certificates: NginxCertificatesSummary,
  }
  ```

#### `POST /web/nginx/sites/commit`
- **Auth**: `AuthedWrite` (`security(("session" = []), ("csrf" = []))`)
- **Request**: `NginxSitesCommitRequest`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
  pub enum EdgeEdit {
      UpsertSite { site: EdgeSite },
      DeleteSite { id: Uuid },
      ToggleSite { id: Uuid, enabled: bool },
      ReorderSites { order: Vec<Uuid> },
      UpsertLocation { site_id: Uuid, location: EdgeLocation },
      DeleteLocation { site_id: Uuid, location_id: Uuid },
      ResetDefaults,
      SetWebServicesEnabled { enabled: bool },
  }

  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  #[serde(deny_unknown_fields)]
  pub struct NginxSitesCommitRequest {
      #[serde(default)]
      pub base_revision: Option<String>,
      #[serde(default)]
      pub dry_run: bool,
      /// Between 1 and 32 atomic edits applied sequentially against the materialized `EdgeConfig`.
      pub edits: Vec<EdgeEdit>,
  }
  ```
- **Response `200`**: `NginxSitesCommitResponse`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  pub struct NginxSitesCommitResponse {
      pub dry_run: bool,
      pub revision: String,
      pub edge: EdgeConfig,
      pub route_map: Effective443RouteMap,
      pub changes: Vec<FieldDiff>,
      pub diff: String,
      pub impact_actions: Vec<String>,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub job: Option<String>,
  }
  ```
- **Error Responses**:
  - `400 BadRequest` (`validation_failed` / `immutable_boundary` / `reserved_port`): invalid path/root/port/backend or `RouteConflictSeverity::Error` on commit.
  - `409 Conflict` (`stale_revision` / `busy`): `base_revision` mismatch or concurrent transaction job active.
- **Transaction Semantics**: Mirrors `POST /catalogue/commit` (`JobSlotGuard` + `store.lock()` + `render_files` + `compute_artifact_impact_plan` + `Transaction<Prepared -> Checked -> Applied -> Committed>`). Pure `EdgeSite`/`EdgeLocation` edits produce `ImpactAction::Reload("nginx")` (zero Xray restart!).

#### `GET /web/nginx/rendered`
- **Auth**: `AuthedRead` (`security(("session" = []))`)
- **Query**: `NginxRenderedQuery { #[serde(default)] pub site_id: Option<Uuid> }`
- **Response `200`**: `NginxRenderedResponse`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  pub struct NginxRenderedResponse {
      pub release: String,
      pub template_version: String,
      pub nginx_conf: String,
      pub line_count: usize,
      pub sha256: String,
      pub redacted: bool,
  }
  ```
- Renders current validated `Config` via `nodectl_render::render_files(..., TEMPLATE_VERSION)` and extracts `nginx.conf`, running `nodectl_kernel::redact_text` against `secrets.sensitive()` as defense-in-depth. When `site_id` is supplied, returns the isolated server block snippet for that site while keeping `sha256` of the returned text.

#### `POST /web/nginx/test`
- **Auth**: `AuthedWrite` (`security(("session" = []), ("csrf" = []))`)
- **Request**: `NginxTestRequest`
  ```rust
  #[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
  #[serde(deny_unknown_fields)]
  pub struct NginxTestRequest {
      /// Optional candidate `EdgeConfig` to test before committing; `None` tests the active persisted config.
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub draft_edge: Option<EdgeConfig>,
  }
  ```
- **Response `200`**: `NginxTestResponse`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  pub struct NginxTestResponse {
      pub ok: bool,
      /// `"active"` or `"draft"`.
      pub source: String,
      pub skipped: bool,
      pub nginx_binary: String,
      pub exit_code: i32,
      pub duration_ms: u64,
      pub summary: String,
      pub stdout: String,
      pub stderr: String,
      pub conflicts: Vec<RouteConflict>,
  }
  ```
- **Execution**: Validates candidate `Config` + runs `compute_effective_443_routes`. If any `Error` conflict exists, returns `ok: false` immediately without invoking `nginx`. Otherwise renders `nginx.conf` to a unique temp file under `store.state_dir/tmp/nginx-test-<uuid>.conf` with an RAII drop guard deleting the file on exit, and calls `provisioner.test_nginx_config(&nginx_bin, &tmp_path)`. On non-Linux dev hosts (`http.development || !cfg!(target_os = "linux")`), returns `ok: true, skipped: true, summary: "nginx -t skipped in non-Linux dev mode"`.

### 3.2 `nodectl-dom-egress` (`tag = "traffic"`)

#### `POST /catalogue/egress/probe`
- **Auth**: `AuthedWrite` (`security(("session" = []), ("csrf" = []))`)
- **Concurrency & Safety**: Runs directly in bounded async Tokio (`Semaphore::new(8)` stored on `EgressDomain`, zero `JobRunner` global busy lock so parallel probes work smoothly!). Timeout clamped to `500..=8000 ms` (default `4000 ms`).
- **Request**: `EgressProbeRequest`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
  pub enum EgressProbeTarget {
      /// `"direct"` | `"warp"` | `"cn-warp"`
      Builtin { tag: String },
      /// Custom upstream UUID in `config.management.upstreams`
      Upstream { id: Uuid },
  }

  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  #[serde(deny_unknown_fields)]
  pub struct EgressProbeRequest {
      pub target: EgressProbeTarget,
      /// Optional probe host for built-in targets (allowlisted defaults: `"1.1.1.1"`, `"www.gstatic.com"`, `"cp.cloudflare.com"`).
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub probe_host: Option<String>,
      /// Optional probe port for built-in targets (`80` or `443`, default `443`).
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub probe_port: Option<u16>,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub timeout_ms: Option<u32>,
  }
  ```
- **Response `200`**: `EgressProbeResponse`
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
  pub struct EgressProbeResponse {
      pub target_label: String,
      pub protocol: String,
      pub reachable: bool,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub resolved_ip: Option<String>,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub tcp_latency_ms: Option<u64>,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub error_code: Option<String>,
      pub probed_at: u64,
  }
  ```
- **Behavior**:
  - `Builtin { tag: "direct" }`: resolves allowlisted `probe_host:probe_port` (rejecting private/loopback/link-local/metadata IPs to block SSRF) and measures async TCP connect latency.
  - `Builtin { tag: "warp" | "cn-warp" }`: verifies `config.warp.enabled` / `config.routes_cn()`, checks systemd unit (`usque-warp` / `usque-cn-warp`) via `HttpRuntime.systemd` when on Linux, and measures TCP reachability; returns structured `error_code` (`"not_enabled"` / `"service_inactive"` / `"peer_unreachable"`) on failure.
  - `Upstream { id }`: rejects `EgressProtocol::RoundRobin` with `400 validation_failed`, otherwise resolves `upstream.address:upstream.port` and measures async DNS + TCP connect latency.
- **Backward Compatibility**: Existing `POST /outbounds/test` remains mounted and untouched.

---

## 4. Console IA, Domain Placement & Navigation Plan

### 4.1 Flat 12-Item 3x-ui Sidebar (Zero Extra Items, Zero Domain Bloat)

`console/tests/arch/manifest-closure.test.ts` locks the 6 console domains (`access`, `config`, `operations`, `overview`, `system`, `traffic`). Rather than adding a 7th domain or editing `nuxt.config.ts`, `domains/config/` owns the new `/web/sites` page (`console/domains/config/pages/web/sites.vue`) and claims the existing `infra` order `20` sidebar slot currently held by `traffic.dns`:

| Group | Order | Label (zh-Hans / en) | Route | Owner Domain | `matchPaths` |
|---|---|---|---|---|---|
| `workspace` | 10 | 概览 / Overview | `/` | `overview` | — |
| `proxy` | 10 | 入站 / Inbounds | `/access/inbounds` | `access` | — |
| `proxy` | 20 | 客户端 / Clients | `/access/clients` | `access` | `/access/clients`, `/access/share`, `/access/clients-export` |
| `proxy` | 30 | 分组 / Groups | `/access/groups` | `access` | — |
| `proxy` | 40 | 主机 / Hosts | `/access/hosts` | `access` | — |
| `proxy` | 50 | 出站 / Outbounds | `/traffic/egress` | `traffic` | — |
| `proxy` | 60 | 路由 / Routing | `/traffic/routing` | `traffic` | — |
| `proxy` | 70 | Xray 配置 / Xray Configs | `/system/xray` | `system` | — |
| `infra` | 10 | 节点 / Nodes | `/operations/fleet` | `operations` | — |
| `infra` | **20** | **站点与 Nginx / Sites & Nginx** | **`/web/sites`** | **`config`** | **`/web/sites`, `/traffic/dns`, `/config/node`, `/config/presets`** |
| `infra` | 30 | 面板设置 / Panel Settings | `/system/panel` | `system` | `/system/panel`, `/system/secrets`, `/system/openapi` |
| `infra` | 40 | 运维 / Operations | `/operations/services` | `operations` | `/operations/{services,backups,diagnostics,versions,jobs}` |

- Remove `traffic.dns` from `trafficNavContributions` (keep `traffic.cmd.dns` pointing to `/web/sites?tab=tls`).
- Update `console/domains/traffic/pages/traffic/dns.vue` to redirect immediately to `/web/sites?tab=tls` (preserving bookmarks and deep links without duplicate code).
- Add `config.cmd.webSites` and `config.cmd.nginxPreview` to `configCommandContributions` for `Ctrl+K` discovery.
- Keep `/config/node` and `/config/presets` accessible from the top-right action bar of `/web/sites` (`node.toml 编辑器` / `部署预设`) and `Ctrl+K`.

### 4.2 `/nc/web/sites` 4-Tab Workbench (`console/domains/config/pages/web/sites.vue`)

Query-synced via `useRouteQueryState('tab', 'sites', { allowed: ['sites', 'routes', 'tls', 'preview'] })`:

1. **`虚拟主机与路由` (`sites`)**:
   - Summary KPI strip: HTTPS port + H2/H3 badges, active Nginx service pill, site count, conflict count pill (clickable -> jumps to `routes` tab).
   - Ordered site cards/table (`Primary`, `Companion`, `Custom`, `IpDefault`): hostname chips, cert badge (`Domain` / `IP` / `421`), `挂载共享入站` badge, `Alt-Svc H3` badge, enable switch, Edit/Delete actions, and expandable location rows showing `match_kind` (`=` / `^~` / `/`), `path`, and typed backend pill (`StaticDir` / `LoopbackProxy` / `Redirect` / `Status`).
   - Drawers:
     - `EdgeSiteDrawer.vue`: structured fields (`name`, `site_kind`, `hostnames`, `certificate_ref`, `attach_shared_inbounds`, `http3_alt_svc`, `log_policy`) + Dry-Run Impact preview + Commit.
     - `EdgeLocationDrawer.vue`: `match_kind` (`Exact` / `PrefixPriority` / `Prefix`), `path`, segmented `backend.kind` selector (`StaticDir` / `LoopbackProxy` / `Redirect` / `Status`) with strictly typed inputs and inline client validation (zero raw directive textareas).
   - Toolbar actions: `+ 新建站点`, `重置默认站点` (`ResetDefaults`), `node.toml 高级编辑` (`/config/node?view=editor`).
2. **`443 生效路由图` (`routes`)**:
   - Conflict banner list (`RouteConflict` Error/Warning cards) at top when non-empty.
   - Hostname filter pills + search input + read-only precedence-ordered `DkDataTable` of `Effective443Route` rows displaying `hostname`, `priority_rank` + `match_kind`, `path`, `source` badge (`系统锁定 / 共享入站 / 站点路由`), `target_summary`, and direct jump buttons (`编辑入站` -> `/access/inbounds`, `编辑路由` -> opens `EdgeLocationDrawer`).
3. **`TLS 与证书` (`tls`)**:
   - `TlsCertTab.vue` inside `domains/config/components/` (reusing existing `/dns`, `/dns/verify`, `/dns/provision`, `/jobs/{id}` via `configApi.ts` — zero cross-domain import from `domains/traffic/`!).
   - Displays both Domain cert and IP cert `TlsCertInfo` cards (subject, issuer, SANs, days remaining), Cloudflare token verify/save, ACME email, and 7-step live provision stepper.
4. **`nginx.conf 预览` (`preview`)**:
   - Site selector dropdown (`全部配置` or single `EdgeSite`), line-count & SHA-256 badges, `测试配置 (nginx -t)` button (`POST /web/nginx/test`), Copy, Download (`nginx.conf`), and `DkCodeBlock` (`language="nginx"`).
   - Displays structured `nginx -t` result banner (exit code, duration ms, stdout/stderr).

### 4.3 `/nc/system/xray` 3-Tab Workbench (`console/domains/system/pages/system/xray.vue`)

Query-synced via `useRouteQueryState('tab', 'basic', { allowed: ['basic', 'dns', 'json'] })`:

1. **`基础配置` (`basic`)**:
   - Loads `GET /config` (via `systemApi.ts`) + `GET /xray`.
   - Editable `config.xray` fields: `log_level`, `domain_strategy`, `domain_matcher`, `stats_enabled` toggle.
   - Read-only runtime summary cards: active release, encrypted badge, stats API address (`127.0.0.1:10085`), quick links to Inbounds / Outbounds / Routing.
   - Quick action: `校验 Xray 配置` (`POST /diagnostics/action` `{ action: "xray_config_test" }`) + `保存并应用` (`POST /config/preview` -> `POST /config/apply` via `systemApi.ts`).
2. **`DNS` (`dns`)**:
   - Visual editor for `config.xray.dns`: `enabled` switch, `query_strategy` select, `disable_cache` / `disable_fallback` / `disable_fallback_if_match` switches, `tag` field, structured DNS server list with quick-add presets (`Cloudflare DoH`, `Google DoH`, `Quad9 DoH`, `localhost`), and static `hosts` key-value table.
   - Dirty-state `DkStickyActionBar` saving via `POST /config/preview` -> `POST /config/apply`.
3. **`高级 JSON` (`json`)**:
   - Existing slice viewer expanded to 5 slices (`完整配置` | `入站` | `出站` | `路由` | `DNS`), step-up plaintext unlock banner, Copy, Download, and contextual section edit jumps.

### 4.4 Inbound 6-Tab Keygen UI & Outbounds Live Probe UI

- **`console/domains/access/components/InboundEditorDrawer.vue`**:
  - Tab 2 (`Protocol`): when `vlessEncryption` is toggled or protocol is `shadowsocks-2022` / `vless` / `vmess`, add 1-click keygen buttons calling Wave 1's `POST /catalogue/keygen` (`vless_enc`, `ss2022`, `uuid`).
  - Tab 4 (`Security`): when `isReality`, add 1-click `生成 X25519 密钥对` and `生成 ShortId` buttons calling `POST /catalogue/keygen` (`x25519`, `short_id`) with instant copyable public key preview.
- **`console/domains/traffic/pages/traffic/egress.vue`**:
  - Wire `POST /catalogue/egress/probe` to both built-in cards (`direct`, `warp`, `cn-warp`) and custom upstream rows.
  - Add top-right `批量测速 / Test All` button executing bounded parallel probes (`Promise.allSettled`, max 4 concurrent) without triggering `JobRunner` busy conflicts.

---

## 5. Parallel Write-Ownership Split (Zero Merge Conflicts)

Execute in two cleanly separated write scopes with one deterministic OpenAPI sync checkpoint.

### Backend Coder 2 Ownership (Exclusive Rust + Machine Contracts)
- `backend/crates/kernel/nodectl-contracts/src/{lib.rs,edge.rs,config.rs,policy.rs}`
- `backend/crates/platform/nodectl-render/src/{lib.rs,engine.rs,edge_compile.rs}`
- `backend/crates/domains/nodectl-dom-web-services/{Cargo.toml,src/{lib.rs,dto.rs,http.rs}}`
- `backend/crates/domains/nodectl-dom-egress/src/{dto.rs,http.rs}`
- `backend/crates/presets/nodectl-preset-dmit/src/lib.rs`
- `backend/crates/app/nodectl-assemble/{Cargo.toml,src/lib.rs,tests/*}`
- Regenerated machine contracts:
  - `backend/.cache/final-openapi.json` (`cargo xtask openapi-export`)
  - `backend/schemas/node.schema.json` (`cargo xtask schema-export`)
  - `backend/docs/specs/surface-lock.json` (`cargo xtask surface-update`)

### Console Coder 2 Ownership (Exclusive `console/` Workspace)
- `console/sdk/generated/openapi.d.ts` (regenerated via `pnpm --dir console run sync:openapi` immediately after Backend Coder 2 exports `final-openapi.json`)
- `console/domains/config/api/configApi.ts`
- `console/domains/config/contributions/index.ts`
- `console/domains/config/pages/web/sites.vue`
- `console/domains/config/components/{EdgeSiteDrawer.vue,EdgeLocationDrawer.vue,EffectiveRouteMapTab.vue,TlsCertTab.vue,NginxPreviewTab.vue}`
- `console/domains/config/locales/{en.json,zh-Hans.json}`
- `console/domains/traffic/api/trafficApi.ts`
- `console/domains/traffic/contributions/index.ts`
- `console/domains/traffic/pages/traffic/{dns.vue,egress.vue}`
- `console/domains/traffic/locales/{en.json,zh-Hans.json}`
- `console/domains/system/api/systemApi.ts`
- `console/domains/system/pages/system/xray.vue`
- `console/domains/system/locales/{en.json,zh-Hans.json}`
- `console/domains/access/api/accessApi.ts`
- `console/domains/access/components/InboundEditorDrawer.vue`
- `console/domains/access/locales/{en.json,zh-Hans.json}`

### Shared Read-Only / Zero-Touch Files (Neither Coder Edits)
- `console/nuxt.config.ts` (auto-discovers `domains/config/pages/web/sites.vue` at `/web/sites`)
- `console/tests/arch/*.test.ts` (all 9 existing console architecture guards must pass unchanged)
- `backend/crates/domains/nodectl-dom-{catalogue,deploy,admin,share,proxy-access,fleet}/` (untouched by Wave 2, eliminating any overlap with Wave 1)

### Handoff & Verification Gates
1. **Backend Gate** (must pass before OpenAPI sync):
   - `cargo test --manifest-path backend/Cargo.toml -p nodectl-contracts -p nodectl-render -p nodectl-dom-web-services -p nodectl-dom-egress -p nodectl-preset-dmit -p nodectl-assemble --locked`
   - `make -C backend arch-check`
   - `make -C backend schema-check`
   - `make -C backend openapi-check`
   - `make -C backend surface-check`
   - `make -C backend cold-check`
   - Negative-control tests:
     - `v1`–`v7` historical snapshot digest parity unchanged after bumping `TEMPLATE_VERSION = "8"`.
     - Reject `EdgeLocation` targeting `/etc/shadow`, `/var/www/../etc`, `/nc/`, `/.well-known/`, `/nodes/`, reserved port `9080`, semicolon/brace injection, and overlapping `SharedHttps` inbound path.
     - Verify deleted materialized default `EdgeSite` never resurrects on subsequent renders.
2. **Console Gate** (after `pnpm --dir console run sync:openapi`):
   - `pnpm --dir console run verify` (runs `sync:openapi:check`, `arch:check` [depcruise + oxlint + eslint + all 9 `tests/arch`], `typecheck`, `test:unit`, `build`, `test:arch`).
