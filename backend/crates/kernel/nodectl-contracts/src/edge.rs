use crate::{
    catalogue::{Listener, adapt_legacy_v1_to_catalogue},
    config::{self, Config, WebServices},
    egress,
    policy::SafetyPolicy,
};
use nodectl_kernel::{DomainError, ErrorCode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use utoipa::ToSchema;
use uuid::Uuid;

pub const EDGE_MAX_SITES: usize = 32;
pub const EDGE_MAX_LOCATIONS_PER_SITE: usize = 64;
pub const EDGE_MAX_HOSTNAMES_PER_SITE: usize = 32;
pub const EDGE_MAX_CUSTOM_HEADERS_PER_LOCATION: usize = 16;
pub const EDGE_MAX_IP_RULES_PER_LOCATION: usize = 32;
pub const ALLOWED_STATIC_ROOT_PREFIX: &str = "/var/www/";
pub const WEB_SERVICES_PUBLIC_ROOT: &str = "/var/www/nodectl-services";

fn default_static_index() -> String {
    "index.html".to_owned()
}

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

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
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
    #[schemars(with = "String")]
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

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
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

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum LoopbackProxyProtocol {
    #[default]
    Http,
    Https,
    Grpc,
}

const fn is_default_proxy_protocol(protocol: &LoopbackProxyProtocol) -> bool {
    matches!(protocol, LoopbackProxyProtocol::Http)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EdgeResponseHeader {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EdgeBackend {
    /// Serves static files strictly under `/var/www/...` via safe `root` + `try_files` (never prefix `alias`).
    StaticDir {
        root: String,
        /// Optional single file relative to `root` (valid ONLY when `match_kind == Exact`).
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
    /// Reverse-proxies strictly to `127.0.0.1:<upstream_port>` (zero external SSRF hosts).
    LoopbackProxy {
        upstream_port: u16,
        #[serde(default, skip_serializing_if = "is_default_proxy_protocol")]
        protocol: LoopbackProxyProtocol,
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
    #[schemars(with = "String")]
    pub id: Uuid,
    pub enabled: bool,
    pub match_kind: EdgeMatchKind,
    /// Normalized absolute URL path starting with `/` (e.g. `/`, `/app/`, `/api/health`).
    pub path: String,
    pub backend: EdgeBackend,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_headers: Vec<EdgeResponseHeader>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_override: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EdgeEdit {
    UpsertSite {
        site: EdgeSite,
    },
    DeleteSite {
        id: Uuid,
    },
    ToggleSite {
        id: Uuid,
        enabled: bool,
    },
    ReorderSites {
        order: Vec<Uuid>,
    },
    UpsertLocation {
        site_id: Uuid,
        location: EdgeLocation,
    },
    DeleteLocation {
        site_id: Uuid,
        location_id: Uuid,
    },
    ResetDefaults,
    SetWebServicesEnabled {
        enabled: bool,
    },
}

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
    #[schemars(with = "Option<String>")]
    pub site_id: Option<Uuid>,
    pub site_name: String,
    pub match_kind: EdgeMatchKind,
    pub path: String,
    /// Lower number = higher Nginx evaluation precedence (`1 = Exact`, `2 = PrefixPriority`, `3 = Prefix`, `4 = Fallback /`).
    pub priority_rank: u8,
    pub source: EffectiveRouteSource,
    /// Concise machine-friendly target descriptor.
    pub target_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub inbound_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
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

fn deterministic_uuid(prefix: &str, slot: &str) -> Uuid {
    let hex_digest = nodectl_kernel::digest_bytes(format!("{prefix}:{slot}").as_bytes());
    let mut bytes = [0u8; 16];
    let _ = hex::decode_to_slice(&hex_digest[..32], &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

pub fn seed_edge_site_uuid(slot: &str) -> Uuid {
    deterministic_uuid("nodectl:seed-edge-site:v1", slot)
}

pub fn seed_edge_location_uuid(slot: &str) -> Uuid {
    deterministic_uuid("nodectl:seed-edge-loc:v1", slot)
}

/// Synthesize default `EdgeConfig` from legacy v1 `Config` fields (`website`, `web_services`, `tls`, `node`).
///
/// Idempotent: if `c.edge.materialized_edge` is already `true`, returns `c.edge` verbatim so
/// operator deletions of default sites or locations are never resurrected.
pub fn adapt_legacy_v1_to_edge(c: &Config) -> EdgeConfig {
    if let Some(edge) = &c.edge
        && edge.materialized_edge
    {
        return edge.clone();
    }
    synthesize_default_edge(c)
}

/// Pure synthesis of default sites ignoring `c.edge` (used by `adapt_legacy_v1_to_edge` and `ResetDefaults`).
pub fn synthesize_default_edge(c: &Config) -> EdgeConfig {
    let safe_logs = c.distribution.is_some() || c.serves_web();
    let default_log = if safe_logs {
        EdgeLogPolicy::Safe
    } else {
        EdgeLogPolicy::Standard
    };

    let mut sites = Vec::new();

    // Site 1: Catch-all IP / unknown-SNI default_server
    sites.push(EdgeSite {
        id: seed_edge_site_uuid("ip-default"),
        enabled: true,
        name: "IP Default".into(),
        hostnames: vec!["_".into()],
        certificate_ref: EdgeCertRef::Ip,
        site_kind: EdgeSiteKind::IpDefault,
        attach_shared_inbounds: false,
        http3_alt_svc: c.tls.http3,
        log_policy: default_log,
        locations: vec![EdgeLocation {
            id: seed_edge_location_uuid("ip-root"),
            enabled: true,
            match_kind: EdgeMatchKind::Prefix,
            path: "/".into(),
            backend: EdgeBackend::StaticDir {
                root: c.website.root.clone(),
                file: None,
                index: default_static_index(),
                spa_fallback: true,
                cache_control: None,
                attachment_filename: None,
                max_ranges: None,
                disable_gzip: false,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        }],
    });

    // Site 2: Primary node domain
    let primary_hostnames: Vec<String> = if c.serves_web() {
        c.domains()
            .into_iter()
            .filter(|d| d != &c.node.reality_domain)
            .collect()
    } else {
        c.domains()
    };

    let mut primary_locations = Vec::new();
    if let Some(web) = c.web_services.as_ref().filter(|w| w.enabled) {
        let current_root = format!("{WEB_SERVICES_PUBLIC_ROOT}/current");
        primary_locations.push(EdgeLocation {
            id: seed_edge_location_uuid("netlab-index"),
            enabled: true,
            match_kind: EdgeMatchKind::Exact,
            path: "/".into(),
            backend: EdgeBackend::StaticDir {
                root: current_root.clone(),
                file: Some("index.html".into()),
                index: default_static_index(),
                spa_fallback: false,
                cache_control: None,
                attachment_filename: None,
                max_ranges: None,
                disable_gzip: false,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        });
        primary_locations.push(EdgeLocation {
            id: seed_edge_location_uuid("netlab-css"),
            enabled: true,
            match_kind: EdgeMatchKind::Exact,
            path: "/site.css".into(),
            backend: EdgeBackend::StaticDir {
                root: current_root.clone(),
                file: Some("site.css".into()),
                index: default_static_index(),
                spa_fallback: false,
                cache_control: None,
                attachment_filename: None,
                max_ranges: None,
                disable_gzip: false,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        });
        primary_locations.push(EdgeLocation {
            id: seed_edge_location_uuid("librespeed-page"),
            enabled: true,
            match_kind: EdgeMatchKind::Exact,
            path: "/librespeed/".into(),
            backend: EdgeBackend::StaticDir {
                root: current_root.clone(),
                file: Some("speedtest.html".into()),
                index: default_static_index(),
                spa_fallback: false,
                cache_control: Some("no-store".into()),
                attachment_filename: None,
                max_ranges: None,
                disable_gzip: false,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        });
        primary_locations.push(EdgeLocation {
            id: seed_edge_location_uuid("librespeed-js"),
            enabled: true,
            match_kind: EdgeMatchKind::Exact,
            path: "/librespeed/test.js".into(),
            backend: EdgeBackend::StaticDir {
                root: current_root,
                file: Some("test.js".into()),
                index: default_static_index(),
                spa_fallback: false,
                cache_control: None,
                attachment_filename: None,
                max_ranges: None,
                disable_gzip: false,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        });
        primary_locations.push(EdgeLocation {
            id: seed_edge_location_uuid("librespeed-proxy"),
            enabled: true,
            match_kind: EdgeMatchKind::PrefixPriority,
            path: "/librespeed/".into(),
            backend: EdgeBackend::LoopbackProxy {
                upstream_port: web.librespeed_port,
                protocol: LoopbackProxyProtocol::Http,
                strip_prefix: false,
                websocket: false,
                streaming: true,
                max_body_mib: Some(64),
                read_timeout_secs: Some(60),
                profile: LoopbackProxyProfile::Librespeed,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        });
        primary_locations.push(EdgeLocation {
            id: seed_edge_location_uuid("netlab-testbin"),
            enabled: true,
            match_kind: EdgeMatchKind::Exact,
            path: "/downloads/test.bin".into(),
            backend: EdgeBackend::StaticDir {
                root: WEB_SERVICES_PUBLIC_ROOT.into(),
                file: Some("downloads/test.bin".into()),
                index: default_static_index(),
                spa_fallback: false,
                cache_control: None,
                attachment_filename: Some("test.bin".into()),
                max_ranges: Some(1),
                disable_gzip: true,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        });
    }
    primary_locations.push(EdgeLocation {
        id: seed_edge_location_uuid("primary-root"),
        enabled: true,
        match_kind: EdgeMatchKind::Prefix,
        path: "/".into(),
        backend: EdgeBackend::StaticDir {
            root: c.website.root.clone(),
            file: None,
            index: default_static_index(),
            spa_fallback: true,
            cache_control: None,
            attachment_filename: None,
            max_ranges: None,
            disable_gzip: false,
        },
        custom_headers: vec![],
        ip_allow: vec![],
        ip_deny: vec![],
        gzip_override: None,
    });

    sites.push(EdgeSite {
        id: seed_edge_site_uuid("primary"),
        enabled: true,
        name: if c.serves_web() {
            "Network Lab (Primary)".into()
        } else {
            "Primary Site".into()
        },
        hostnames: primary_hostnames,
        certificate_ref: EdgeCertRef::Domain,
        site_kind: EdgeSiteKind::Primary,
        attach_shared_inbounds: true,
        http3_alt_svc: c.tls.http3,
        log_policy: default_log,
        locations: primary_locations,
    });

    // Site 3: Companion OpenList site on `reality_domain` when `web_services.enabled`
    if let Some(web) = c.web_services.as_ref().filter(|w| w.enabled) {
        sites.push(EdgeSite {
            id: seed_edge_site_uuid("companion-openlist"),
            enabled: true,
            name: "OpenList Companion".into(),
            hostnames: vec![c.node.reality_domain.clone()],
            certificate_ref: EdgeCertRef::Domain,
            site_kind: EdgeSiteKind::Companion,
            attach_shared_inbounds: true,
            http3_alt_svc: c.tls.http3,
            log_policy: EdgeLogPolicy::Safe,
            locations: vec![EdgeLocation {
                id: seed_edge_location_uuid("openlist-root"),
                enabled: true,
                match_kind: EdgeMatchKind::Prefix,
                path: "/".into(),
                backend: EdgeBackend::LoopbackProxy {
                    upstream_port: web.openlist_port,
                    protocol: LoopbackProxyProtocol::Http,
                    strip_prefix: false,
                    websocket: false,
                    streaming: true,
                    max_body_mib: Some(0),
                    read_timeout_secs: Some(3600),
                    profile: LoopbackProxyProfile::Openlist,
                },
                custom_headers: vec![],
                ip_allow: vec![],
                ip_deny: vec![],
                gzip_override: None,
            }],
        });
    }

    EdgeConfig {
        materialized_edge: false,
        sites,
    }
}

/// Idempotently materialize default `EdgeSite` rows into `c.edge` and set `materialized_edge = true`.
pub fn materialize_legacy_v1_into_edge(c: &mut Config) {
    if c.edge.as_ref().is_some_and(|e| e.materialized_edge) {
        return;
    }
    let mut edge = adapt_legacy_v1_to_edge(c);
    edge.materialized_edge = true;
    c.edge = Some(edge);
}

/// Apply atomic `EdgeEdit` operations sequentially against the materialized `EdgeConfig`.
pub fn apply_edge_edits(c: &mut Config, edits: &[EdgeEdit]) -> Result<(), DomainError> {
    if edits.is_empty() || edits.len() > 32 {
        return Err(DomainError::validation(
            "edits must contain between 1 and 32 operations",
        ));
    }
    materialize_legacy_v1_into_edge(c);

    for edit in edits {
        match edit {
            EdgeEdit::UpsertSite { site } => {
                let edge = c.edge.as_mut().expect("materialized edge");
                if let Some(existing) = edge.sites.iter_mut().find(|s| s.id == site.id) {
                    *existing = site.clone();
                } else {
                    edge.sites.push(site.clone());
                }
            }
            EdgeEdit::DeleteSite { id } => {
                let edge = c.edge.as_mut().expect("materialized edge");
                let before = edge.sites.len();
                edge.sites.retain(|s| s.id != *id);
                if edge.sites.len() == before {
                    return Err(DomainError::new(
                        ErrorCode::NotFound,
                        format!("edge site {id} not found"),
                    ));
                }
            }
            EdgeEdit::ToggleSite { id, enabled } => {
                let edge = c.edge.as_mut().expect("materialized edge");
                let site = edge.sites.iter_mut().find(|s| s.id == *id).ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, format!("edge site {id} not found"))
                })?;
                site.enabled = *enabled;
            }
            EdgeEdit::ReorderSites { order } => {
                let edge = c.edge.as_mut().expect("materialized edge");
                let mut by_id: BTreeMap<Uuid, EdgeSite> =
                    edge.sites.drain(..).map(|s| (s.id, s)).collect();
                let mut reordered = Vec::with_capacity(by_id.len());
                for id in order {
                    if let Some(site) = by_id.remove(id) {
                        reordered.push(site);
                    }
                }
                // Append any remaining sites not listed in `order` in deterministic UUID order.
                reordered.extend(by_id.into_values());
                edge.sites = reordered;
            }
            EdgeEdit::UpsertLocation { site_id, location } => {
                let edge = c.edge.as_mut().expect("materialized edge");
                let site = edge
                    .sites
                    .iter_mut()
                    .find(|s| s.id == *site_id)
                    .ok_or_else(|| {
                        DomainError::new(
                            ErrorCode::NotFound,
                            format!("edge site {site_id} not found"),
                        )
                    })?;
                if let Some(existing) = site.locations.iter_mut().find(|l| l.id == location.id) {
                    *existing = location.clone();
                } else {
                    site.locations.push(location.clone());
                }
            }
            EdgeEdit::DeleteLocation {
                site_id,
                location_id,
            } => {
                let edge = c.edge.as_mut().expect("materialized edge");
                let site = edge
                    .sites
                    .iter_mut()
                    .find(|s| s.id == *site_id)
                    .ok_or_else(|| {
                        DomainError::new(
                            ErrorCode::NotFound,
                            format!("edge site {site_id} not found"),
                        )
                    })?;
                let before = site.locations.len();
                site.locations.retain(|l| l.id != *location_id);
                if site.locations.len() == before {
                    return Err(DomainError::new(
                        ErrorCode::NotFound,
                        format!("edge location {location_id} not found"),
                    ));
                }
            }
            EdgeEdit::ResetDefaults => {
                let mut fresh = synthesize_default_edge(c);
                fresh.materialized_edge = true;
                c.edge = Some(fresh);
            }
            EdgeEdit::SetWebServicesEnabled { enabled } => {
                let mut ws = c
                    .web_services
                    .clone()
                    .unwrap_or_else(|| WebServices::default_managed(*enabled));
                ws.enabled = *enabled;
                c.web_services = Some(ws);
            }
        }
    }
    Ok(())
}

pub fn match_priority_rank(match_kind: EdgeMatchKind, path: &str) -> u8 {
    match match_kind {
        EdgeMatchKind::Exact => 1,
        EdgeMatchKind::PrefixPriority => 2,
        EdgeMatchKind::Prefix if path == "/" => 4,
        EdgeMatchKind::Prefix => 3,
    }
}

fn summarize_backend(backend: &EdgeBackend) -> String {
    match backend {
        EdgeBackend::StaticDir { root, file, .. } => match file {
            Some(f) => format!("{root}/{f}"),
            None => root.clone(),
        },
        EdgeBackend::LoopbackProxy {
            upstream_port,
            protocol,
            profile,
            ..
        } => match profile {
            LoopbackProxyProfile::Standard => match protocol {
                LoopbackProxyProtocol::Http => format!("127.0.0.1:{upstream_port}"),
                LoopbackProxyProtocol::Https => format!("https://127.0.0.1:{upstream_port}"),
                LoopbackProxyProtocol::Grpc => format!("grpc://127.0.0.1:{upstream_port}"),
            },
            LoopbackProxyProfile::Librespeed => {
                format!("127.0.0.1:{upstream_port} (librespeed)")
            }
            LoopbackProxyProfile::Openlist => format!("127.0.0.1:{upstream_port} (openlist)"),
        },
        EdgeBackend::Redirect { status, target_url } => format!("{status} -> {target_url}"),
        EdgeBackend::Status { code, .. } => format!("status:{code}"),
    }
}

/// Compute the deterministic precedence-ordered port-443/80 effective route map and conflict list.
pub fn compute_effective_443_routes(c: &Config) -> Effective443RouteMap {
    let edge = adapt_legacy_v1_to_edge(c);
    let catalogue = adapt_legacy_v1_to_catalogue(c);
    let configured_domains: BTreeSet<String> = c.domains().into_iter().collect();

    let mut routes = Vec::new();
    let mut conflicts = Vec::new();

    // 1. Implicit port-80 ACME challenge route
    routes.push(Effective443Route {
        hostname: "_".into(),
        site_id: None,
        site_name: "HTTP-80 ACME".into(),
        match_kind: EdgeMatchKind::PrefixPriority,
        path: "/.well-known/acme-challenge/".into(),
        priority_rank: 2,
        source: EffectiveRouteSource::SystemAcme,
        target_summary: "/var/www/acme".into(),
        inbound_id: None,
        location_id: None,
        locked: true,
        enabled: true,
    });

    // 2. Optional auth_portal 421 sinkhole
    if let Some(auth_host) = c.auth_domain() {
        routes.push(Effective443Route {
            hostname: auth_host,
            site_id: None,
            site_name: "Auth Portal Sinkhole".into(),
            match_kind: EdgeMatchKind::Prefix,
            path: "/".into(),
            priority_rank: 4,
            source: EffectiveRouteSource::SystemAuthPortal,
            target_summary: "ssl_reject_handshake / 421".into(),
            inbound_id: None,
            location_id: None,
            locked: true,
            enabled: true,
        });
    }

    // Collect enabled SharedHttps inbounds
    let shared_inbounds: Vec<(Uuid, &crate::catalogue::Inbound)> = catalogue
        .inbounds
        .iter()
        .filter(|(_, ib)| ib.enabled && ib.uses_nginx())
        .map(|(id, ib)| (*id, ib))
        .collect();

    let mut seen_hostnames: BTreeMap<String, String> = BTreeMap::new();
    let mut has_enabled_primary_for_domain = false;
    let mut any_site_attaches_shared_inbounds = false;

    for site in &edge.sites {
        if site.enabled {
            if site.site_kind == EdgeSiteKind::Primary
                && site.hostnames.iter().any(|h| h == &c.node.domain)
            {
                has_enabled_primary_for_domain = true;
            }
            if site.attach_shared_inbounds {
                any_site_attaches_shared_inbounds = true;
            }
        }

        let display_hosts: Vec<String> = if site.hostnames.is_empty() {
            vec!["<unassigned>".into()]
        } else {
            site.hostnames.clone()
        };

        for host in &display_hosts {
            if site.enabled && site.site_kind != EdgeSiteKind::IpDefault {
                if let Some(prev_site) = seen_hostnames.insert(host.clone(), site.name.clone()) {
                    conflicts.push(RouteConflict {
                        severity: RouteConflictSeverity::Error,
                        kind: RouteConflictKind::DuplicateHostname,
                        hostname: host.clone(),
                        path: "/".into(),
                        source_a: prev_site,
                        source_b: site.name.clone(),
                        detail_code: "edge.conflict.duplicate_hostname".into(),
                    });
                }
                if site.site_kind == EdgeSiteKind::Custom
                    && site.certificate_ref == EdgeCertRef::Domain
                    && !configured_domains.contains(host)
                {
                    conflicts.push(RouteConflict {
                        severity: RouteConflictSeverity::Warning,
                        kind: RouteConflictKind::CertificateMismatch,
                        hostname: host.clone(),
                        path: "/".into(),
                        source_a: site.name.clone(),
                        source_b: "tls.domain_cert_dir".into(),
                        detail_code: "edge.conflict.certificate_mismatch".into(),
                    });
                }
            }

            // Tier-1 /nc/ console route on Primary site
            if site.site_kind == EdgeSiteKind::Primary && c.shared_console {
                routes.push(Effective443Route {
                    hostname: host.clone(),
                    site_id: Some(site.id),
                    site_name: site.name.clone(),
                    match_kind: EdgeMatchKind::PrefixPriority,
                    path: "/nc/".into(),
                    priority_rank: 2,
                    source: EffectiveRouteSource::SystemConsole,
                    target_summary: "127.0.0.1:9080 (nodectl-admin)".into(),
                    inbound_id: None,
                    location_id: None,
                    locked: true,
                    enabled: site.enabled,
                });
            }

            // Tier-1 /nodes/ distribution route
            if c.distribution.is_some()
                && matches!(
                    site.site_kind,
                    EdgeSiteKind::Primary | EdgeSiteKind::Companion | EdgeSiteKind::IpDefault
                )
            {
                routes.push(Effective443Route {
                    hostname: host.clone(),
                    site_id: Some(site.id),
                    site_name: site.name.clone(),
                    match_kind: EdgeMatchKind::PrefixPriority,
                    path: "/nodes/".into(),
                    priority_rank: 2,
                    source: EffectiveRouteSource::SystemShare,
                    target_summary: if c.distributes() && site.site_kind != EdgeSiteKind::IpDefault
                    {
                        "unix:/run/nodectl-share/api.sock".into()
                    } else {
                        "status:404".into()
                    },
                    inbound_id: None,
                    location_id: None,
                    locked: true,
                    enabled: site.enabled,
                });
            }

            // SharedHttps UDS inbound routes
            if site.attach_shared_inbounds {
                for (ib_id, ib) in &shared_inbounds {
                    let match_kind = match ib.checked_stack().map(|s| s.transport) {
                        Some(crate::catalogue::Transport::Xhttp) => EdgeMatchKind::PrefixPriority,
                        _ => EdgeMatchKind::Exact,
                    };
                    let sock = ib
                        .uds_socket
                        .clone()
                        .unwrap_or_else(|| format!("/tmp/nodectl-ib-{}.sock", ib_id.simple()));
                    routes.push(Effective443Route {
                        hostname: host.clone(),
                        site_id: Some(site.id),
                        site_name: site.name.clone(),
                        match_kind,
                        path: ib.path.clone(),
                        priority_rank: match_priority_rank(match_kind, &ib.path),
                        source: EffectiveRouteSource::SharedInbound,
                        target_summary: format!("unix:{sock}"),
                        inbound_id: Some(*ib_id),
                        location_id: None,
                        locked: true,
                        enabled: site.enabled && ib.enabled,
                    });
                }
            }

            // User / materialized EdgeLocations
            let mut seen_loc_keys: BTreeSet<(u8, String)> = BTreeSet::new();
            for loc in &site.locations {
                let rank = match_priority_rank(loc.match_kind, &loc.path);
                let source = if loc.match_kind == EdgeMatchKind::Prefix && loc.path == "/" {
                    EffectiveRouteSource::SiteDefaultFallback
                } else {
                    EffectiveRouteSource::EdgeLocation
                };
                routes.push(Effective443Route {
                    hostname: host.clone(),
                    site_id: Some(site.id),
                    site_name: site.name.clone(),
                    match_kind: loc.match_kind,
                    path: loc.path.clone(),
                    priority_rank: rank,
                    source,
                    target_summary: summarize_backend(&loc.backend),
                    inbound_id: None,
                    location_id: Some(loc.id),
                    locked: false,
                    enabled: site.enabled && loc.enabled,
                });

                if !site.enabled || !loc.enabled {
                    continue;
                }

                // Duplicate exact (match_kind, path) within same site
                let mk_ord = match loc.match_kind {
                    EdgeMatchKind::Exact => 1,
                    EdgeMatchKind::PrefixPriority => 2,
                    EdgeMatchKind::Prefix => 3,
                };
                if !seen_loc_keys.insert((mk_ord, loc.path.clone())) {
                    conflicts.push(RouteConflict {
                        severity: RouteConflictSeverity::Error,
                        kind: RouteConflictKind::PathShadowed,
                        hostname: host.clone(),
                        path: loc.path.clone(),
                        source_a: site.name.clone(),
                        source_b: format!("location:{}", loc.id),
                        detail_code: "edge.conflict.path_shadowed".into(),
                    });
                }

                // Reserved path collisions (fallback `/` does not collide with longer system prefixes)
                if loc.path != "/" {
                    if config::overlap(&loc.path, "/.well-known/") {
                        conflicts.push(RouteConflict {
                            severity: RouteConflictSeverity::Error,
                            kind: RouteConflictKind::ReservedPathCollision,
                            hostname: host.clone(),
                            path: loc.path.clone(),
                            source_a: "system:acme".into(),
                            source_b: format!("location:{}", loc.id),
                            detail_code: "edge.conflict.reserved_well_known".into(),
                        });
                    }
                    if c.shared_console
                        && site.site_kind == EdgeSiteKind::Primary
                        && config::overlap(&loc.path, "/nc/")
                    {
                        conflicts.push(RouteConflict {
                            severity: RouteConflictSeverity::Error,
                            kind: RouteConflictKind::ReservedPathCollision,
                            hostname: host.clone(),
                            path: loc.path.clone(),
                            source_a: "system:console".into(),
                            source_b: format!("location:{}", loc.id),
                            detail_code: "edge.conflict.reserved_console".into(),
                        });
                    }
                    if c.distribution.is_some()
                        && matches!(
                            site.site_kind,
                            EdgeSiteKind::Primary
                                | EdgeSiteKind::Companion
                                | EdgeSiteKind::IpDefault
                        )
                        && config::overlap(&loc.path, "/nodes/")
                    {
                        conflicts.push(RouteConflict {
                            severity: RouteConflictSeverity::Error,
                            kind: RouteConflictKind::ReservedPathCollision,
                            hostname: host.clone(),
                            path: loc.path.clone(),
                            source_a: "system:share".into(),
                            source_b: format!("location:{}", loc.id),
                            detail_code: "edge.conflict.reserved_nodes".into(),
                        });
                    }
                    if site.attach_shared_inbounds {
                        for (ib_id, ib) in &shared_inbounds {
                            if config::overlap(&loc.path, &ib.path) {
                                conflicts.push(RouteConflict {
                                    severity: RouteConflictSeverity::Error,
                                    kind: RouteConflictKind::PathShadowed,
                                    hostname: host.clone(),
                                    path: loc.path.clone(),
                                    source_a: format!("inbound:{ib_id}"),
                                    source_b: format!("location:{}", loc.id),
                                    detail_code: "edge.conflict.shared_inbound_collision".into(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    if c.shared_console && !has_enabled_primary_for_domain {
        conflicts.push(RouteConflict {
            severity: RouteConflictSeverity::Error,
            kind: RouteConflictKind::MissingPrimarySite,
            hostname: c.node.domain.clone(),
            path: "/nc/".into(),
            source_a: "system:console".into(),
            source_b: "edge.sites".into(),
            detail_code: "edge.conflict.missing_primary_site".into(),
        });
    }

    if !shared_inbounds.is_empty() && !any_site_attaches_shared_inbounds {
        conflicts.push(RouteConflict {
            severity: RouteConflictSeverity::Warning,
            kind: RouteConflictKind::OrphanedSharedInbound,
            hostname: c.node.domain.clone(),
            path: "/".into(),
            source_a: "catalogue.inbounds".into(),
            source_b: "edge.sites".into(),
            detail_code: "edge.conflict.orphaned_shared_inbound".into(),
        });
    }

    // Deterministic sort: hostname asc, priority_rank asc, longer path first, source order
    routes.sort_by(|a, b| {
        a.hostname
            .cmp(&b.hostname)
            .then_with(|| a.priority_rank.cmp(&b.priority_rank))
            .then_with(|| b.path.len().cmp(&a.path.len()))
            .then_with(|| a.path.cmp(&b.path))
    });

    Effective443RouteMap {
        https_port: c.ports.https,
        http_port: c.ports.http,
        routes,
        conflicts,
    }
}

fn is_safe_edge_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|seg| seg == "." || seg == "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

fn is_safe_relative_file(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= 256
        && !file.starts_with('/')
        && !file.contains("//")
        && !file.split('/').any(|seg| seg == "." || seg == "..")
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

fn is_safe_basename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn is_safe_cache_control(cc: &str) -> bool {
    !cc.is_empty()
        && cc.len() <= 96
        && cc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b",= -".contains(&b))
}

fn is_safe_redirect_url(url: &str) -> bool {
    !url.is_empty()
        && url.len() <= 512
        && (url.starts_with("https://") || url.starts_with('/'))
        && url
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !b";{}\"'\\$".contains(&b))
}

fn is_safe_status_body(body: &str) -> bool {
    body.len() <= 256
        && !body.chars().any(char::is_control)
        && !body.bytes().any(|b| b"'\";{}$\\".contains(&b))
}

fn is_safe_response_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "connection" | "transfer-encoding" | "content-length"
        )
}

fn is_safe_response_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !b";{}\r\n$'\"\\".contains(&b))
}

/// Validate `Config.edge` using the active `SafetyPolicy`.
pub fn validate_edge(c: &Config, policy: &SafetyPolicy) -> Result<(), DomainError> {
    let Some(edge) = &c.edge else {
        return Ok(());
    };

    if edge.sites.len() > EDGE_MAX_SITES {
        return Err(DomainError::validation(format!(
            "edge sites exceed maximum limit ({EDGE_MAX_SITES})"
        )));
    }

    let catalogue = adapt_legacy_v1_to_catalogue(c);
    let mut dedicated_tcp_ports: BTreeSet<u16> = BTreeSet::from([c.ports.http, c.ports.https]);
    for ib in catalogue.inbounds.values() {
        if ib.enabled
            && let Some(stack) = ib.checked_stack()
            && stack.listener == Listener::Dedicated
            && !stack.uses_udp_socket()
        {
            dedicated_tcp_ports.insert(ib.port);
        }
    }

    let auth_host = c.auth_domain();
    let mut seen_site_ids = BTreeSet::new();
    let mut enabled_ip_default_count = 0usize;

    for site in &edge.sites {
        if !seen_site_ids.insert(site.id) {
            return Err(DomainError::validation("duplicate edge site id"));
        }
        let trimmed_name = site.name.trim();
        if trimmed_name.is_empty()
            || trimmed_name.len() > 80
            || trimmed_name.chars().any(char::is_control)
        {
            return Err(DomainError::validation("invalid edge site name"));
        }
        if site.hostnames.is_empty() || site.hostnames.len() > EDGE_MAX_HOSTNAMES_PER_SITE {
            return Err(DomainError::validation(
                "edge site must declare 1..=32 hostnames",
            ));
        }
        if site.site_kind == EdgeSiteKind::IpDefault {
            if site.hostnames != ["_"] {
                return Err(DomainError::validation(
                    "ip-default edge site must use hostnames [\"_\"]",
                ));
            }
            if site.enabled {
                enabled_ip_default_count += 1;
                if enabled_ip_default_count > 1 {
                    return Err(DomainError::validation(
                        "at most one enabled ip-default edge site is permitted",
                    ));
                }
            }
        } else {
            let mut site_hosts = BTreeSet::new();
            for host in &site.hostnames {
                if !config::domain(host) {
                    return Err(DomainError::validation(format!(
                        "invalid edge site hostname: {host}"
                    )));
                }
                if auth_host.as_deref() == Some(host.as_str()) {
                    return Err(DomainError::validation(
                        "edge site cannot claim auth_portal hostname",
                    ));
                }
                if !site_hosts.insert(host.as_str()) {
                    return Err(DomainError::validation(format!(
                        "duplicate hostname `{host}` within edge site"
                    )));
                }
            }
        }

        if site.locations.len() > EDGE_MAX_LOCATIONS_PER_SITE {
            return Err(DomainError::validation(format!(
                "edge site locations exceed maximum limit ({EDGE_MAX_LOCATIONS_PER_SITE})"
            )));
        }

        let mut seen_loc_ids = BTreeSet::new();
        for loc in &site.locations {
            if !seen_loc_ids.insert(loc.id) {
                return Err(DomainError::validation("duplicate edge location id"));
            }
            if !is_safe_edge_path(&loc.path) {
                return Err(DomainError::validation(format!(
                    "unsafe edge location path: {}",
                    loc.path
                )));
            }
            if loc.custom_headers.len() > EDGE_MAX_CUSTOM_HEADERS_PER_LOCATION {
                return Err(DomainError::validation(format!(
                    "edge location custom_headers exceed maximum limit ({EDGE_MAX_CUSTOM_HEADERS_PER_LOCATION})"
                )));
            }
            for hdr in &loc.custom_headers {
                if !is_safe_response_header_name(&hdr.name) {
                    return Err(DomainError::validation(format!(
                        "unsafe edge location response header name: {}",
                        hdr.name
                    )));
                }
                if !is_safe_response_header_value(&hdr.value) {
                    return Err(DomainError::validation(format!(
                        "unsafe edge location response header value for {}",
                        hdr.name
                    )));
                }
            }
            if loc.ip_allow.len() > EDGE_MAX_IP_RULES_PER_LOCATION {
                return Err(DomainError::validation(format!(
                    "edge location ip_allow exceeds maximum limit ({EDGE_MAX_IP_RULES_PER_LOCATION})"
                )));
            }
            for cidr in &loc.ip_allow {
                if egress::read_cidr(cidr).is_none() {
                    return Err(DomainError::validation(format!(
                        "invalid edge location ip_allow CIDR: {cidr}"
                    )));
                }
            }
            if loc.ip_deny.len() > EDGE_MAX_IP_RULES_PER_LOCATION {
                return Err(DomainError::validation(format!(
                    "edge location ip_deny exceeds maximum limit ({EDGE_MAX_IP_RULES_PER_LOCATION})"
                )));
            }
            for entry in &loc.ip_deny {
                if entry != "all" && egress::read_cidr(entry).is_none() {
                    return Err(DomainError::validation(format!(
                        "invalid edge location ip_deny entry: {entry}"
                    )));
                }
            }

            match &loc.backend {
                EdgeBackend::StaticDir {
                    root,
                    file,
                    index,
                    cache_control,
                    attachment_filename,
                    ..
                } => {
                    if !config::abs_path(root)
                        || (root != "/var/www" && !root.starts_with(ALLOWED_STATIC_ROOT_PREFIX))
                    {
                        return Err(DomainError::policy(
                            ErrorCode::ImmutableBoundary,
                            "static_dir root must stay strictly under /var/www/",
                        ));
                    }
                    let mut protected_paths: Vec<&str> = vec![
                        c.tls.domain_cert_dir.as_str(),
                        c.tls.ip_cert_dir.as_str(),
                        c.warp.config_file.as_str(),
                        "/etc",
                        "/var/lib/dmit-node",
                    ];
                    if let Some(cn) = &c.cn_warp {
                        protected_paths.push(cn.config_file.as_str());
                        protected_paths.push(cn.geodata_dir.as_str());
                    }
                    if let Some(web) = &c.web_services {
                        protected_paths.push(web.openlist_data_dir.as_str());
                        protected_paths.push(web.openlist_files_dir.as_str());
                    }
                    if protected_paths.iter().any(|p| config::overlap(root, p)) {
                        return Err(DomainError::policy(
                            ErrorCode::ImmutableBoundary,
                            "static_dir root overlaps protected host path",
                        ));
                    }
                    if let Some(f) = file {
                        if loc.match_kind != EdgeMatchKind::Exact {
                            return Err(DomainError::validation(
                                "static_dir.file is only permitted with exact match_kind",
                            ));
                        }
                        if !is_safe_relative_file(f) {
                            return Err(DomainError::validation("unsafe static_dir.file path"));
                        }
                    } else if loc.match_kind != EdgeMatchKind::Exact
                        && loc.path != "/"
                        && !loc.path.ends_with('/')
                    {
                        return Err(DomainError::validation(
                            "prefix static_dir path (other than /) must end with /",
                        ));
                    }
                    if !is_safe_basename(index) {
                        return Err(DomainError::validation("unsafe static_dir.index filename"));
                    }
                    if let Some(cc) = cache_control
                        && !is_safe_cache_control(cc)
                    {
                        return Err(DomainError::validation("unsafe cache_control header value"));
                    }
                    if let Some(att) = attachment_filename
                        && !is_safe_basename(att)
                    {
                        return Err(DomainError::validation("unsafe attachment_filename"));
                    }
                }
                EdgeBackend::LoopbackProxy {
                    upstream_port,
                    protocol,
                    read_timeout_secs,
                    profile,
                    ..
                } => {
                    if *profile != LoopbackProxyProfile::Standard
                        && *protocol != LoopbackProxyProtocol::Http
                    {
                        return Err(DomainError::validation(
                            "loopback_proxy protocol override is only supported on standard profile",
                        ));
                    }
                    if *profile == LoopbackProxyProfile::Openlist
                        && loc.match_kind == EdgeMatchKind::Exact
                    {
                        return Err(DomainError::validation(
                            "loopback_proxy openlist profile cannot use exact match_kind",
                        ));
                    }
                    if *upstream_port < 1024 {
                        return Err(DomainError::validation(
                            "loopback_proxy upstream_port must be >= 1024",
                        ));
                    }
                    if *upstream_port == 10085 || policy.reserved_ports.contains(upstream_port) {
                        return Err(DomainError::policy(
                            ErrorCode::ReservedPort,
                            format!("loopback_proxy port {upstream_port} is reserved"),
                        ));
                    }
                    if dedicated_tcp_ports.contains(upstream_port) {
                        return Err(DomainError::validation(format!(
                            "loopback_proxy port {upstream_port} collides with an active listener port"
                        )));
                    }
                    if let Some(t) = read_timeout_secs
                        && !(5..=3600).contains(t)
                    {
                        return Err(DomainError::validation(
                            "loopback_proxy read_timeout_secs must be within 5..=3600",
                        ));
                    }
                }
                EdgeBackend::Redirect { status, target_url } => {
                    if !matches!(status, 301 | 302 | 307 | 308) {
                        return Err(DomainError::validation(
                            "redirect status must be 301, 302, 307, or 308",
                        ));
                    }
                    if !is_safe_redirect_url(target_url) {
                        return Err(DomainError::validation(
                            "redirect target_url must be a safe https:// or / URL",
                        ));
                    }
                }
                EdgeBackend::Status {
                    code,
                    body,
                    content_type,
                } => {
                    if !matches!(code, 200 | 204 | 403 | 404 | 410 | 421 | 451 | 503) {
                        return Err(DomainError::validation("unsupported status response code"));
                    }
                    if let Some(b) = body
                        && !is_safe_status_body(b)
                    {
                        return Err(DomainError::validation("unsafe status response body"));
                    }
                    if let Some(ct) = content_type
                        && !matches!(ct.as_str(), "text/plain" | "text/html" | "application/json")
                    {
                        return Err(DomainError::validation(
                            "status content_type must be text/plain, text/html, or application/json",
                        ));
                    }
                }
            }
        }
    }

    let route_map = compute_effective_443_routes(c);
    if let Some(err_conflict) = route_map
        .conflicts
        .iter()
        .find(|cf| cf.severity == RouteConflictSeverity::Error)
    {
        return Err(DomainError::validation(format!(
            "edge route conflict ({}) on {} {}",
            err_conflict.detail_code, err_conflict.hostname, err_conflict.path
        )));
    }

    Ok(())
}

/// Convenience wrapper validating `Config.edge` against `c.effective_policy()`.
pub fn validate_edge_config(c: &Config) -> Result<(), DomainError> {
    validate_edge(c, &c.effective_policy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        Clients, Distribution, Node, Ports, Reality, Runtime, Tls, Transport, Warp, WebServices,
        Website, Ws, Xhttp,
    };

    fn sample_cfg(web_services: bool) -> Config {
        Config {
            schema_version: 1,
            node: Node {
                domain: "speedtest.example.com".into(),
                aliases: vec![],
                reality_domain: "files.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: "2001:db8::10".into(),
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
                domain_cert_dir: "/etc/ssl/dmit/domain".into(),
                ip_cert_dir: "/etc/ssl/dmit/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec!["/.well-known/".into()],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: BTreeMap::from([("chrome".into(), 5)]),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: Some(Distribution {
                enabled: true,
                ..Default::default()
            }),
            cn_warp: None,
            web_services: web_services.then(|| WebServices::default_managed(true)),
            management: None,
            auth_portal: None,
            shared_console: true,
            preset: Some("dmit".into()),
            policy: None,
            edge: None,
            xray: None,
        }
    }

    #[test]
    fn adapt_and_materialize_idempotency_and_no_resurrection() {
        let mut cfg = sample_cfg(true);
        let first = adapt_legacy_v1_to_edge(&cfg);
        assert_eq!(first.sites.len(), 3);
        assert!(!first.materialized_edge);

        materialize_legacy_v1_into_edge(&mut cfg);
        let materialized = cfg.edge.clone().unwrap();
        assert!(materialized.materialized_edge);
        assert_eq!(materialized.sites.len(), 3);
        validate_edge_config(&cfg).expect("materialized default edge must validate");

        // Second materialize call is a no-op
        let companion_id = seed_edge_site_uuid("companion-openlist");
        apply_edge_edits(&mut cfg, &[EdgeEdit::DeleteSite { id: companion_id }]).unwrap();
        assert_eq!(cfg.edge.as_ref().unwrap().sites.len(), 2);

        materialize_legacy_v1_into_edge(&mut cfg);
        let adapted_after_delete = adapt_legacy_v1_to_edge(&cfg);
        assert_eq!(
            adapted_after_delete.sites.len(),
            2,
            "deleted default companion site must never resurrect"
        );
        assert!(
            !adapted_after_delete
                .sites
                .iter()
                .any(|s| s.id == companion_id)
        );
    }

    #[test]
    fn rejects_path_traversal_reserved_port_injection_and_route_collisions() {
        let mut cfg = sample_cfg(false);
        materialize_legacy_v1_into_edge(&mut cfg);
        let primary_id = seed_edge_site_uuid("primary");

        // 1. StaticDir outside /var/www/
        let mut bad_root = cfg.clone();
        apply_edge_edits(
            &mut bad_root,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::Prefix,
                    path: "/leak/".into(),
                    backend: EdgeBackend::StaticDir {
                        root: "/etc/shadow".into(),
                        file: None,
                        index: "index.html".into(),
                        spa_fallback: false,
                        cache_control: None,
                        attachment_filename: None,
                        max_ranges: None,
                        disable_gzip: false,
                    },
                    custom_headers: vec![],
                    ip_allow: vec![],
                    ip_deny: vec![],
                    gzip_override: None,
                },
            }],
        )
        .unwrap();
        assert_eq!(
            validate_edge_config(&bad_root).unwrap_err().code,
            ErrorCode::ImmutableBoundary
        );

        // 2. Path traversal in StaticDir root
        let mut bad_trav = cfg.clone();
        apply_edge_edits(
            &mut bad_trav,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::Prefix,
                    path: "/trav/".into(),
                    backend: EdgeBackend::StaticDir {
                        root: "/var/www/../etc".into(),
                        file: None,
                        index: "index.html".into(),
                        spa_fallback: false,
                        cache_control: None,
                        attachment_filename: None,
                        max_ranges: None,
                        disable_gzip: false,
                    },
                    custom_headers: vec![],
                    ip_allow: vec![],
                    ip_deny: vec![],
                    gzip_override: None,
                },
            }],
        )
        .unwrap();
        assert!(validate_edge_config(&bad_trav).is_err());

        // 3. Reserved port 9080
        let mut bad_port = cfg.clone();
        apply_edge_edits(
            &mut bad_port,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::PrefixPriority,
                    path: "/admin-proxy/".into(),
                    backend: EdgeBackend::LoopbackProxy {
                        upstream_port: 9080,
                        protocol: LoopbackProxyProtocol::Http,
                        strip_prefix: false,
                        websocket: false,
                        streaming: false,
                        max_body_mib: None,
                        read_timeout_secs: None,
                        profile: LoopbackProxyProfile::Standard,
                    },
                    custom_headers: vec![],
                    ip_allow: vec![],
                    ip_deny: vec![],
                    gzip_override: None,
                },
            }],
        )
        .unwrap();
        assert_eq!(
            validate_edge_config(&bad_port).unwrap_err().code,
            ErrorCode::ReservedPort
        );

        // 4. Semicolon/brace directive injection in path
        let mut bad_inj = cfg.clone();
        apply_edge_edits(
            &mut bad_inj,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::Exact,
                    path: "/ok; } server { return 200".into(),
                    backend: EdgeBackend::Status {
                        code: 200,
                        body: None,
                        content_type: None,
                    },
                    custom_headers: vec![],
                    ip_allow: vec![],
                    ip_deny: vec![],
                    gzip_override: None,
                },
            }],
        )
        .unwrap();
        assert!(validate_edge_config(&bad_inj).is_err());

        // 5. Collision with /nc/ console route
        let mut bad_nc = cfg.clone();
        apply_edge_edits(
            &mut bad_nc,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::PrefixPriority,
                    path: "/nc/custom".into(),
                    backend: EdgeBackend::Status {
                        code: 404,
                        body: None,
                        content_type: None,
                    },
                    custom_headers: vec![],
                    ip_allow: vec![],
                    ip_deny: vec![],
                    gzip_override: None,
                },
            }],
        )
        .unwrap();
        let map = compute_effective_443_routes(&bad_nc);
        assert!(map.conflicts.iter().any(|c| {
            c.severity == RouteConflictSeverity::Error
                && c.kind == RouteConflictKind::ReservedPathCollision
                && c.detail_code == "edge.conflict.reserved_console"
        }));
        assert!(validate_edge_config(&bad_nc).is_err());

        // 6. Collision with SharedHttps XHTTP inbound path
        let mut bad_ib = cfg.clone();
        apply_edge_edits(
            &mut bad_ib,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::PrefixPriority,
                    path: "/assets/modules/6b91d4e8a37fc205/stream/sub".into(),
                    backend: EdgeBackend::Status {
                        code: 404,
                        body: None,
                        content_type: None,
                    },
                    custom_headers: vec![],
                    ip_allow: vec![],
                    ip_deny: vec![],
                    gzip_override: None,
                },
            }],
        )
        .unwrap();
        let map_ib = compute_effective_443_routes(&bad_ib);
        assert!(map_ib.conflicts.iter().any(|c| {
            c.severity == RouteConflictSeverity::Error
                && c.kind == RouteConflictKind::PathShadowed
                && c.detail_code == "edge.conflict.shared_inbound_collision"
        }));
        assert!(validate_edge_config(&bad_ib).is_err());
    }

    #[test]
    fn validates_custom_headers_ip_rules_gzip_and_proxy_protocol_with_negative_controls() {
        let mut cfg = sample_cfg(false);
        materialize_legacy_v1_into_edge(&mut cfg);
        let primary_id = seed_edge_site_uuid("primary");

        // Valid location with all typed controls
        let mut good = cfg.clone();
        apply_edge_edits(
            &mut good,
            &[EdgeEdit::UpsertLocation {
                site_id: primary_id,
                location: EdgeLocation {
                    id: Uuid::new_v4(),
                    enabled: true,
                    match_kind: EdgeMatchKind::PrefixPriority,
                    path: "/grpc-api/".into(),
                    backend: EdgeBackend::LoopbackProxy {
                        upstream_port: 18080,
                        protocol: LoopbackProxyProtocol::Grpc,
                        strip_prefix: false,
                        websocket: false,
                        streaming: false,
                        max_body_mib: Some(16),
                        read_timeout_secs: Some(30),
                        profile: LoopbackProxyProfile::Standard,
                    },
                    custom_headers: vec![
                        EdgeResponseHeader {
                            name: "X-Frame-Options".into(),
                            value: "DENY".into(),
                        },
                        EdgeResponseHeader {
                            name: "X-Robots-Tag".into(),
                            value: "noindex, nofollow".into(),
                        },
                    ],
                    ip_allow: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
                    ip_deny: vec!["198.51.100.1".into(), "all".into()],
                    gzip_override: Some(false),
                },
            }],
        )
        .unwrap();
        validate_edge_config(&good).expect("valid typed location controls must pass");

        // Negative controls: forbidden header names
        for bad_name in [
            "",
            "Host",
            "host",
            "Connection",
            "Transfer-Encoding",
            "Content-Length",
            "X_Underscore",
            "X;Inject",
            "X Space",
        ] {
            let mut bad = cfg.clone();
            apply_edge_edits(
                &mut bad,
                &[EdgeEdit::UpsertLocation {
                    site_id: primary_id,
                    location: EdgeLocation {
                        id: Uuid::new_v4(),
                        enabled: true,
                        match_kind: EdgeMatchKind::Exact,
                        path: "/hdr-name-test".into(),
                        backend: EdgeBackend::Status {
                            code: 204,
                            body: None,
                            content_type: None,
                        },
                        custom_headers: vec![EdgeResponseHeader {
                            name: bad_name.into(),
                            value: "ok".into(),
                        }],
                        ip_allow: vec![],
                        ip_deny: vec![],
                        gzip_override: None,
                    },
                }],
            )
            .unwrap();
            assert!(
                validate_edge_config(&bad).is_err(),
                "must reject header name `{bad_name}`"
            );
        }

        // Negative controls: header value injection vectors
        for bad_val in [
            "",
            "ok; return 200",
            "val $remote_addr",
            "line1\nline2",
            "line1\rline2",
            "quoted \"val\"",
            "single 'val'",
            "brace { }",
            "escape \\n",
        ] {
            let mut bad = cfg.clone();
            apply_edge_edits(
                &mut bad,
                &[EdgeEdit::UpsertLocation {
                    site_id: primary_id,
                    location: EdgeLocation {
                        id: Uuid::new_v4(),
                        enabled: true,
                        match_kind: EdgeMatchKind::Exact,
                        path: "/hdr-val-test".into(),
                        backend: EdgeBackend::Status {
                            code: 204,
                            body: None,
                            content_type: None,
                        },
                        custom_headers: vec![EdgeResponseHeader {
                            name: "X-Custom".into(),
                            value: bad_val.into(),
                        }],
                        ip_allow: vec![],
                        ip_deny: vec![],
                        gzip_override: None,
                    },
                }],
            )
            .unwrap();
            assert!(
                validate_edge_config(&bad).is_err(),
                "must reject header value `{bad_val:?}`"
            );
        }

        // Negative controls: invalid CIDRs in ip_allow and ip_deny
        for bad_allow in ["all", "999.0.0.1/24", "10.0.0.0/33", "10.0.0.1; deny all"] {
            let mut bad = cfg.clone();
            apply_edge_edits(
                &mut bad,
                &[EdgeEdit::UpsertLocation {
                    site_id: primary_id,
                    location: EdgeLocation {
                        id: Uuid::new_v4(),
                        enabled: true,
                        match_kind: EdgeMatchKind::Exact,
                        path: "/allow-test".into(),
                        backend: EdgeBackend::Status {
                            code: 204,
                            body: None,
                            content_type: None,
                        },
                        custom_headers: vec![],
                        ip_allow: vec![bad_allow.into()],
                        ip_deny: vec![],
                        gzip_override: None,
                    },
                }],
            )
            .unwrap();
            assert!(
                validate_edge_config(&bad).is_err(),
                "must reject ip_allow `{bad_allow}`"
            );
        }

        for bad_deny in ["ALL", "not-an-ip", "2001:db8::/129", "all; return 200"] {
            let mut bad = cfg.clone();
            apply_edge_edits(
                &mut bad,
                &[EdgeEdit::UpsertLocation {
                    site_id: primary_id,
                    location: EdgeLocation {
                        id: Uuid::new_v4(),
                        enabled: true,
                        match_kind: EdgeMatchKind::Exact,
                        path: "/deny-test".into(),
                        backend: EdgeBackend::Status {
                            code: 204,
                            body: None,
                            content_type: None,
                        },
                        custom_headers: vec![],
                        ip_allow: vec![],
                        ip_deny: vec![bad_deny.into()],
                        gzip_override: None,
                    },
                }],
            )
            .unwrap();
            assert!(
                validate_edge_config(&bad).is_err(),
                "must reject ip_deny `{bad_deny}`"
            );
        }

        // Backward compatibility: default fields are omitted on serialization
        let loc_json = serde_json::to_value(EdgeLocation {
            id: Uuid::new_v4(),
            enabled: true,
            match_kind: EdgeMatchKind::PrefixPriority,
            path: "/app/".into(),
            backend: EdgeBackend::LoopbackProxy {
                upstream_port: 18080,
                protocol: LoopbackProxyProtocol::Http,
                strip_prefix: false,
                websocket: false,
                streaming: false,
                max_body_mib: None,
                read_timeout_secs: None,
                profile: LoopbackProxyProfile::Standard,
            },
            custom_headers: vec![],
            ip_allow: vec![],
            ip_deny: vec![],
            gzip_override: None,
        })
        .unwrap();
        assert!(loc_json.get("custom_headers").is_none());
        assert!(loc_json.get("ip_allow").is_none());
        assert!(loc_json.get("ip_deny").is_none());
        assert!(loc_json.get("gzip_override").is_none());
        assert!(loc_json["backend"].get("protocol").is_none());
    }
}
