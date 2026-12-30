#![forbid(unsafe_code)]

//! Quadrant 2 HTTP control-plane platform.
//!
//! Zero business routes, zero dependencies on any `domains/*` crate. Provides:
//! - Compile-time proof extractors (`AuthedRead`, `AuthedWrite`, `StepUpWrite`, `PeerAuthed`)
//!   with automatic `InFlightGuard` admission tracking;
//! - Bounded `BlockingPool` keeping synchronous disk/crypto/subprocess work off Tokio workers;
//! - `DomainHttpContributor` SPI and deterministic `OpenApiComposer` merging per-domain OpenAPI specs;
//! - Transparent `X-Nodectl-Peer` federation forwarding over narrow `FleetForwardPort`;
//! - Static `/nc/` SPA hosting with deterministic SHA-256 inline-script CSP;
//! - Native HTTP/1.1, rustls H2/HTTP1.1, and Unix Domain Socket servers with quiescent drain.

pub mod auth;
pub mod blocking;
pub mod extractors;
pub mod http_policy;
pub mod install;
pub mod jobs;
pub mod platform;
pub mod server;

pub use auth::{
    AdminAuth, IpLoginRateLimiter, LOGIN_BUCKET_LRU_CAPACITY, SESSION_IDLE_TIMEOUT,
    SESSION_LIFETIME, SETUP_CLAIM_TTL, STEP_UP_LIFETIME, Session, account_username,
    has_admin_account, issue_setup_claim, load_auth_policy, now_secs, reset_token,
    save_auth_policy, set_admin_account, validate_auth_policy, verify_admin_password_only,
    verify_password, verify_token,
};
pub use blocking::BlockingPool;
pub use extractors::{
    AuthedRead, AuthedWrite, DomainState, PeerAuthed, StepUpWrite, build_clear_session_cookie,
    build_session_cookie, build_session_cookie_with_max_age, json_ok,
};
pub use http_policy::{MAX_API_BODY_BYTES, error_response, security_headers};
pub use install::{
    ConsoleInstallPlan, DEFAULT_ADMIN_STATIC_ROOT, compute_html_script_csp_hashes,
    compute_static_dir_csp_hashes, install_from_archive, render_admin_service_unit,
    render_admin_service_unit_for_version, render_shared_nginx_conf,
};
pub use jobs::{JobRecord, JobRunner, PlanCache, StagedPlan};
pub use platform::{
    DomainHttpContributor, HttpRuntime, OpenApiComposer, StaticManagedUnits, build_platform_router,
};
pub use server::{ServerConfig, TlsPaths, serve, serve_with_hooks};
#[cfg(unix)]
pub use server::{serve_unix, serve_unix_with_hooks};
