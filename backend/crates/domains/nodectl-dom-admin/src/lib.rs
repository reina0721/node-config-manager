#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: Web Administration API & static console installation.
//!
//! Zero direct imports from sibling domain crates; all cross-domain reads/actions flow
//! through injected narrow ports and contributors, and OpenAPI 3.1 derives directly from Rust types.

pub mod auth;
pub mod install;
pub mod openapi;
pub mod router;
pub mod server;

pub use auth::{AdminAuth, SESSION_IDLE_TIMEOUT, SESSION_LIFETIME, STEP_UP_LIFETIME};
pub use install::{
    ConsoleInstallPlan, compute_html_script_csp_hashes, render_admin_service_unit,
    render_shared_nginx_conf,
};
pub use openapi::AdminApiDoc;
pub use router::{AdminAppState, build_router};
pub use server::{ServerConfig, TlsPaths};
