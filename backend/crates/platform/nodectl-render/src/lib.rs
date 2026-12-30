#![forbid(unsafe_code)]

//! Quadrant 2 deterministic configuration rendering engine & client exporter.
//!
//! Strictly depends only on `nodectl-kernel`, `nodectl-contracts`, and `nodectl-sys-store`.
//! All optional domain contributions (`catalogue`, `egress`, `cn-warp`, `web-services`, `share`)
//! are aggregated via `RenderContributor` traits with zero upward or domain imports.

pub mod client_export;
pub mod engine;
pub mod external;
pub mod release_ops;

pub use client_export::{
    json_to_yaml, mihomo_nodes, mihomo_proxies_yaml, mihomo_weighted_yaml, render_qr_svg,
};
pub use engine::{
    TEMPLATE_VERSION, render_files, render_operations, render_profiles, render_template,
    render_xray,
};
pub use release_ops::{
    ClientExportFormat, diff_release, export_clients, render_to_store, verify_release,
};
