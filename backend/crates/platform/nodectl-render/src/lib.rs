#![forbid(unsafe_code)]

//! Quadrant 2 deterministic configuration rendering engine & client exporter.
//!
//! Strictly depends only on `nodectl-kernel`, `nodectl-contracts`, and `nodectl-sys-store`.
//! All optional domain contributions (`catalogue`, `egress`, `cn-warp`, `web-services`, `share`)
//! are aggregated via `RenderContributor` traits with zero upward or domain imports.

pub mod client_export;
pub mod edge_compile;
pub mod engine;
pub mod external;
pub mod inbound_compile;
pub mod release_ops;
pub mod share_uri;

pub use client_export::{
    SWRR_MAX_PERIOD, SwrrBucket, compute_swrr_shares, hamilton_apportion_min_one, json_to_yaml,
    mihomo_nodes, mihomo_proxies_doc, mihomo_proxies_yaml, mihomo_weighted_doc,
    mihomo_weighted_yaml, render_qr_svg, schedule_2d_gcd_swrr,
};
pub use edge_compile::{compile_edge_site_block, compile_nginx_from_edge};
pub use engine::{
    TEMPLATE_VERSION, canonical_artifact_mode, compute_merkle_tree_digest,
    compute_merkle_tree_digest_from_hashes, edge_sites_enabled, format_host_remark,
    protocol_supports_xray_host_export, render_files, render_host_outbound,
    render_host_outbound_with_identity, render_operations, render_profiles, render_template,
    render_xray, trusted_transport_origin, unified_inbounds_enabled, xray_stats_enabled,
};
pub use release_ops::{
    ClientExportFormat, diff_release, export_clients, render_to_store, verify_release,
};
pub use share_uri::{
    CompiledShareLink, ShareClientIdentity, compile_host_share_links, compile_share_uri,
    format_uri_authority, target_supports_device_scoped_share, target_supports_share_uri,
};
