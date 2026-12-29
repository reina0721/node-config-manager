use anyhow::{Context, Result, ensure};
use nodectl_contracts::Config;
use nodectl_kernel::{ErrorCode, digest_bytes};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurfaceLock {
    pub schema_version: u32,
    pub package_version: String,
    pub node_schema_sha256: String,
    #[serde(default)]
    pub openapi_sha256: String,
    #[serde(default)]
    pub openapi_paths: Vec<String>,
    pub error_codes: Vec<String>,
}

fn current_schema_json() -> Result<String> {
    let schema = schemars::schema_for!(Config);
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}

fn all_error_codes() -> Vec<String> {
    [
        ErrorCode::BadRequest,
        ErrorCode::InvalidInput,
        ErrorCode::ValidationFailed,
        ErrorCode::Unauthorized,
        ErrorCode::CsrfDenied,
        ErrorCode::OriginDenied,
        ErrorCode::Forbidden,
        ErrorCode::StepUpRequired,
        ErrorCode::PolicyViolation,
        ErrorCode::ProtectedField,
        ErrorCode::ImmutableBoundary,
        ErrorCode::ReservedPort,
        ErrorCode::NotFound,
        ErrorCode::NotDeployed,
        ErrorCode::Conflict,
        ErrorCode::StaleRevision,
        ErrorCode::Busy,
        ErrorCode::InterruptedTransaction,
        ErrorCode::RateLimited,
        ErrorCode::PeerUnreachable,
        ErrorCode::PeerDenied,
        ErrorCode::DependencyMissing,
        ErrorCode::RuntimeFailed,
        ErrorCode::RollbackIncomplete,
        ErrorCode::DowngradeBlocked,
        ErrorCode::IoError,
        ErrorCode::Internal,
    ]
    .into_iter()
    .map(|c| c.as_str().to_owned())
    .collect()
}

pub fn export_openapi(root: &Path) -> Result<()> {
    let json = format!("{}\n", nodectl_dom_admin::AdminApiDoc::to_json_pretty()?);
    let cache_dir = root.join("backend/.cache");
    fs::create_dir_all(&cache_dir)?;
    let out = cache_dir.join("final-openapi.json");
    fs::write(&out, &json)?;
    println!(
        "Exported OpenAPI 3.1 contract to {} ({} bytes).",
        out.display(),
        json.len()
    );
    Ok(())
}

pub fn check_openapi(root: &Path) -> Result<()> {
    let expected = format!("{}\n", nodectl_dom_admin::AdminApiDoc::to_json_pretty()?);
    let val: serde_json::Value = serde_json::from_str(&expected)?;
    let paths = val["paths"]
        .as_object()
        .context("OpenAPI document missing paths object")?;
    ensure!(
        paths.len() >= 35,
        "expected complete Admin API OpenAPI paths"
    );
    for (route, methods) in paths {
        let obj = methods.as_object().context("path item must be object")?;
        for (method, op) in obj {
            let schema = &op["responses"]["200"]["content"]["application/json"]["schema"];
            ensure!(
                !schema.is_null() && schema != &serde_json::json!({}),
                "OpenAPI {method} {route} has empty 200 response schema"
            );
        }
    }
    let out = root.join("backend/.cache/final-openapi.json");
    if out.exists() {
        let actual = fs::read_to_string(&out)?.replace("\r\n", "\n");
        ensure!(
            actual == expected,
            "backend/.cache/final-openapi.json drifted; run `cargo run -p xtask -- openapi-export`"
        );
    } else {
        export_openapi(root)?;
    }
    println!(
        "openapi-check passed ({} routes verified, zero empty 200 schemas).",
        paths.len()
    );
    Ok(())
}

pub fn build_surface_lock() -> Result<SurfaceLock> {
    let schema = current_schema_json()?;
    let openapi = format!("{}\n", nodectl_dom_admin::AdminApiDoc::to_json_pretty()?);
    let val: serde_json::Value = serde_json::from_str(&openapi)?;
    let mut openapi_paths: Vec<String> = val["paths"]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    openapi_paths.sort();
    Ok(SurfaceLock {
        schema_version: 1,
        package_version: env!("CARGO_PKG_VERSION").to_owned(),
        node_schema_sha256: digest_bytes(schema.as_bytes()),
        openapi_sha256: digest_bytes(openapi.as_bytes()),
        openapi_paths,
        error_codes: all_error_codes(),
    })
}

pub fn export_schema(_root: &Path) -> Result<()> {
    print!("{}", current_schema_json()?);
    Ok(())
}

pub fn check_schema(root: &Path) -> Result<()> {
    let target = root.join("backend/schemas/node.schema.json");
    let expected = current_schema_json()?;
    let actual = fs::read_to_string(&target)
        .with_context(|| format!("read {}", target.display()))?
        .replace("\r\n", "\n");
    ensure!(
        actual == expected,
        "backend/schemas/node.schema.json drifted from nodectl-contracts::Config; run `cargo run -p xtask -- schema-export > backend/schemas/node.schema.json`"
    );
    println!("schema-check passed (node.schema.json matches Rust model).");
    Ok(())
}

pub fn check_surface(root: &Path) -> Result<()> {
    let lock_path = root.join("backend/docs/specs/surface-lock.json");
    let recorded: SurfaceLock = serde_json::from_slice(
        &fs::read(&lock_path).with_context(|| format!("read {}", lock_path.display()))?,
    )?;
    let live = build_surface_lock()?;
    ensure!(
        recorded == live,
        "surface-lock.json drift detected; inspect breaking changes and run `cargo run -p xtask -- surface-record`"
    );
    println!("surface-check passed.");
    Ok(())
}

pub fn record_surface(root: &Path, upgrade_guide: Option<&str>) -> Result<()> {
    let lock_path = root.join("backend/docs/specs/surface-lock.json");
    if lock_path.exists() {
        let recorded: SurfaceLock = serde_json::from_slice(&fs::read(&lock_path)?)?;
        let live = build_surface_lock()?;
        let removed_codes: Vec<_> = recorded
            .error_codes
            .iter()
            .filter(|c| !live.error_codes.contains(c))
            .collect();
        if !removed_codes.is_empty() {
            let guide = upgrade_guide
                .context("breaking removal of error_codes requires --upgrade-guide <path>")?;
            ensure!(
                root.join("backend").join(guide).is_file(),
                "upgrade guide does not exist: backend/{guide}"
            );
        }
    }
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let live = build_surface_lock()?;
    fs::write(
        &lock_path,
        format!("{}\n", serde_json::to_string_pretty(&live)?),
    )?;
    println!("Updated {}", lock_path.display());
    Ok(())
}
