use anyhow::{Context, Result, bail, ensure};
use nodectl_contracts::Config;
use nodectl_kernel::{ErrorCode, digest_bytes};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurfaceLock {
    pub schema_version: u32,
    pub package_version: String,
    pub node_schema_sha256: String,
    #[serde(default)]
    pub openapi_sha256: String,
    #[serde(default)]
    pub openapi_paths: Vec<String>,
    #[serde(default)]
    pub http_operations: BTreeMap<String, String>,
    #[serde(default)]
    pub node_schema_properties: Vec<String>,
    pub error_codes: Vec<String>,
}

#[derive(Debug, Default)]
pub struct SurfaceDiff {
    pub breaking: Vec<String>,
    pub additive: Vec<String>,
}

impl SurfaceDiff {
    pub fn is_empty(&self) -> bool {
        self.breaking.is_empty() && self.additive.is_empty()
    }
}

fn current_schema_json() -> Result<String> {
    let schema = schemars::schema_for!(Config);
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}

fn collect_schema_properties(schema_val: &serde_json::Value) -> Vec<String> {
    let mut props = BTreeSet::new();
    if let Some(root_props) = schema_val["properties"].as_object() {
        for key in root_props.keys() {
            props.insert(key.clone());
        }
    }
    if let Some(defs) = schema_val["definitions"].as_object() {
        for (def_name, def_val) in defs {
            if let Some(obj) = def_val["properties"].as_object() {
                for key in obj.keys() {
                    props.insert(format!("{def_name}.{key}"));
                }
            }
        }
    }
    props.into_iter().collect()
}

fn composed_openapi_json() -> Result<String> {
    let tmp = tempfile::tempdir()?;
    let app = nodectl_assemble::Assembly::build(tmp.path().join("cfg"), tmp.path().join("state"))?;
    Ok(format!("{}\n", app.admin_openapi_json()?))
}

fn all_error_codes() -> Vec<String> {
    ErrorCode::ALL
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect()
}

pub fn export_openapi(root: &Path) -> Result<()> {
    let json = composed_openapi_json()?;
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
    let expected = composed_openapi_json()?;
    let val: serde_json::Value = serde_json::from_str(&expected)?;
    let paths = val["paths"]
        .as_object()
        .context("OpenAPI document missing paths object")?;
    ensure!(
        paths.len() >= 48,
        "expected complete composed Admin API OpenAPI paths (>= 48), got {}",
        paths.len()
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
    let schema_val: serde_json::Value = serde_json::from_str(&schema)?;
    let node_schema_properties = collect_schema_properties(&schema_val);

    let openapi = composed_openapi_json()?;
    let val: serde_json::Value = serde_json::from_str(&openapi)?;
    let mut openapi_paths = Vec::new();
    let mut http_operations = BTreeMap::new();
    if let Some(paths) = val["paths"].as_object() {
        for (route, methods) in paths {
            openapi_paths.push(route.clone());
            if let Some(obj) = methods.as_object() {
                for (method, op) in obj {
                    let key = format!("{} {route}", method.to_ascii_uppercase());
                    let resp_bytes =
                        serde_json::to_vec(&op["responses"]["200"]).unwrap_or_default();
                    http_operations.insert(key, digest_bytes(&resp_bytes)[..16].to_owned());
                }
            }
        }
    }
    openapi_paths.sort();

    Ok(SurfaceLock {
        schema_version: 2,
        package_version: env!("CARGO_PKG_VERSION").to_owned(),
        node_schema_sha256: digest_bytes(schema.as_bytes()),
        openapi_sha256: digest_bytes(openapi.as_bytes()),
        openapi_paths,
        http_operations,
        node_schema_properties,
        error_codes: all_error_codes(),
    })
}

pub fn diff_surface(recorded: &SurfaceLock, live: &SurfaceLock) -> SurfaceDiff {
    let mut diff = SurfaceDiff::default();

    for code in &recorded.error_codes {
        if !live.error_codes.contains(code) {
            diff.breaking.push(format!("removed error_code `{code}`"));
        }
    }
    for code in &live.error_codes {
        if !recorded.error_codes.contains(code) {
            diff.additive.push(format!("added error_code `{code}`"));
        }
    }

    for path in &recorded.openapi_paths {
        if !live.openapi_paths.contains(path) {
            diff.breaking.push(format!("removed HTTP path `{path}`"));
        }
    }
    for path in &live.openapi_paths {
        if !recorded.openapi_paths.contains(path) {
            diff.additive.push(format!("added HTTP path `{path}`"));
        }
    }

    for op in recorded.http_operations.keys() {
        if !live.http_operations.contains_key(op) {
            diff.breaking.push(format!("removed HTTP operation `{op}`"));
        }
    }
    for (op, hash) in &live.http_operations {
        match recorded.http_operations.get(op) {
            None => diff.additive.push(format!("added HTTP operation `{op}`")),
            Some(old_hash) if old_hash != hash => diff
                .additive
                .push(format!("updated HTTP operation response schema `{op}`")),
            Some(_) => {}
        }
    }

    for prop in &recorded.node_schema_properties {
        if !live.node_schema_properties.contains(prop) {
            diff.breaking
                .push(format!("removed node.toml schema property `{prop}`"));
        }
    }
    for prop in &live.node_schema_properties {
        if !recorded.node_schema_properties.contains(prop) {
            diff.additive
                .push(format!("added node.toml schema property `{prop}`"));
        }
    }

    if recorded.openapi_sha256 != live.openapi_sha256 && diff.is_empty() {
        diff.additive.push("openapi_sha256 updated".into());
    }
    if recorded.node_schema_sha256 != live.node_schema_sha256 && diff.is_empty() {
        diff.additive.push("node_schema_sha256 updated".into());
    }
    diff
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
    let diff = diff_surface(&recorded, &live);
    if !diff.breaking.is_empty() {
        for item in &diff.breaking {
            eprintln!("BREAKING_SURFACE_DRIFT: {item}");
        }
        bail!(
            "surface-lock.json detected {} breaking change(s); write an upgrade guide and run `cargo run -p xtask -- surface-record --upgrade-guide <path>`",
            diff.breaking.len()
        );
    }
    if recorded != live {
        for item in &diff.additive {
            eprintln!("SURFACE_DRIFT: {item}");
        }
        bail!(
            "surface-lock.json drift detected ({} additive change(s)); run `cargo run -p xtask -- surface-record`",
            diff.additive.len()
        );
    }
    println!(
        "surface-check passed ({} HTTP operations, {} schema properties, {} error codes locked).",
        live.http_operations.len(),
        live.node_schema_properties.len(),
        live.error_codes.len()
    );
    Ok(())
}

pub fn record_surface(root: &Path, upgrade_guide: Option<&str>) -> Result<()> {
    let lock_path = root.join("backend/docs/specs/surface-lock.json");
    let live = build_surface_lock()?;
    if lock_path.exists() {
        let recorded: SurfaceLock = serde_json::from_slice(&fs::read(&lock_path)?)?;
        let diff = diff_surface(&recorded, &live);
        if !diff.breaking.is_empty() {
            for item in &diff.breaking {
                eprintln!("BREAKING_SURFACE_CHANGE: {item}");
            }
            let guide = upgrade_guide
                .context("breaking surface removal requires --upgrade-guide <path>")?;
            ensure!(
                root.join("backend").join(guide).is_file(),
                "upgrade guide does not exist: backend/{guide}"
            );
        }
    }
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        &lock_path,
        format!("{}\n", serde_json::to_string_pretty(&live)?),
    )?;
    println!(
        "Updated {} ({} HTTP operations, {} error codes).",
        lock_path.display(),
        live.http_operations.len(),
        live.error_codes.len()
    );
    Ok(())
}
