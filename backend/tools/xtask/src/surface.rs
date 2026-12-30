use anyhow::{Context, Result, bail, ensure};
use nodectl_contracts::{Config, PresetProvider, PresetSeed};
use nodectl_kernel::{ErrorCode, digest_bytes};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurfaceLock {
    pub schema_version: u32,
    pub package_version: String,
    pub node_schema_sha256: String,
    #[serde(default)]
    pub openapi_sha256: String,
    #[serde(default)]
    pub preset_defaults_sha256: String,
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

fn build_assembly_snapshot() -> Result<(String, String)> {
    let tmp = tempfile::tempdir()?;
    let app = nodectl_assemble::Assembly::build(tmp.path().join("cfg"), tmp.path().join("state"))?;
    let openapi = format!("{}\n", app.admin_openapi_json()?);
    let preset_sha = compute_preset_defaults_sha256(&app.presets)?;
    Ok((openapi, preset_sha))
}

fn composed_openapi_json() -> Result<String> {
    Ok(build_assembly_snapshot()?.0)
}

/// Deterministically serialize every registered preset's `PresetDescriptor` (including
/// `WizardDefaults` and `SafetyPolicy`) alongside its materialized default `Config` so any
/// silent disabling of camouflage `web_services`, `cn_warp`, `warp`, `http3`, or transport
/// weights triggers `PRESET_DEFAULTS_DRIFT`.
pub fn compute_preset_defaults_sha256(
    presets: &[std::sync::Arc<dyn PresetProvider>],
) -> Result<String> {
    let mut entries = BTreeMap::new();
    for preset in presets {
        let desc = preset.descriptor();
        let wd = &desc.wizard_defaults;
        let seed = PresetSeed {
            domain: format!("{}.example.com", wd.primary_prefix),
            reality_domain: format!("{}.example.com", wd.reality_prefix),
            ipv4: "203.0.113.10".into(),
            ipv6: "2001:db8::10".into(),
            enable_warp: wd.enable_warp,
            enable_cn_warp: wd.enable_cn_warp,
            enable_web_services: wd.enable_web_services,
            enable_distribution: wd.enable_distribution,
            enable_shared_console: wd.enable_shared_console,
            enable_vless_encryption: wd.enable_vless_encryption,
        };
        let materialized = preset.materialize(&seed);
        entries.insert(
            desc.id.clone(),
            serde_json::json!({
                "descriptor": desc,
                "default_config": materialized,
            }),
        );
    }
    let canonical = serde_json::to_vec(&entries)?;
    Ok(digest_bytes(&canonical))
}

/// Hash the canonical `(parameters, requestBody, responses)` contract tuple of an OpenAPI operation.
pub fn hash_http_operation(op: &serde_json::Value) -> String {
    let canonical_tuple = serde_json::json!([
        op.get("parameters").unwrap_or(&serde_json::Value::Null),
        op.get("requestBody").unwrap_or(&serde_json::Value::Null),
        op.get("responses").unwrap_or(&serde_json::Value::Null),
    ]);
    let bytes = serde_json::to_vec(&canonical_tuple).unwrap_or_default();
    digest_bytes(&bytes)[..16].to_owned()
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

    let (openapi, preset_defaults_sha256) = build_assembly_snapshot()?;
    let val: serde_json::Value = serde_json::from_str(&openapi)?;
    let mut openapi_paths = Vec::new();
    let mut http_operations = BTreeMap::new();
    if let Some(paths) = val["paths"].as_object() {
        for (route, methods) in paths {
            openapi_paths.push(route.clone());
            if let Some(obj) = methods.as_object() {
                for (method, op) in obj {
                    let key = format!("{} {route}", method.to_ascii_uppercase());
                    http_operations.insert(key, hash_http_operation(op));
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
        preset_defaults_sha256,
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
                .push(format!("updated HTTP operation contract `{op}`")),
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

    if recorded.preset_defaults_sha256 != live.preset_defaults_sha256 {
        let prev = if recorded.preset_defaults_sha256.is_empty() {
            "<unset>"
        } else {
            &recorded.preset_defaults_sha256
        };
        diff.additive.push(format!(
            "PRESET_DEFAULTS_DRIFT: preset_defaults_sha256 changed ({prev} -> {})",
            live.preset_defaults_sha256
        ));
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
            if item.starts_with("PRESET_DEFAULTS_DRIFT:") {
                eprintln!("{item}");
            } else {
                eprintln!("SURFACE_DRIFT: {item}");
            }
        }
        bail!(
            "surface-lock.json drift detected ({} change(s)); run `cargo run -p xtask -- surface-record`",
            diff.additive.len()
        );
    }
    println!(
        "surface-check passed ({} HTTP operations, {} schema properties, {} error codes, preset defaults locked).",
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
        "Updated {} ({} HTTP operations, {} error codes, preset_defaults_sha256={}).",
        lock_path.display(),
        live.http_operations.len(),
        live.error_codes.len(),
        &live.preset_defaults_sha256[..16]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_operation_hash_captures_parameters_request_body_and_all_responses() {
        let base = serde_json::json!({
            "parameters": [{ "name": "format", "in": "path", "required": true }],
            "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } },
            "responses": {
                "200": { "description": "ok" },
                "403": { "description": "step_up_required" }
            }
        });
        let base_hash = hash_http_operation(&base);

        let mut changed_param = base.clone();
        changed_param["parameters"][0]["required"] = serde_json::json!(false);
        assert_ne!(
            hash_http_operation(&changed_param),
            base_hash,
            "parameter mutation must alter http_operations digest"
        );

        let mut changed_req = base.clone();
        changed_req["requestBody"]["required"] = serde_json::json!(true);
        assert_ne!(
            hash_http_operation(&changed_req),
            base_hash,
            "requestBody mutation must alter http_operations digest"
        );

        let mut changed_403 = base.clone();
        changed_403["responses"]["403"]["description"] = serde_json::json!("forbidden");
        assert_ne!(
            hash_http_operation(&changed_403),
            base_hash,
            "non-200 response mutation must alter http_operations digest"
        );
    }

    #[test]
    fn preset_defaults_drift_and_backward_compatible_deserialization() {
        let legacy_json = r#"{
            "schema_version": 2,
            "package_version": "0.23.0",
            "node_schema_sha256": "aaa",
            "openapi_sha256": "bbb",
            "openapi_paths": ["/overview"],
            "http_operations": {"GET /overview": "1234567890abcdef"},
            "node_schema_properties": ["node"],
            "error_codes": ["internal"]
        }"#;
        let recorded: SurfaceLock = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(recorded.preset_defaults_sha256, "");

        let mut live = recorded.clone();
        live.preset_defaults_sha256 =
            "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f".into();

        let diff = diff_surface(&recorded, &live);
        assert!(
            diff.additive
                .iter()
                .any(|d| d.starts_with("PRESET_DEFAULTS_DRIFT:")),
            "expected PRESET_DEFAULTS_DRIFT in additive diff, got: {:?}",
            diff.additive
        );
    }
}
