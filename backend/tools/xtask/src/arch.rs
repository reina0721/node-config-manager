use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Package {
    id: String,
    name: String,
    manifest_path: String,
    dependencies: Vec<Dependency>,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    name: String,
    kind: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    Kernel,
    Contracts,
    System,
    Platform,
    Domain,
    Integration,
    Preset,
    Assemble,
    AppBin,
    Tooling,
}

fn classify_package(name: &str, rel_manifest: &str) -> Option<Layer> {
    if name == "nodectl-kernel" {
        Some(Layer::Kernel)
    } else if name == "nodectl-contracts" {
        Some(Layer::Contracts)
    } else if rel_manifest.starts_with("backend/crates/system/") {
        Some(Layer::System)
    } else if rel_manifest.starts_with("backend/crates/platform/") {
        Some(Layer::Platform)
    } else if rel_manifest.starts_with("backend/crates/domains/") {
        Some(Layer::Domain)
    } else if rel_manifest.starts_with("backend/crates/integrations/") {
        Some(Layer::Integration)
    } else if rel_manifest.starts_with("backend/crates/presets/") {
        Some(Layer::Preset)
    } else if name == "nodectl-assemble" {
        Some(Layer::Assemble)
    } else if name == "nodectl" {
        Some(Layer::AppBin)
    } else if rel_manifest.starts_with("backend/tools/") {
        Some(Layer::Tooling)
    } else {
        None
    }
}

fn allowed_edge(from: Layer, to: Layer) -> bool {
    match from {
        Layer::Kernel => false,
        Layer::Contracts => matches!(to, Layer::Kernel),
        Layer::System => matches!(to, Layer::Kernel | Layer::Contracts),
        Layer::Platform => matches!(to, Layer::Kernel | Layer::Contracts | Layer::System),
        // Domain leaves may NEVER depend on sibling Domain leaves or Presets!
        Layer::Domain => matches!(
            to,
            Layer::Kernel | Layer::Contracts | Layer::System | Layer::Platform
        ),
        Layer::Integration => matches!(to, Layer::Kernel | Layer::Contracts | Layer::System),
        Layer::Preset => matches!(to, Layer::Kernel | Layer::Contracts),
        Layer::Assemble => matches!(
            to,
            Layer::Kernel
                | Layer::Contracts
                | Layer::System
                | Layer::Platform
                | Layer::Domain
                | Layer::Integration
                | Layer::Preset
        ),
        Layer::AppBin => matches!(
            to,
            Layer::Kernel
                | Layer::Contracts
                | Layer::Assemble
                | Layer::Preset
                | Layer::System
                | Layer::Platform
        ),
        Layer::Tooling => !matches!(to, Layer::AppBin),
    }
}

pub type PackageDep = (String, Option<String>);
pub type PackageNode = (String, String, Vec<PackageDep>);

pub fn check_workspace_graph(root: &Path, packages: &[PackageNode]) -> Vec<String> {
    let mut violations = Vec::new();
    let layer_map: BTreeMap<&str, Layer> = packages
        .iter()
        .filter_map(|(name, rel, _)| classify_package(name, rel).map(|l| (name.as_str(), l)))
        .collect();

    for (name, rel, deps) in packages {
        let Some(&from_layer) = layer_map.get(name.as_str()) else {
            violations.push(format!(
                "unclassified workspace crate `{name}` at `{rel}` (must live in kernel/system/platform/domains/integrations/presets/app/tools)"
            ));
            continue;
        };

        for (dep_name, dep_kind) in deps {
            // Check workspace-internal dependency direction
            if let Some(&to_layer) = layer_map.get(dep_name.as_str())
                && !allowed_edge(from_layer, to_layer)
            {
                let kind_label = dep_kind.as_deref().unwrap_or("normal");
                violations.push(format!(
                    "forbidden workspace edge ({kind_label}): `{name}` ({from_layer:?}) -> `{dep_name}` ({to_layer:?})"
                ));
            }

            // Check forbidden external crates in pure Layer 0
            if matches!(from_layer, Layer::Kernel | Layer::Contracts)
                && matches!(
                    dep_name.as_str(),
                    "axum"
                        | "clap"
                        | "flate2"
                        | "libc"
                        | "minijinja"
                        | "rustls"
                        | "tar"
                        | "tokio"
                        | "tokio-rustls"
                        | "ureq"
                        | "zip"
                )
            {
                violations.push(format!(
                    "pure Layer 0 crate `{name}` must not depend on runtime/OS crate `{dep_name}`"
                ));
            }

            // Ban implicit link-time self-registration magic everywhere
            if matches!(dep_name.as_str(), "ctor" | "inventory" | "linkme") {
                violations.push(format!(
                    "implicit global self-registration crate `{dep_name}` is forbidden in `{name}`"
                ));
            }
        }
    }

    // Check source-level invariants inside crates/
    let crates_root = root.join("backend").join("crates");
    if crates_root.exists() {
        scan_source_invariants(&crates_root, &crates_root, &mut violations);
        crate::ast_guards::check_ast_invariants(&crates_root, &mut violations);
    }

    // GA sunset guard: if workspace version is >= 1.0.0, `pre-release-rescue` MUST NOT remain
    // enabled in default features of `nodectl-sys-host` or `nodectl`.
    let workspace_manifest = root.join("backend").join("Cargo.toml");
    if let Ok(ws_raw) = fs::read_to_string(&workspace_manifest)
        && let Ok(ws_val) = ws_raw.parse::<toml::Value>()
        && let Some(ws_ver) = ws_val
            .get("workspace")
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("version"))
            .and_then(toml::Value::as_str)
    {
        let mut manifests = Vec::new();
        for rel_manifest in [
            "backend/crates/system/nodectl-sys-host/Cargo.toml",
            "backend/crates/app/nodectl/Cargo.toml",
        ] {
            let p = root.join(rel_manifest);
            if let Ok(raw) = fs::read_to_string(&p) {
                manifests.push((rel_manifest.to_owned(), raw));
            }
        }
        let refs: Vec<(&str, &str)> = manifests
            .iter()
            .map(|(r, c)| (r.as_str(), c.as_str()))
            .collect();
        check_ga_rescue_sunset(ws_ver, &refs, &mut violations);
    }

    violations
}

/// Fail `xtask arch-check` if the workspace version has reached GA (`major >= 1`) while
/// `pre-release-rescue` is still enabled in `[features].default` of any crate manifest.
pub fn check_ga_rescue_sunset(
    workspace_version: &str,
    crate_manifests: &[(&str, &str)],
    violations: &mut Vec<String>,
) {
    let major = workspace_version
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if major < 1 {
        return;
    }
    for (rel_manifest, raw_toml) in crate_manifests {
        let Ok(val) = raw_toml.parse::<toml::Value>() else {
            continue;
        };
        let has_default_rescue = val
            .get("features")
            .and_then(|f| f.get("default"))
            .and_then(toml::Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|item| item.as_str() == Some("pre-release-rescue"))
            });
        if has_default_rescue {
            violations.push(format!(
                "GA sunset guard: workspace version `{workspace_version}` (major >= 1) still enables `pre-release-rescue` in default features of `{rel_manifest}`; remove it from default features before GA"
            ));
        }
    }
}

fn scan_source_invariants(base: &Path, dir: &Path, violations: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            scan_source_invariants(base, &path, violations);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if let Ok(content) = fs::read_to_string(&path) {
                check_rust_source_rules(&rel, &content, violations);
            }
        }
    }
}

pub fn check_rust_source_rules(rel: &str, content: &str, violations: &mut Vec<String>) {
    let prod_part = content.split("#[cfg(test)]").next().unwrap_or(content);

    // 1. Pure Layer 0 zero OS command / libc calls
    if rel.starts_with("kernel/")
        && (prod_part.contains("std::process::Command") || prod_part.contains("libc::"))
    {
        violations.push(format!(
            "pure Layer 0 source `crates/{rel}` contains forbidden OS process/libc call"
        ));
    }

    // 2. Single-source versions.lock.toml (only nodectl-kernel::versions_lock may include it)
    if prod_part.contains("versions.lock.toml")
        && rel != "kernel/nodectl-kernel/src/versions_lock.rs"
    {
        violations.push(format!(
            "`crates/{rel}` duplicates versions.lock.toml embed; use nodectl_kernel::versions_lock()"
        ));
    }

    // 3. No hardcoded "dmit_invariant" or DMIT business special-casing outside presets/
    if !rel.starts_with("presets/")
        && !rel.starts_with("app/")
        && prod_part.contains("dmit_invariant")
    {
        violations.push(format!(
            "`crates/{rel}` contains hardcoded `dmit_invariant`; express via generic SafetyPolicy"
        ));
    }

    // 4. Zero hardcoded Chinese error prose in DomainError / ApiErrorResponse production code
    if !rel.ends_with("gateway.rs")
        && (prod_part.contains("DomainError::") || prod_part.contains("ApiErrorResponse"))
    {
        for (idx, line) in prod_part.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed
                .chars()
                .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
            {
                violations.push(format!(
                    "`crates/{rel}:{}` contains hardcoded CJK UI copy in Rust error/API layer; map ErrorCode in console/ locales instead",
                    idx + 1
                ));
            }
        }
    }

    // 5. No global mutable service registries (OnceLock<Mutex<...>> / LazyLock<Mutex<...>>)
    if prod_part.contains("OnceLock<Mutex<")
        || prod_part.contains("OnceLock<RwLock<")
        || prod_part.contains("LazyLock<Mutex<")
    {
        violations.push(format!(
            "`crates/{rel}` defines a global mutable singleton lock; inject explicit state via Assembly"
        ));
    }
}

pub fn check(root: &Path) -> Result<()> {
    let manifest = root.join("backend").join("Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .context("run cargo metadata")?;
    ensure!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let meta: CargoMetadata = serde_json::from_slice(&output.stdout)?;
    let member_set: std::collections::BTreeSet<&str> =
        meta.workspace_members.iter().map(String::as_str).collect();

    let mut packages = Vec::new();
    for pkg in meta.packages {
        if !member_set.contains(pkg.id.as_str()) {
            continue;
        }
        let abs = PathBuf::from(&pkg.manifest_path);
        let rel = abs
            .strip_prefix(root)
            .unwrap_or(&abs)
            .to_string_lossy()
            .replace('\\', "/");
        let deps = pkg
            .dependencies
            .into_iter()
            .map(|d| (d.name, d.kind))
            .collect();
        packages.push((pkg.name, rel, deps));
    }

    let violations = check_workspace_graph(root, &packages);
    for v in &violations {
        eprintln!("arch-violation: {v}");
    }
    ensure!(
        violations.is_empty(),
        "architecture guard failed with {} violation(s)",
        violations.len()
    );
    println!(
        "Architecture DAG & invariant checks passed ({} workspace crates verified).",
        packages.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Negative-control proof: cross-leaf domain dependency MUST trigger red failure.
    #[test]
    fn negative_control_rejects_cross_leaf_domain_import() {
        let fake_pkgs = vec![
            (
                "nodectl-dom-share".into(),
                "backend/crates/domains/nodectl-dom-share/Cargo.toml".into(),
                vec![("nodectl-dom-proxy-access".into(), None)],
            ),
            (
                "nodectl-dom-proxy-access".into(),
                "backend/crates/domains/nodectl-dom-proxy-access/Cargo.toml".into(),
                vec![],
            ),
        ];
        let tmp = tempfile::tempdir().unwrap();
        let violations = check_workspace_graph(tmp.path(), &fake_pkgs);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("forbidden workspace edge") && v.contains("nodectl-dom-share")),
            "expected cross-leaf violation, got: {violations:?}"
        );
    }

    /// Negative-control proof: reverse edge contracts -> system MUST trigger red failure.
    #[test]
    fn negative_control_rejects_reverse_layer_and_os_in_kernel() {
        let fake_pkgs = vec![
            (
                "nodectl-contracts".into(),
                "backend/crates/kernel/nodectl-contracts/Cargo.toml".into(),
                vec![("nodectl-sys-host".into(), None), ("axum".into(), None)],
            ),
            (
                "nodectl-sys-host".into(),
                "backend/crates/system/nodectl-sys-host/Cargo.toml".into(),
                vec![],
            ),
        ];
        let tmp = tempfile::tempdir().unwrap();
        let violations = check_workspace_graph(tmp.path(), &fake_pkgs);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("forbidden workspace edge"))
        );
        assert!(violations.iter().any(|v| v.contains("pure Layer 0 crate")));
    }

    /// Negative-control proof: hardcoded CJK error copy, duplicate versions.lock, and dmit_invariant fail.
    #[test]
    fn negative_control_rejects_source_invariant_violations() {
        let mut v = Vec::new();
        check_rust_source_rules(
            "domains/nodectl-dom-admin/src/routes.rs",
            "fn bad() { let _ = DomainError::validation(\"端口冲突\"); let _ = include_str!(\"versions.lock.toml\"); let _ = \"dmit_invariant\"; }",
            &mut v,
        );
        assert!(v.iter().any(|m| m.contains("hardcoded CJK")));
        assert!(
            v.iter()
                .any(|m| m.contains("duplicates versions.lock.toml"))
        );
        assert!(v.iter().any(|m| m.contains("dmit_invariant")));
    }

    /// Negative-control proof: GA version (`major >= 1`) with `pre-release-rescue` still in
    /// default features MUST trigger a red failure in `xtask arch-check`.
    #[test]
    fn negative_control_rejects_pre_release_rescue_in_ga_v1() {
        let manifest_with_rescue = r#"
[package]
name = "nodectl"
version.workspace = true

[features]
default = ["pre-release-rescue"]
pre-release-rescue = []
"#;
        let manifest_without_rescue = r#"
[package]
name = "nodectl"
version.workspace = true

[features]
default = []
pre-release-rescue = []
"#;

        let mut v_ga = Vec::new();
        check_ga_rescue_sunset(
            "1.0.0",
            &[(
                "backend/crates/app/nodectl/Cargo.toml",
                manifest_with_rescue,
            )],
            &mut v_ga,
        );
        assert!(
            v_ga.iter()
                .any(|m| m.contains("GA sunset guard") && m.contains("pre-release-rescue")),
            "expected GA sunset guard violation for v1.0.0, got: {v_ga:?}"
        );

        let mut v_ga_2 = Vec::new();
        check_ga_rescue_sunset(
            "2.1.0",
            &[(
                "backend/crates/system/nodectl-sys-host/Cargo.toml",
                manifest_with_rescue,
            )],
            &mut v_ga_2,
        );
        assert!(!v_ga_2.is_empty());

        let mut v_pre = Vec::new();
        check_ga_rescue_sunset(
            "0.23.2",
            &[(
                "backend/crates/app/nodectl/Cargo.toml",
                manifest_with_rescue,
            )],
            &mut v_pre,
        );
        assert!(v_pre.is_empty(), "0.x pre-release must be allowed");

        let mut v_ga_clean = Vec::new();
        check_ga_rescue_sunset(
            "1.0.0",
            &[(
                "backend/crates/app/nodectl/Cargo.toml",
                manifest_without_rescue,
            )],
            &mut v_ga_clean,
        );
        assert!(
            v_ga_clean.is_empty(),
            "GA with pre-release-rescue removed from default features must pass"
        );
    }
}
