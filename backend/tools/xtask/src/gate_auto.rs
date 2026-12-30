use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactClass {
    None,
    SingleLeaf,
    MultiLeaf,
    BaseL3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextRipple {
    pub facet: String,
    pub target: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GateImpactPlan {
    pub class: ImpactClass,
    pub changed_files: Vec<String>,
    pub changed_crates: Vec<String>,
    pub downstream_crates: Vec<String>,
    pub required_checks: Vec<String>,
    pub ripples: Vec<ContextRipple>,
}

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
    dependencies: Vec<Dep>,
}

#[derive(Debug, Deserialize)]
struct Dep {
    name: String,
}

pub fn git_changed_files(root: &Path, base: &str) -> Result<Vec<String>> {
    let mut files = BTreeSet::new();
    for args in [
        vec!["diff", "--name-only", base],
        vec!["ls-files", "--others", "--exclude-standard"],
    ] {
        let out = Command::new("git")
            .args(&args)
            .current_dir(root)
            .output()
            .context("run git diff")?;
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    files.insert(trimmed.replace('\\', "/"));
                }
            }
        }
    }
    Ok(files.into_iter().collect())
}

pub fn analyze_impact(root: &Path, changed_files: &[String]) -> Result<GateImpactPlan> {
    let manifest = root.join("backend/Cargo.toml");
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
    if !output.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let meta: CargoMetadata = serde_json::from_slice(&output.stdout)?;
    let member_set: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();

    let mut crate_dirs: Vec<(String, String)> = Vec::new();
    let mut rev_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for pkg in meta.packages {
        if !member_set.contains(pkg.id.as_str()) {
            continue;
        }
        let abs = PathBuf::from(&pkg.manifest_path);
        let dir = abs.parent().unwrap_or(&abs);
        let rel = dir
            .strip_prefix(root)
            .unwrap_or(dir)
            .to_string_lossy()
            .replace('\\', "/");
        crate_dirs.push((pkg.name.clone(), rel));
        for dep in pkg.dependencies {
            rev_deps
                .entry(dep.name)
                .or_default()
                .insert(pkg.name.clone());
        }
    }

    let mut changed_crates = BTreeSet::new();
    let mut base_touched = false;
    let mut any_backend = false;

    for file in changed_files {
        if !file.starts_with("backend/") {
            continue;
        }
        any_backend = true;
        if file == "backend/Cargo.toml"
            || file == "backend/Cargo.lock"
            || file == "backend/versions.lock.toml"
            || file.starts_with("backend/crates/kernel/")
            || file.starts_with("backend/crates/system/")
            || file.starts_with("backend/crates/platform/")
            || file.starts_with("backend/crates/app/")
            || file.starts_with("backend/tools/")
        {
            base_touched = true;
        }
        for (name, rel_dir) in &crate_dirs {
            if file == rel_dir || file.starts_with(&format!("{rel_dir}/")) {
                changed_crates.insert(name.clone());
            }
        }
    }

    // BFS transitive reverse dependents
    let mut downstream = BTreeSet::new();
    let mut queue: Vec<String> = changed_crates.iter().cloned().collect();
    while let Some(cur) = queue.pop() {
        if let Some(dependents) = rev_deps.get(&cur) {
            for dep in dependents {
                if !changed_crates.contains(dep) && downstream.insert(dep.clone()) {
                    queue.push(dep.clone());
                }
            }
        }
    }

    let class = if !any_backend {
        ImpactClass::None
    } else if base_touched {
        ImpactClass::BaseL3
    } else if changed_crates.len() <= 1 {
        ImpactClass::SingleLeaf
    } else {
        ImpactClass::MultiLeaf
    };

    let mut checks = Vec::new();
    let mut ripples = Vec::new();
    if class != ImpactClass::None {
        checks.push("arch-check".into());
        checks.push("openapi-check".into());
        checks.push("surface-check".into());
        if class == ImpactClass::BaseL3 {
            checks.push("schema-check".into());
            checks.push("cold-check".into());
            checks.push("doccheck".into());
            checks.push("test-workspace".into());
            ripples.push(ContextRipple {
                facet: "base-architecture".into(),
                target: "backend/docs/architecture/overview.md".into(),
                reason: "kernel, system, platform, or assembly foundation changed".into(),
            });
            ripples.push(ContextRipple {
                facet: "console-contract".into(),
                target: "console/sdk/generated/openapi.d.ts".into(),
                reason: "run `pnpm --dir console run sync:openapi` and `verify`".into(),
            });
        } else {
            for c in &changed_crates {
                checks.push(format!("test-crate:{c}"));
                if c.starts_with("nodectl-dom-") {
                    ripples.push(ContextRipple {
                        facet: "http-contract".into(),
                        target: "backend/docs/specs/surface-lock.json".into(),
                        reason: format!(
                            "domain crate `{c}` changed; verify OpenAPI & surface lock"
                        ),
                    });
                    ripples.push(ContextRipple {
                        facet: "console-contract".into(),
                        target: "console/sdk/generated/openapi.d.ts".into(),
                        reason: format!("domain crate `{c}` changed; sync console typed SDK if routes/DTOs changed"),
                    });
                }
            }
        }
    }

    Ok(GateImpactPlan {
        class,
        changed_files: changed_files.to_vec(),
        changed_crates: changed_crates.into_iter().collect(),
        downstream_crates: downstream.into_iter().collect(),
        required_checks: checks,
        ripples,
    })
}

pub fn run_gate_auto(root: &Path, base: &str, plan_only: bool) -> Result<()> {
    let changed = git_changed_files(root, base)?;
    let plan = analyze_impact(root, &changed)?;
    if plan_only {
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }
    println!(
        "gate-auto impact: {:?} (changed_crates={:?}, downstream={:?})",
        plan.class, plan.changed_crates, plan.downstream_crates
    );
    if !plan.ripples.is_empty() {
        println!("Context ripples to synchronize:");
        for r in &plan.ripples {
            println!("  - [{}] {} ({})", r.facet, r.target, r.reason);
        }
    }
    if plan.class == ImpactClass::None {
        println!("No backend inputs changed; nothing to run.");
        return Ok(());
    }

    crate::arch::check(root)?;
    crate::surface::check_openapi(root)?;
    crate::surface::check_surface(root)?;
    if plan.class == ImpactClass::BaseL3 {
        crate::surface::check_schema(root)?;
        crate::cold::check_cold(root)?;
    }

    let backend = root.join("backend");
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&backend).args(["test", "--locked"]);
    if plan.class == ImpactClass::BaseL3 {
        cmd.arg("--workspace");
    } else {
        for c in &plan.changed_crates {
            cmd.args(["-p", c]);
        }
    }
    let status = cmd.status().context("run cargo test")?;
    if !status.success() {
        bail!("gate-auto targeted tests failed");
    }
    println!("gate-auto passed.");
    Ok(())
}
