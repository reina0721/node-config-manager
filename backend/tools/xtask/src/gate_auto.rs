use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReceipt {
    pub timestamp: String,
    pub git_tree_sha: String,
    pub impact_class: ImpactClass,
    pub commands: Vec<String>,
    pub exit_code: i32,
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

fn format_utc_iso8601(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days conversion (proleptic Gregorian UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_iso8601(secs)
}

/// Deterministic workspace fingerprint matching `.agents/hooks/stop.mjs` byte-for-byte:
/// `HEAD:<sha>\n` followed by sorted `FILE:<rel>:<sha256>\n` / `DELETED:<rel>\n` entries
/// over all tracked modifications (`git diff --name-only -z HEAD`) and untracked files
/// (`git ls-files --others --exclude-standard -z`), excluding `.agents/scratch/`.
pub fn compute_git_tree_sha(root: &Path) -> Result<String> {
    let head_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .context("run git rev-parse HEAD")?;
    let head = if head_out.status.success() {
        String::from_utf8_lossy(&head_out.stdout)
            .trim()
            .to_ascii_lowercase()
    } else {
        "UNBORN".to_owned()
    };

    let mut dirty_paths = BTreeSet::new();
    let queries: &[&[&str]] = if head == "UNBORN" {
        &[
            &["diff", "--name-only", "--cached", "-z"],
            &["ls-files", "--others", "--exclude-standard", "-z"],
        ]
    } else {
        &[
            &["diff", "--name-only", "-z", "HEAD"],
            &["ls-files", "--others", "--exclude-standard", "-z"],
        ]
    };

    for args in queries {
        let out = Command::new("git")
            .args(*args)
            .current_dir(root)
            .output()
            .context("query git workspace paths")?;
        if out.status.success() {
            for entry in out.stdout.split(|b| *b == 0) {
                if entry.is_empty() {
                    continue;
                }
                let rel = String::from_utf8_lossy(entry).replace('\\', "/");
                let trimmed = rel.trim();
                if trimmed.is_empty() || trimmed.starts_with(".agents/scratch/") {
                    continue;
                }
                dirty_paths.insert(trimmed.to_owned());
            }
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(format!("HEAD:{head}\n").as_bytes());
    for rel in dirty_paths {
        let full = root.join(&rel);
        if full.is_file() {
            let bytes = fs::read(&full).with_context(|| format!("read {}", full.display()))?;
            let file_sha = hex::encode(Sha256::digest(&bytes));
            hasher.update(format!("FILE:{rel}:{file_sha}\n").as_bytes());
        } else {
            hasher.update(format!("DELETED:{rel}\n").as_bytes());
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn write_gate_receipt(root: &Path, receipt: &GateReceipt) -> Result<PathBuf> {
    let scratch_dir = root.join(".agents").join("scratch");
    fs::create_dir_all(&scratch_dir)
        .with_context(|| format!("create {}", scratch_dir.display()))?;
    let scratch_gitignore = scratch_dir.join(".gitignore");
    if !scratch_gitignore.exists() {
        fs::write(&scratch_gitignore, "*\n")
            .with_context(|| format!("write {}", scratch_gitignore.display()))?;
    }
    let receipt_path = scratch_dir.join("last-gate-receipt.json");
    let serialized = format!("{}\n", serde_json::to_string_pretty(receipt)?);
    fs::write(&receipt_path, serialized)
        .with_context(|| format!("write {}", receipt_path.display()))?;
    Ok(receipt_path)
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
                let trimmed = line.trim().replace('\\', "/");
                if !trimmed.is_empty() && !trimmed.starts_with(".agents/scratch/") {
                    files.insert(trimmed);
                }
            }
        }
    }
    Ok(files.into_iter().collect())
}

pub fn targeted_test_crates(class: ImpactClass, changed_crates: &[String]) -> Vec<String> {
    if !matches!(class, ImpactClass::SingleLeaf | ImpactClass::MultiLeaf) {
        return Vec::new();
    }
    let mut targets: Vec<String> = changed_crates.to_vec();
    if !targets.iter().any(|c| c == "nodectl-assemble") {
        targets.push("nodectl-assemble".into());
    }
    targets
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

    let changed_crates_vec: Vec<String> = changed_crates.into_iter().collect();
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
            for c in targeted_test_crates(class, &changed_crates_vec) {
                checks.push(format!("test-crate:{c}"));
            }
            for c in &changed_crates_vec {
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
        changed_crates: changed_crates_vec,
        downstream_crates: downstream.into_iter().collect(),
        required_checks: checks,
        ripples,
    })
}

fn execute_gate_steps(
    root: &Path,
    plan: &GateImpactPlan,
    commands: &mut Vec<String>,
) -> Result<()> {
    if plan.class == ImpactClass::None {
        println!("No backend inputs changed; nothing to run.");
        return Ok(());
    }

    commands.push("cargo run --locked -p xtask -- arch-check".into());
    crate::arch::check(root)?;

    commands.push("cargo run --locked -p xtask -- openapi-check".into());
    crate::surface::check_openapi(root)?;

    commands.push("cargo run --locked -p xtask -- surface-check".into());
    crate::surface::check_surface(root)?;

    if plan.class == ImpactClass::BaseL3 {
        commands.push("cargo run --locked -p xtask -- schema-check".into());
        crate::surface::check_schema(root)?;

        commands.push("cargo run --locked -p xtask -- cold-check".into());
        crate::cold::check_cold(root)?;
    }

    let backend = root.join("backend");
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&backend).args(["test", "--locked"]);
    let mut cmd_desc = String::from("cargo test --locked");
    if plan.class == ImpactClass::BaseL3 {
        cmd.arg("--workspace");
        cmd_desc.push_str(" --workspace");
    } else {
        for c in targeted_test_crates(plan.class, &plan.changed_crates) {
            cmd.args(["-p", &c]);
            cmd_desc.push_str(&format!(" -p {c}"));
        }
    }
    commands.push(cmd_desc);

    let status = cmd.status().context("run cargo test")?;
    if !status.success() {
        bail!("gate-auto targeted tests failed");
    }
    Ok(())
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

    let mut commands = Vec::new();
    let exec_res = execute_gate_steps(root, &plan, &mut commands);
    let git_tree_sha = compute_git_tree_sha(root).unwrap_or_else(|_| "unknown".into());
    let receipt = GateReceipt {
        timestamp: now_utc_iso8601(),
        git_tree_sha,
        impact_class: plan.class,
        commands,
        exit_code: if exec_res.is_ok() { 0 } else { 1 },
    };
    write_gate_receipt(root, &receipt)?;

    exec_res?;
    println!("gate-auto passed.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_multi_leaf_plans_always_include_nodectl_assemble() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();

        let single = analyze_impact(
            &repo_root,
            &["backend/crates/domains/nodectl-dom-share/src/lib.rs".into()],
        )
        .unwrap();
        assert_eq!(single.class, ImpactClass::SingleLeaf);
        assert!(
            single
                .required_checks
                .contains(&"test-crate:nodectl-dom-share".to_owned())
        );
        assert!(
            single
                .required_checks
                .contains(&"test-crate:nodectl-assemble".to_owned()),
            "SingleLeaf must include nodectl-assemble integration verification: {:?}",
            single.required_checks
        );

        let multi = analyze_impact(
            &repo_root,
            &[
                "backend/crates/domains/nodectl-dom-share/src/lib.rs".into(),
                "backend/crates/domains/nodectl-dom-web-services/src/lib.rs".into(),
            ],
        )
        .unwrap();
        assert_eq!(multi.class, ImpactClass::MultiLeaf);
        assert!(
            multi
                .required_checks
                .contains(&"test-crate:nodectl-dom-share".to_owned())
        );
        assert!(
            multi
                .required_checks
                .contains(&"test-crate:nodectl-dom-web-services".to_owned())
        );
        assert!(
            multi
                .required_checks
                .contains(&"test-crate:nodectl-assemble".to_owned()),
            "MultiLeaf must include nodectl-assemble integration verification: {:?}",
            multi.required_checks
        );
    }

    #[test]
    fn git_tree_sha_tracks_edits_and_ignores_scratch_receipts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["config", "user.email", "ci@example.com"]);
        run_git(&["config", "user.name", "CI"]);

        let src = root.join("backend/crates/leaf/lib.rs");
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, "pub fn a() -> i32 { 1 }\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        let clean_sha = compute_git_tree_sha(root).unwrap();
        assert_eq!(clean_sha.len(), 64);

        // Writing pass/fail receipts into .agents/scratch must never alter git_tree_sha.
        let fail_receipt = GateReceipt {
            timestamp: format_utc_iso8601(1_735_585_704),
            git_tree_sha: clean_sha.clone(),
            impact_class: ImpactClass::SingleLeaf,
            commands: vec!["cargo test --locked -p nodectl-assemble".into()],
            exit_code: 1,
        };
        let receipt_path = write_gate_receipt(root, &fail_receipt).unwrap();
        let loaded: GateReceipt =
            serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
        assert_eq!(loaded.exit_code, 1);
        assert_eq!(compute_git_tree_sha(root).unwrap(), clean_sha);

        // Editing a tracked file must deterministically change git_tree_sha.
        fs::write(&src, "pub fn a() -> i32 { 2 }\n").unwrap();
        let dirty_sha = compute_git_tree_sha(root).unwrap();
        assert_ne!(dirty_sha, clean_sha);

        // Reverting the tracked file restores the exact original git_tree_sha.
        fs::write(&src, "pub fn a() -> i32 { 1 }\n").unwrap();
        assert_eq!(compute_git_tree_sha(root).unwrap(), clean_sha);
    }
}
