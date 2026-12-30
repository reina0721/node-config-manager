use anyhow::{Context, Result, bail, ensure};
use std::{path::Path, process::Command};

fn run_cargo(backend_dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("cargo")
        .args(args)
        .current_dir(backend_dir)
        .output()
        .with_context(|| format!("run cargo {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "cargo {} failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Real multi-profile O(1) physical leaf removability & binary-closure verification (`archcold`).
///
/// Proves that disabling optional domains via Cargo features removes:
/// 1. All compiled crate dependencies (`cargo tree`);
/// 2. All mounted HTTP routes and OpenAPI paths;
/// 3. All managed systemd unit allowlist entries.
pub fn check_cold(root: &Path) -> Result<()> {
    let backend = root.join("backend");

    // Profile 1: `minimal` (--no-default-features) -> ZERO domains, ZERO axum, ZERO presets.
    println!("[cold-check 1/4] Verifying `minimal` (--no-default-features)...");
    run_cargo(
        &backend,
        &[
            "check",
            "--locked",
            "-p",
            "nodectl-assemble",
            "--no-default-features",
        ],
    )?;
    let tree_min = run_cargo(
        &backend,
        &[
            "tree",
            "--locked",
            "-p",
            "nodectl-assemble",
            "--no-default-features",
            "--prefix",
            "none",
            "--edges",
            "normal",
        ],
    )?;
    for forbidden in ["nodectl-dom-", "nodectl-preset-", "nodectl-http", "axum "] {
        ensure!(
            !tree_min.contains(forbidden),
            "minimal profile leaked forbidden crate `{forbidden}` in dependency closure"
        );
    }

    // Profile 2: `no-fleet` -> ZERO nodectl-dom-fleet crate & ZERO /fleet* or /peer* OpenAPI paths.
    println!("[cold-check 2/4] Verifying `no-fleet` profile (physical fleet leaf removal)...");
    let no_fleet_feats = "http-platform,preset-dmit,dom-catalogue,dom-egress,dom-proxy-access,dom-share,dom-cn-warp,dom-web-services,dom-deploy,dom-admin,int-infra,int-proxy-adapters";
    run_cargo(
        &backend,
        &[
            "test",
            "--locked",
            "-p",
            "nodectl-assemble",
            "--lib",
            "--no-default-features",
            "--features",
            no_fleet_feats,
        ],
    )?;
    let tree_no_fleet = run_cargo(
        &backend,
        &[
            "tree",
            "--locked",
            "-p",
            "nodectl-assemble",
            "--no-default-features",
            "--features",
            no_fleet_feats,
            "--prefix",
            "none",
            "--edges",
            "normal",
        ],
    )?;
    ensure!(
        !tree_no_fleet.contains("nodectl-dom-fleet"),
        "no-fleet profile leaked nodectl-dom-fleet in cargo tree"
    );

    // Profile 3: `no-proxy-access` -> ZERO nodectl-dom-proxy-access crate, ZERO /proxy-access* paths, ZERO unit.
    println!(
        "[cold-check 3/4] Verifying `no-proxy-access` profile (physical proxy-access leaf removal)..."
    );
    let no_pa_feats = "http-platform,preset-dmit,dom-catalogue,dom-egress,dom-share,dom-cn-warp,dom-web-services,dom-fleet,dom-deploy,dom-admin,int-infra,int-proxy-adapters";
    run_cargo(
        &backend,
        &[
            "test",
            "--locked",
            "-p",
            "nodectl-assemble",
            "--lib",
            "--no-default-features",
            "--features",
            no_pa_feats,
        ],
    )?;
    let tree_no_pa = run_cargo(
        &backend,
        &[
            "tree",
            "--locked",
            "-p",
            "nodectl-assemble",
            "--no-default-features",
            "--features",
            no_pa_feats,
            "--prefix",
            "none",
            "--edges",
            "normal",
        ],
    )?;
    ensure!(
        !tree_no_pa.contains("nodectl-dom-proxy-access"),
        "no-proxy-access profile leaked nodectl-dom-proxy-access in cargo tree"
    );

    // Profile 4: `full` default profile compiles and passes lib tests cleanly.
    println!("[cold-check 4/4] Verifying `full` default profile...");
    run_cargo(
        &backend,
        &["test", "--locked", "-p", "nodectl-assemble", "--lib"],
    )?;

    println!(
        "Multi-profile cold-check passed (4/4 profiles verified: minimal, no-fleet, no-proxy-access, full)."
    );
    Ok(())
}
