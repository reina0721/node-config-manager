mod arch;
mod docs;
mod surface;
mod workflows;

use anyhow::{Result, bail};
use std::path::PathBuf;

fn repo_root() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    Ok(manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .ok_or_else(|| anyhow::anyhow!("cannot locate repository root from CARGO_MANIFEST_DIR"))?
        .to_path_buf())
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let root = repo_root()?;

    match cmd {
        "version" => println!("{}", env!("CARGO_PKG_VERSION")),
        "arch-check" => arch::check(&root)?,
        "doccheck" => docs::check(&root)?,
        "check-workflows" => workflows::check_workflows(&root)?,
        "check-native" => workflows::check_native(&root)?,
        "schema-export" => surface::export_schema(&root)?,
        "schema-check" => surface::check_schema(&root)?,
        "openapi-export" => surface::export_openapi(&root)?,
        "openapi-check" => surface::check_openapi(&root)?,
        "surface-check" => surface::check_surface(&root)?,
        "surface-record" => {
            let upgrade_guide = args
                .windows(2)
                .find(|w| w[0] == "--upgrade-guide")
                .map(|w| w[1].as_str());
            surface::record_surface(&root, upgrade_guide)?;
        }
        "help" | "--help" | "-h" => {
            println!(
                "Usage: cargo run -p xtask -- <command>\n\
                 Commands:\n\
                   arch-check        Verify 4-quadrant Cargo DAG, zero cross-leaf deps, pure kernel/contracts, preset isolation & error hygiene\n\
                   doccheck          Verify Markdown links, anchors, case sensitivity, private IDs & skill frontmatter\n\
                   check-workflows   Verify immutable 40-hex GitHub Actions pins\n\
                   check-native      Verify zero project-owned non-native scripting dependencies\n\
                   schema-export     Print canonical JSON Schema for node.toml\n\
                   schema-check      Verify backend/schemas/node.schema.json matches Rust model\n\
                   surface-check     Verify backend/docs/specs/surface-lock.json against live contract surface\n\
                   surface-record    Update surface-lock.json (requires --upgrade-guide on breaking removals)\n\
                   version           Print workspace version"
            );
        }
        other => bail!("unknown xtask subcommand: {other}"),
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("xtask: {err:#}");
        std::process::exit(1);
    }
}
