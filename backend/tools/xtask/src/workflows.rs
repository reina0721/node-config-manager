use anyhow::{Context, Result, ensure};
use regex::Regex;
use std::{fs, path::Path, process::Command};

pub fn check_workflows(root: &Path) -> Result<()> {
    let uses = Regex::new(r"uses:\s*([^\s#]+)")?;
    let immutable = Regex::new(r"^[^@]+@[0-9a-f]{40}$")?;
    let dir = root.join(".github/workflows");
    for entry in fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "yml" && e != "yaml") {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        for cap in uses.captures_iter(&text) {
            ensure!(
                cap[1].starts_with("./") || immutable.is_match(&cap[1]),
                "{}: mutable GitHub Action reference `{}` (pin to 40-hex SHA)",
                path.display(),
                &cap[1]
            );
        }
    }
    println!("check-workflows passed.");
    Ok(())
}

pub fn check_native(root: &Path) -> Result<()> {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "safe.directory=*",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ])
        .output()
        .context("git ls-files")?;
    ensure!(output.status.success(), "git ls-files failed");
    let runtime =
        Regex::new(r"(?i)\bpython(?:[0-9.]*)?\b|\bpyo3\b|\bvirtualenv\b|\bpip[0-9]*\s+install")?;

    for raw in output.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let file = std::str::from_utf8(raw)?;
        let path = root.join(file);
        if !path.is_file() {
            continue;
        }
        ensure!(
            ![Some("py"), Some("pyc")].contains(&path.extension().and_then(|v| v.to_str())),
            "project-owned Python source remains: {file}"
        );
        if file == "backend/tools/xtask/src/workflows.rs" || file == "src/bin/repo-tools.rs" {
            continue;
        }
        if [
            Some("rs"),
            Some("sh"),
            Some("yml"),
            Some("yaml"),
            Some("toml"),
        ]
        .contains(&path.extension().and_then(|v| v.to_str()))
            || file.contains("Dockerfile")
        {
            let content = fs::read_to_string(&path)?;
            ensure!(
                !runtime.is_match(&content),
                "project-owned Python dependency remains in {file}"
            );
        }
    }
    println!("check-native passed (zero project-owned Python dependencies).");
    Ok(())
}
