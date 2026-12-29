use anyhow::{Context, Result, ensure};
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

fn read_text(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .trim_start_matches('\u{feff}')
        .to_owned())
}

pub fn slug(heading: &str) -> String {
    use unicode_general_category::{GeneralCategory::*, get_general_category};
    Regex::new("<[^>]*>")
        .unwrap()
        .replace_all(heading, "")
        .to_lowercase()
        .chars()
        .filter(|c| {
            "-_ ".contains(*c)
                || !matches!(
                    get_general_category(*c),
                    ClosePunctuation
                        | ConnectorPunctuation
                        | DashPunctuation
                        | FinalPunctuation
                        | InitialPunctuation
                        | OpenPunctuation
                        | OtherPunctuation
                        | CurrencySymbol
                        | MathSymbol
                        | ModifierSymbol
                        | OtherSymbol
                        | Control
                        | Format
                        | PrivateUse
                        | Surrogate
                        | Unassigned
                )
        })
        .collect::<String>()
        .replace(' ', "-")
}

pub fn anchors(path: &Path) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut counts = BTreeMap::new();
    let mut fence = false;
    let heading = Regex::new(r"^#{1,6}\s+(.+?)\s*#*$")?;
    for line in read_text(path)?.lines() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            fence = !fence;
        }
        if fence {
            continue;
        }
        if let Some(c) = heading.captures(line) {
            let name = slug(&c[1]);
            let count = counts.entry(name.clone()).or_insert(0);
            found.insert(if *count == 0 {
                name
            } else {
                format!("{name}-{count}")
            });
            *count += 1;
        }
    }
    Ok(found)
}

pub fn check(root: &Path) -> Result<()> {
    let root = fs::canonicalize(root)?;
    let output = Command::new("git")
        .current_dir(&root)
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

    let fence = Regex::new(r"(?s)```.*?```")?;
    let links = Regex::new(r"!?\[[^\]]*\]\((<?[^)\n]+>?)\)")?;
    let remote = Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:")?;
    let private =
        Regex::new(r"dash\.cloudflare\.com/[a-f0-9]{32}|(?i:[a-z]:[\\/](?:Users|coder)[\\/])")?;

    let mut errors = Vec::new();
    let mut checked = 0usize;

    for raw in output.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let name = std::str::from_utf8(raw)?;
        // Legacy webui/docs/changes is scheduled for deletion in Wave 5; skip while coexisting.
        if name.starts_with("webui/docs/changes/")
            || name.starts_with("webui/docs/upstream-evidence/")
        {
            continue;
        }
        let path = root.join(name);
        if path.extension().is_none_or(|e| e != "md") || !path.is_file() {
            continue;
        }
        checked += 1;
        let original = read_text(&path)?;
        let content = fence.replace_all(&original, "");

        for cap in links.captures_iter(&content) {
            let link = cap[1].trim().trim_matches(['<', '>']);
            if remote.is_match(link) || link.starts_with("//") {
                continue;
            }
            let (file, fragment) = link.split_once('#').unwrap_or((link, ""));
            let file = file.split('?').next().unwrap_or("");
            let decoded = percent_encoding::percent_decode_str(file).decode_utf8()?;
            let target = if file.is_empty() {
                path.clone()
            } else {
                path.parent().unwrap().join(decoded.as_ref())
            };
            match fs::canonicalize(&target) {
                Ok(target) if target.starts_with(&root) => {
                    if !fragment.is_empty()
                        && target.extension().is_some_and(|e| e == "md")
                        && !anchors(&target)?.contains(
                            percent_encoding::percent_decode_str(fragment)
                                .decode_utf8()?
                                .as_ref(),
                        )
                    {
                        errors.push(format!("{name}: missing anchor {link}"));
                    }
                }
                _ => errors.push(format!("{name}: missing target {link}")),
            }
        }

        if private.is_match(&content) {
            errors.push(format!("{name}: private deployment identifier detected"));
        }
    }

    for err in &errors {
        eprintln!("doccheck: {err}");
    }
    ensure!(
        errors.is_empty(),
        "doccheck found {} error(s)",
        errors.len()
    );
    println!("doccheck passed ({checked} markdown files audited, 0 issues).");
    Ok(())
}
