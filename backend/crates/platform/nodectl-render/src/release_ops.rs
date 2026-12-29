use crate::{
    client_export::{mihomo_proxies_yaml, mihomo_weighted_yaml},
    engine::{TEMPLATE_VERSION, render_files, render_profiles},
};
use nodectl_contracts::{ValidatedConfig, spi::RenderContributor};
use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, private_dir},
    redact_text,
};
use nodectl_sys_store::{Manifest, ReleaseStore};
use std::{fs, path::Path, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientExportFormat {
    Xray,
    Mihomo,
    All,
}

pub fn render_to_store(
    store: &ReleaseStore,
    contributors: &[Arc<dyn RenderContributor>],
) -> Result<String, DomainError> {
    let validated = store.load_validated_inputs()?;
    let files = render_files(&validated, contributors, TEMPLATE_VERSION)?;
    store.commit_rendered_release(
        &validated,
        TEMPLATE_VERSION,
        env!("CARGO_PKG_VERSION"),
        files,
    )
}

pub fn verify_release(
    store: &ReleaseStore,
    id: &str,
    contributors: &[Arc<dyn RenderContributor>],
) -> Result<(ValidatedConfig, Manifest), DomainError> {
    let (manifest, config, secrets) = store.read_manifest(id)?;
    let validated = ValidatedConfig::try_new(config, secrets)?;
    let expected = render_files(&validated, contributors, &manifest.template_version)?;
    store.verify_file_tree(id, &manifest, &expected)?;
    Ok((validated, manifest))
}

pub fn diff_release(
    store: &ReleaseStore,
    id: &str,
    contributors: &[Arc<dyn RenderContributor>],
) -> Result<String, DomainError> {
    let (validated, _) = verify_release(store, id, contributors)?;
    let previous = store.pointer_raw("current")?;
    let mut secrets: Vec<String> = validated
        .secrets()
        .sensitive()
        .into_iter()
        .map(str::to_owned)
        .collect();
    if let Some(old) = &previous
        && let Ok((old_val, _)) = verify_release(store, old, contributors)
    {
        secrets.extend(old_val.secrets().sensitive().into_iter().map(str::to_owned));
    }

    let mut output = format!("Candidate: {id}\n");
    for (name, service) in [
        ("xray.json", "xray"),
        ("nginx.conf", "nginx"),
        ("systemd/xray.service", "xray"),
        ("systemd/nginx.service", "nginx"),
        ("systemd/usque-warp.service", "usque-warp"),
        ("operations.json", "operations"),
        ("clients/profiles.json", "clients"),
    ] {
        let before = match &previous {
            Some(old) => {
                fs::read_to_string(store.release_path(old)?.join(name)).unwrap_or_default()
            }
            None => String::new(),
        };
        let after = fs::read_to_string(store.release_path(id)?.join(name))
            .map_err(|e| DomainError::io(format!("read candidate {name}"), e))?;
        if before != after {
            output.push_str(&format!("Affected: {service} ({name})\n"));
            let rb = redact_text(before, &secrets);
            let ra = redact_text(after, &secrets);
            output.push_str(
                &similar::TextDiff::from_lines(&rb, &ra)
                    .unified_diff()
                    .context_radius(3)
                    .header("current", name)
                    .to_string(),
            );
            if rb == ra {
                output.push_str("Protected credential changed.\n");
            }
        }
    }
    Ok(output)
}

pub fn export_clients(
    store: &ReleaseStore,
    output_dir: &Path,
    format: ClientExportFormat,
    contributors: &[Arc<dyn RenderContributor>],
) -> Result<(), DomainError> {
    let current = store
        .pointer_raw("current")?
        .ok_or_else(|| DomainError::new(ErrorCode::NotDeployed, "no applied release to export"))?;
    let (validated, _) = verify_release(store, &current, contributors)?;
    private_dir(output_dir)?;
    if matches!(format, ClientExportFormat::Xray | ClientExportFormat::All) {
        let src = fs::read(store.release_path(&current)?.join("clients/profiles.json"))
            .map_err(|e| DomainError::io("read profiles.json", e))?;
        atomic_write(&output_dir.join("profiles.json"), &src)?;
    }
    if matches!(format, ClientExportFormat::Mihomo | ClientExportFormat::All) {
        let yaml = mihomo_proxies_yaml(validated.config(), validated.secrets())?;
        atomic_write(&output_dir.join("proxies.yaml"), &yaml)?;
        let weighted = mihomo_weighted_yaml(validated.config(), validated.secrets(), None)?;
        atomic_write(&output_dir.join("mihomo-weighted.yaml"), &weighted)?;
        let profiles = render_profiles(validated.config(), validated.secrets())?;
        let weights: Vec<_> = profiles["profiles"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| serde_json::json!({ "name": p["name"], "weight": p["weight"] }))
            .collect();
        let bytes = serde_json::to_vec_pretty(&weights).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode weights.json").with_source(e)
        })?;
        atomic_write(&output_dir.join("weights.json"), &bytes)?;
    }
    Ok(())
}
