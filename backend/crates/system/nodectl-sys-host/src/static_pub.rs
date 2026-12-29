use nodectl_kernel::{DomainError, ErrorCode, fs_atomic::replace_link};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

/// Safe whitelisted publisher for non-secret runtime assets (`0755` dirs / `0644` files)
/// shared cleanly by both `nodectl-dom-cn-warp` and `nodectl-dom-web-services` without cross-leaf coupling.
pub fn publish_nonsecret_assets(
    releases_root: &Path,
    release_id: &str,
    current_link: &Path,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), DomainError> {
    fs::create_dir_all(releases_root)
        .map_err(|e| DomainError::io("create public releases dir", e))?;
    let destination = releases_root.join(release_id);
    if !destination.exists() {
        let tmp = tempfile::Builder::new()
            .prefix(".pub-")
            .tempdir_in(releases_root)
            .map_err(|e| DomainError::io("stage public release dir", e))?;
        for (rel, bytes) in files {
            if rel.contains("..") || rel.starts_with('/') {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!("unsafe relative asset path: {rel}"),
                ));
            }
            let target = tmp.path().join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| DomainError::io("create public asset parent", e))?;
            }
            let mut f = fs::File::create(&target)
                .map_err(|e| DomainError::io("create public asset file", e))?;
            f.write_all(bytes)
                .map_err(|e| DomainError::io("write public asset file", e))?;
            f.sync_all()
                .map_err(|e| DomainError::io("sync public asset file", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
                    .map_err(|e| DomainError::io("chmod public asset", e))?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))
                .map_err(|e| DomainError::io("chmod staged public dir", e))?;
        }
        let staged = tmp.keep();
        fs::rename(&staged, &destination)
            .map_err(|e| DomainError::io("commit public release dir", e))?;
    }
    replace_link(&destination, current_link)
}

pub fn check_public_asset(path: &Path) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| DomainError::io(format!("inspect public asset {}", path.display()), e))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("public asset must be regular file: {}", path.display()),
        ));
    }
    Ok(())
}
