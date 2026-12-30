use nodectl_kernel::{DomainError, ErrorCode, fs_atomic::replace_link};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

fn is_safe_relative_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\\')
        && !rel.contains('\0')
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

#[cfg(unix)]
fn chmod_dir_tree_0755(dir: &Path) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
        .map_err(|e| DomainError::io(format!("chmod public dir {}", dir.display()), e))?;
    for entry in fs::read_dir(dir)
        .map_err(|e| DomainError::io(format!("read public dir {}", dir.display()), e))?
    {
        let entry = entry
            .map_err(|e| DomainError::io(format!("read public entry {}", dir.display()), e))?;
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|e| DomainError::io(format!("stat public entry {}", path.display()), e))?
            .is_dir()
        {
            chmod_dir_tree_0755(&path)?;
        }
    }
    Ok(())
}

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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Explicitly enforce 0755 on both static_root and releases_root so callers running under
        // `umask 077` (e.g. install.sh) never leave Nginx workers unable to traverse `/nc/`.
        if let Some(root_parent) = releases_root.parent()
            && root_parent.is_dir()
        {
            fs::set_permissions(root_parent, fs::Permissions::from_mode(0o755))
                .map_err(|e| DomainError::io("chmod public static root", e))?;
        }
        fs::set_permissions(releases_root, fs::Permissions::from_mode(0o755))
            .map_err(|e| DomainError::io("chmod public releases dir", e))?;
    }
    let destination = releases_root.join(release_id);
    if !destination.exists() {
        let tmp = tempfile::Builder::new()
            .prefix(".pub-")
            .tempdir_in(releases_root)
            .map_err(|e| DomainError::io("stage public release dir", e))?;
        for (rel, bytes) in files {
            if !is_safe_relative_path(rel) {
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
        chmod_dir_tree_0755(tmp.path())?;
        let staged = tmp.keep();
        fs::rename(&staged, &destination)
            .map_err(|e| DomainError::io("commit public release dir", e))?;
    } else {
        #[cfg(unix)]
        chmod_dir_tree_0755(&destination)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_nuxt_ellipsis_filename_and_blocks_parent_dir() {
        assert!(is_safe_relative_path("_nuxt/_...slug_-DYsX1fL3.js"));
        assert!(!is_safe_relative_path("../escape.js"));
        assert!(!is_safe_relative_path("_nuxt/../escape.js"));
        assert!(!is_safe_relative_path("/etc/passwd"));
        assert!(!is_safe_relative_path("_nuxt\\app.js"));

        let tmp = tempfile::tempdir().unwrap();
        let mut bad_files = BTreeMap::new();
        bad_files.insert("../escape.js".into(), b"bad".to_vec());
        assert!(
            publish_nonsecret_assets(
                &tmp.path().join("releases"),
                "rel2",
                &tmp.path().join("current"),
                &bad_files,
            )
            .is_err()
        );
    }
}
