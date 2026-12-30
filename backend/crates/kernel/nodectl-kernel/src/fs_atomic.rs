use crate::error::{DomainError, ErrorCode};
#[cfg(unix)]
use std::fs::File;
use std::{fs, io::Write, path::Path};

/// Ensure `path` exists as a regular owner-only directory (`0700` on Unix).
pub fn private_dir(path: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if path.exists() {
            let meta = fs::symlink_metadata(path)
                .map_err(|e| DomainError::io(format!("inspect {}", path.display()), e))?;
            if meta.is_dir() && (meta.mode() & 0o077 != 0) {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|e| DomainError::io(format!("chmod {}", path.display()), e))?;
            }
            return check_private(path, true);
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| DomainError::io(format!("create {}", path.display()), e))?;
    }
    #[cfg(not(unix))]
    {
        if path.exists() {
            return check_private(path, true);
        }
        fs::create_dir_all(path)
            .map_err(|e| DomainError::io(format!("create {}", path.display()), e))?;
    }
    check_private(path, true)
}

/// Verify that `path` is a non-symlink regular file or directory with owner-only mode on Unix.
pub fn check_private(path: &Path, dir: bool) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| DomainError::io(format!("inspect {}", path.display()), e))?;
    if meta.file_type().is_symlink() || (dir && !meta.is_dir()) || (!dir && !meta.is_file()) {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!(
                "expected regular protected {}: {}",
                if dir { "directory" } else { "file" },
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("require owner-only permissions on {}", path.display()),
            ));
        }
    }
    Ok(())
}

/// Atomically write `bytes` via same-directory temp file + `fsync` + rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), DomainError> {
    let parent = path.parent().ok_or_else(|| {
        DomainError::new(
            ErrorCode::InvalidInput,
            format!("missing parent directory for {}", path.display()),
        )
    })?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| DomainError::io(format!("stage temp file in {}", parent.display()), e))?;
    tmp.write_all(bytes)
        .map_err(|e| DomainError::io(format!("write {}", path.display()), e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| DomainError::io(format!("sync {}", path.display()), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| DomainError::io(format!("chmod {}", path.display()), e))?;
    }
    tmp.persist(path)
        .map_err(|e| DomainError::io(format!("persist {}", path.display()), e.error))?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| DomainError::io(format!("sync parent {}", parent.display()), e))?;
    Ok(())
}

/// Atomically replace a symlink target on Unix.
pub fn replace_link(target: &Path, destination: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp =
            destination.with_file_name(format!(".nodectl-link-{}-{nanos}", std::process::id()));
        std::os::unix::fs::symlink(target, &temp)
            .map_err(|e| DomainError::io(format!("symlink {}", temp.display()), e))?;
        if let Err(e) = fs::rename(&temp, destination) {
            let _ = fs::remove_file(&temp);
            return Err(DomainError::io(
                format!("rename link {}", destination.display()),
                e,
            ));
        }
        if let Some(parent) = destination.parent() {
            File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|e| DomainError::io(format!("sync parent {}", parent.display()), e))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (target, destination);
        Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "atomic symlink replacement requires Unix",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_and_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state.json");
        atomic_write(&file, b"v1").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"v1");
        atomic_write(&file, b"v2").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"v2");
    }
}
