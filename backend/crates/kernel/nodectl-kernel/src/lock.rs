use crate::{
    error::{DomainError, ErrorCode},
    fs_atomic::{check_private, private_dir},
};
use fs2::FileExt;
use std::{
    fs::{File, OpenOptions},
    path::Path,
    time::{Duration, Instant},
};

/// Exclusive owner-only file lock guard releasing on drop.
pub struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    pub fn acquire(path: &Path, wait: Option<Duration>) -> Result<Self, DomainError> {
        if let Some(parent) = path.parent() {
            private_dir(parent)?;
        }
        if path.exists() {
            check_private(path, false)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .map_err(|e| DomainError::io(format!("open lock {}", path.display()), e))?;

        let started = Instant::now();
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => return Ok(Self { file }),
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        && wait.is_some_and(|limit| started.elapsed() < limit) =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => {
                    return Err(DomainError::new(
                        ErrorCode::Busy,
                        "another nodectl operation is running",
                    )
                    .with_source(err));
                }
            }
        }
    }

    pub fn file(&self) -> &File {
        &self.file
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_lock_blocks_second_holder_until_drop() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("lock");
        let first = FileLockGuard::acquire(&lock_path, None).unwrap();
        let err = FileLockGuard::acquire(&lock_path, None).err().unwrap();
        assert_eq!(err.code, ErrorCode::Busy);
        drop(first);
        let _second = FileLockGuard::acquire(&lock_path, None).unwrap();
    }
}
