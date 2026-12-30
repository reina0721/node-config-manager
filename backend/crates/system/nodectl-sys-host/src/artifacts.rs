use crate::exec::HostProcessRunner;
use nodectl_contracts::ports::{CommandSpec, ProcessRunner};
use nodectl_kernel::{DomainError, ErrorCode, digest_bytes, versions_lock};
use std::{fs, io::Write, path::Path, time::Duration};

pub fn component_digest(component: &str) -> Result<String, DomainError> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "unsupported CPU architecture",
            ));
        }
    };
    let field = format!("linux_{arch}_binary_sha256");
    Ok(versions_lock().string_field(component, &field)?.to_owned())
}

pub fn validate_service_elf(binary: &[u8], asset: &str) -> Result<(), DomainError> {
    let machine: u16 = match asset {
        "linux_amd64" => 62,
        "linux_arm64" => 183,
        _ => {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "unsupported service asset architecture",
            ));
        }
    };
    if binary.len() < 64
        || !binary.starts_with(b"\x7fELF")
        || binary[4] != 2
        || binary[5] != 1
        || binary[6] != 1
        || u16::from_le_bytes([binary[18], binary[19]]) != machine
    {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            "pinned service executable has invalid ELF format or architecture",
        ));
    }
    Ok(())
}

/// Fetch and verify one pinned upstream asset via the kernel versions lock.
pub fn fetch_locked_asset(component: &str, asset: &str) -> Result<Vec<u8>, DomainError> {
    let lock = versions_lock().component(component)?;
    let url = lock
        .get(format!("{asset}_url"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| DomainError::new(ErrorCode::Internal, "pinned URL missing"))?;
    let expected_digest = lock
        .get(format!("{asset}_sha256"))
        .or_else(|| lock.get(format!("{asset}_archive_sha256")))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| DomainError::new(ErrorCode::Internal, "pinned SHA256 missing"))?;

    let device_geodata = component == "device-geodata";
    let trusted_host = if device_geodata {
        "https://download.db-ip.com/free/"
    } else {
        "https://github.com/"
    };
    if !url.starts_with(trusted_host) || expected_digest.len() != 64 {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            "invalid artifact lock URL or digest",
        ));
    }

    let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create artifact tempdir", e))?;
    let archive_path = tmp.path().join("asset");
    let archive_str = archive_path
        .to_str()
        .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "non-UTF-8 tempdir path"))?;

    let mut curl_spec = CommandSpec::new(
        "curl",
        [
            "--disable",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "20",
            "--max-time",
            "600",
            "-o",
            archive_str,
            url,
        ],
    )
    .with_timeout(Duration::from_secs(610));
    curl_spec.inherit_proxy_env = true;
    HostProcessRunner.run(&curl_spec)?;

    let bytes =
        fs::read(&archive_path).map_err(|e| DomainError::io("read downloaded artifact", e))?;
    if digest_bytes(&bytes) != expected_digest {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            "pinned artifact SHA-256 mismatch",
        ));
    }
    if component == "geodata" || device_geodata {
        return Ok(bytes);
    }

    let member = lock
        .get(format!("{asset}_archive_member"))
        .or_else(|| lock.get("archive_member"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| DomainError::new(ErrorCode::Internal, "pinned archive member missing"))?;

    let extract_dir = tmp.path().join("extract");
    fs::create_dir_all(&extract_dir).map_err(|e| DomainError::io("create extract dir", e))?;
    let extract_str = extract_dir
        .to_str()
        .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "non-UTF-8 extract dir"))?;
    HostProcessRunner.run(&CommandSpec::new(
        "tar",
        ["-xzf", archive_str, "-C", extract_str, "--", member],
    ))?;
    let extracted_path = extract_dir.join(member);
    let binary =
        fs::read(&extracted_path).map_err(|e| DomainError::io("read extracted artifact", e))?;
    validate_service_elf(&binary, asset)?;
    Ok(binary)
}

pub fn install_component(component: &str, path: &Path) -> Result<(), DomainError> {
    if !cfg!(target_os = "linux") {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "native service binaries require Linux",
        ));
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "unsupported architecture",
            ));
        }
    };
    let expected = component_digest(component)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "refusing to replace non-regular service binary",
            ));
        }
        let observed = digest_bytes(
            &fs::read(path).map_err(|e| DomainError::io("read existing service binary", e))?,
        );
        if observed == expected {
            return write_receipt(path, &expected);
        }
    }

    let bytes = fetch_locked_asset(component, &format!("linux_{arch}"))?;
    if digest_bytes(&bytes) != expected {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            "service executable digest differs from lock",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "missing binary parent"))?;
    let mut staged =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| DomainError::io("stage binary", e))?;
    staged
        .write_all(&bytes)
        .map_err(|e| DomainError::io("write binary", e))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|e| DomainError::io("sync binary", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| DomainError::io("chmod binary", e))?;
    }
    staged
        .persist(path)
        .map_err(|e| DomainError::io("persist binary", e.error))?;
    write_receipt(path, &expected)
}

fn write_receipt(path: &Path, expected: &str) -> Result<(), DomainError> {
    let parent = path
        .parent()
        .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "missing receipt parent"))?;
    let mut receipt = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| DomainError::io("stage binary receipt", e))?;
    receipt
        .write_all(expected.as_bytes())
        .map_err(|e| DomainError::io("write binary receipt", e))?;
    receipt
        .as_file()
        .sync_all()
        .map_err(|e| DomainError::io("sync binary receipt", e))?;
    receipt
        .persist(path.with_extension("nodectl-sha256"))
        .map_err(|e| DomainError::io("persist binary receipt", e.error))?;
    Ok(())
}
