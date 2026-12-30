//! Pure-Rust bounded archive extraction (`zip` and `.tar.gz`) with path-traversal,
//! symlink/hardlink, and decompression-bomb defenses.

use flate2::read::GzDecoder;
use nodectl_kernel::{DomainError, ErrorCode};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, Read, Write},
    path::{Component, Path, PathBuf},
};

const MAX_PREALLOC_BYTES: u64 = 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_TARGZ_STREAM_CAP_BYTES: u64 = 256 * 1024 * 1024;
const STREAM_CAP_ERR_MSG: &str = "decompressed archive stream exceeds safety cap";

struct BoundedReader<R: Read> {
    inner: R,
    remaining: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                STREAM_CAP_ERR_MSG,
            ));
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

fn map_tar_io_err(context: impl Into<String>, err: std::io::Error) -> DomainError {
    if err.kind() == std::io::ErrorKind::InvalidData && err.to_string().contains(STREAM_CAP_ERR_MSG)
    {
        return DomainError::new(ErrorCode::PolicyViolation, STREAM_CAP_ERR_MSG);
    }
    DomainError::io(context, err)
}

fn member_stream_cap(max_bytes: u64) -> u64 {
    max_bytes
        .saturating_mul(2)
        .max(DEFAULT_TARGZ_STREAM_CAP_BYTES)
}

/// Normalize a relative archive member path (stripping leading `./` prefixes) and reject
/// empty paths, absolute paths, Windows drive/prefix paths, backslashes, NUL bytes, and
/// parent-directory traversal (`..`).
pub fn validate_safe_rel_path(raw: &str) -> Result<PathBuf, DomainError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("unsafe archive member path `{raw}`"),
        ));
    }

    let mut trimmed = raw;
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("empty or current-dir archive member path `{raw}`"),
        ));
    }

    let mut normalized = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!("archive path traversal rejected: `{raw}`"),
                ));
            }
        }
    }

    if normalized.as_os_str().is_empty() {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("empty normalized archive member path `{raw}`"),
        ));
    }
    Ok(normalized)
}

fn is_benign_root_dir_entry(raw: &str) -> bool {
    matches!(raw, "." | "./" | "./.")
}

fn read_bounded<R: Read>(
    reader: R,
    declared_size: u64,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, DomainError> {
    if declared_size > max_bytes {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!(
                "archive member `{label}` declared size ({declared_size} B) exceeds cap ({max_bytes} B)"
            ),
        ));
    }
    let prealloc = declared_size.min(max_bytes).min(MAX_PREALLOC_BYTES) as usize;
    let mut out = Vec::with_capacity(prealloc);
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| map_tar_io_err(format!("read archive member `{label}`"), e))?;
    if out.len() as u64 > max_bytes {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("archive member `{label}` decompressed size exceeds cap ({max_bytes} B)"),
        ));
    }
    Ok(out)
}

/// Extract a single regular file member from a `.zip` archive into memory with strict
/// path-traversal, symlink, and decompression-bomb caps.
pub fn extract_zip_member(
    archive_path: &Path,
    member: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, DomainError> {
    let wanted = validate_safe_rel_path(member)?;
    let file = File::open(archive_path)
        .map_err(|e| DomainError::io(format!("open zip archive {}", archive_path.display()), e))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file)).map_err(|e| {
        DomainError::new(
            ErrorCode::ValidationFailed,
            format!("invalid zip archive: {e}"),
        )
    })?;

    for idx in 0..archive.len() {
        let entry = archive.by_index(idx).map_err(|e| {
            DomainError::new(
                ErrorCode::ValidationFailed,
                format!("read zip entry #{idx}: {e}"),
            )
        })?;
        let Some(enclosed) = entry.enclosed_name() else {
            continue;
        };
        let Some(enclosed_str) = enclosed.to_str() else {
            continue;
        };
        let Ok(norm) = validate_safe_rel_path(enclosed_str) else {
            continue;
        };
        if norm != wanted {
            continue;
        }
        let is_unix_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000);
        if entry.is_symlink() || is_unix_symlink || !entry.is_file() {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!(
                    "zip member `{member}` is not a regular file (symlink or directory rejected)"
                ),
            ));
        }
        let declared = entry.size();
        return read_bounded(entry, declared, max_bytes, member);
    }

    Err(DomainError::new(
        ErrorCode::NotFound,
        format!(
            "zip member `{member}` not found in {}",
            archive_path.display()
        ),
    ))
}

/// Extract a single regular file member from a `.tar.gz` archive into memory with strict
/// path-traversal, entry-type, and decompression-bomb caps.
pub fn extract_targz_member(
    archive_path: &Path,
    member: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, DomainError> {
    let wanted = validate_safe_rel_path(member)?;
    let file = File::open(archive_path).map_err(|e| {
        DomainError::io(format!("open tar.gz archive {}", archive_path.display()), e)
    })?;
    let gz = BoundedReader::new(
        GzDecoder::new(BufReader::new(file)),
        member_stream_cap(max_bytes),
    );
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| map_tar_io_err("read tar.gz entries", e))?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| map_tar_io_err("read tar.gz entry", e))?;
        if entry.header().entry_type() == tar::EntryType::XGlobalHeader {
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| map_tar_io_err("read tar.gz entry path", e))?;
        let raw_str = raw_path
            .to_str()
            .ok_or_else(|| DomainError::new(ErrorCode::PolicyViolation, "non-UTF-8 tar.gz path"))?;
        if is_benign_root_dir_entry(raw_str) {
            continue;
        }
        let norm = validate_safe_rel_path(raw_str)?;
        if norm != wanted {
            continue;
        }
        if entry.header().entry_type() != tar::EntryType::Regular {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("tar.gz member `{member}` must be a regular file"),
            ));
        }
        let declared = entry.size();
        return read_bounded(entry, declared, max_bytes, member);
    }

    Err(DomainError::new(
        ErrorCode::NotFound,
        format!(
            "tar.gz member `{member}` not found in {}",
            archive_path.display()
        ),
    ))
}

/// Stream a single regular file member from a `.tar.gz` archive directly to `dest` (via a
/// sibling temp file + atomic persist), returning its lowercase hex SHA-256 digest while
/// enforcing `max_bytes` as a hard decompression-bomb cap.
pub fn extract_targz_member_to_file(
    archive_path: &Path,
    member: &str,
    dest: &Path,
    max_bytes: u64,
) -> Result<String, DomainError> {
    let wanted = validate_safe_rel_path(member)?;
    let parent = dest
        .parent()
        .ok_or_else(|| DomainError::validation("missing destination parent directory"))?;
    let file = File::open(archive_path).map_err(|e| {
        DomainError::io(format!("open tar.gz archive {}", archive_path.display()), e)
    })?;
    let gz = BoundedReader::new(
        GzDecoder::new(BufReader::new(file)),
        member_stream_cap(max_bytes),
    );
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| map_tar_io_err("read tar.gz entries", e))?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| map_tar_io_err("read tar.gz entry", e))?;
        if entry.header().entry_type() == tar::EntryType::XGlobalHeader {
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| map_tar_io_err("read tar.gz entry path", e))?;
        let raw_str = raw_path
            .to_str()
            .ok_or_else(|| DomainError::new(ErrorCode::PolicyViolation, "non-UTF-8 tar.gz path"))?;
        if is_benign_root_dir_entry(raw_str) {
            continue;
        }
        let norm = validate_safe_rel_path(raw_str)?;
        if norm != wanted {
            continue;
        }
        if entry.header().entry_type() != tar::EntryType::Regular {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("tar.gz member `{member}` must be a regular file"),
            ));
        }
        if entry.size() > max_bytes {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("tar.gz member `{member}` exceeds cap ({max_bytes} B)"),
            ));
        }

        let mut staged = tempfile::NamedTempFile::new_in(parent)
            .map_err(|e| DomainError::io("create temp file for extracted member", e))?;
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| map_tar_io_err(format!("stream tar.gz member `{member}`"), e))?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > max_bytes {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!(
                        "tar.gz member `{member}` decompressed size exceeds cap ({max_bytes} B)"
                    ),
                ));
            }
            hasher.update(&buf[..n]);
            staged
                .write_all(&buf[..n])
                .map_err(|e| DomainError::io("write extracted tar.gz member", e))?;
        }
        staged
            .as_file()
            .sync_all()
            .map_err(|e| DomainError::io("sync extracted tar.gz member", e))?;
        staged
            .persist(dest)
            .map_err(|e| DomainError::io("persist extracted tar.gz member", e.error))?;
        return Ok(hex::encode(hasher.finalize()));
    }

    Err(DomainError::new(
        ErrorCode::NotFound,
        format!(
            "tar.gz member `{member}` not found in {}",
            archive_path.display()
        ),
    ))
}

/// Extract multiple named regular file members from a `.tar.gz` archive in a single
/// decompression pass, enforcing both per-file and total uncompressed byte budgets.
pub fn extract_targz_members_map(
    archive_path: &Path,
    wanted: &BTreeSet<String>,
    max_total_bytes: u64,
    max_file_bytes: u64,
) -> Result<BTreeMap<String, Vec<u8>>, DomainError> {
    let mut wanted_by_norm: BTreeMap<PathBuf, String> = BTreeMap::new();
    for raw in wanted {
        let norm = validate_safe_rel_path(raw)?;
        wanted_by_norm.insert(norm, raw.clone());
    }

    let file = File::open(archive_path).map_err(|e| {
        DomainError::io(format!("open tar.gz archive {}", archive_path.display()), e)
    })?;
    let gz = BoundedReader::new(
        GzDecoder::new(BufReader::new(file)),
        member_stream_cap(max_total_bytes),
    );
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| map_tar_io_err("read tar.gz entries", e))?;

    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| map_tar_io_err("read tar.gz entry", e))?;
        if entry.header().entry_type() == tar::EntryType::XGlobalHeader {
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| map_tar_io_err("read tar.gz entry path", e))?;
        let raw_str = raw_path
            .to_str()
            .ok_or_else(|| DomainError::new(ErrorCode::PolicyViolation, "non-UTF-8 tar.gz path"))?;
        if is_benign_root_dir_entry(raw_str) {
            continue;
        }
        let norm = validate_safe_rel_path(raw_str)?;
        let Some(orig_key) = wanted_by_norm.get(&norm) else {
            continue;
        };
        if entry.header().entry_type() != tar::EntryType::Regular {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("tar.gz member `{orig_key}` must be a regular file"),
            ));
        }
        let remaining_total = max_total_bytes.saturating_sub(total_bytes);
        let cap = max_file_bytes.min(remaining_total);
        let declared = entry.size();
        let bytes = read_bounded(entry, declared, cap, orig_key)?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > max_total_bytes {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("tar.gz extracted total bytes exceed cap ({max_total_bytes} B)"),
            ));
        }
        extracted.insert(orig_key.clone(), bytes);
        if extracted.len() == wanted_by_norm.len() {
            break;
        }
    }

    for key in wanted {
        if !extracted.contains_key(key) {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                format!(
                    "tar.gz member `{key}` not found in {}",
                    archive_path.display()
                ),
            ));
        }
    }

    Ok(extracted)
}

/// Extract a `.tar.gz` directory tree into `dest_dir` while strictly rejecting symlinks,
/// hardlinks, special device/FIFO entries, path traversal, excessive file counts, and
/// excessive total decompressed bytes.
pub fn extract_targz_dir_bounded(
    archive_path: &Path,
    dest_dir: &Path,
    max_total_bytes: u64,
    max_files: usize,
) -> Result<(), DomainError> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| DomainError::io(format!("create extract dir {}", dest_dir.display()), e))?;

    let file = File::open(archive_path).map_err(|e| {
        DomainError::io(format!("open tar.gz archive {}", archive_path.display()), e)
    })?;
    let stream_cap = max_total_bytes
        .saturating_add((max_files as u64).saturating_mul(4096))
        .saturating_add(64 * 1024);
    let gz = BoundedReader::new(GzDecoder::new(BufReader::new(file)), stream_cap);
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| map_tar_io_err("read tar.gz entries", e))?;

    let mut file_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut buf = [0u8; STREAM_CHUNK_BYTES];

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| map_tar_io_err("read tar.gz entry", e))?;
        let etype = entry.header().entry_type();
        if etype == tar::EntryType::XGlobalHeader {
            continue;
        }
        let raw_str = {
            let raw_path = entry
                .path()
                .map_err(|e| map_tar_io_err("read tar.gz entry path", e))?;
            raw_path
                .to_str()
                .ok_or_else(|| {
                    DomainError::new(ErrorCode::PolicyViolation, "non-UTF-8 tar.gz path")
                })?
                .to_owned()
        };

        if is_benign_root_dir_entry(&raw_str) && etype == tar::EntryType::Directory {
            continue;
        }
        let norm = validate_safe_rel_path(&raw_str)?;
        let target = dest_dir.join(&norm);

        match etype {
            tar::EntryType::XGlobalHeader => continue,
            tar::EntryType::Directory => {
                file_count = file_count.saturating_add(1);
                if file_count > max_files {
                    return Err(DomainError::new(
                        ErrorCode::PolicyViolation,
                        format!("tar.gz file count exceeds cap ({max_files})"),
                    ));
                }
                fs::create_dir_all(&target)
                    .map_err(|e| DomainError::io(format!("create dir {}", target.display()), e))?;
            }
            tar::EntryType::Regular => {
                file_count = file_count.saturating_add(1);
                if file_count > max_files {
                    return Err(DomainError::new(
                        ErrorCode::PolicyViolation,
                        format!("tar.gz file count exceeds cap ({max_files})"),
                    ));
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        DomainError::io(format!("create parent dir {}", parent.display()), e)
                    })?;
                }
                let mut out = File::create(&target)
                    .map_err(|e| DomainError::io(format!("create file {}", target.display()), e))?;
                loop {
                    let n = entry
                        .read(&mut buf)
                        .map_err(|e| map_tar_io_err(format!("read tar.gz entry `{raw_str}`"), e))?;
                    if n == 0 {
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > max_total_bytes {
                        return Err(DomainError::new(
                            ErrorCode::PolicyViolation,
                            format!(
                                "tar.gz total decompressed size exceeds cap ({max_total_bytes} B)"
                            ),
                        ));
                    }
                    out.write_all(&buf[..n])
                        .map_err(|e| DomainError::io(format!("write {}", target.display()), e))?;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = entry.header().mode().unwrap_or(0o644);
                    let safe_mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
                    fs::set_permissions(&target, fs::Permissions::from_mode(safe_mode))
                        .map_err(|e| DomainError::io(format!("chmod {}", target.display()), e))?;
                }
            }
            tar::EntryType::Symlink | tar::EntryType::Link => {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!("tar.gz symlink/hardlink rejected: `{raw_str}`"),
                ));
            }
            other => {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!("unsupported tar.gz entry type `{other:?}` for `{raw_str}`"),
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use nodectl_kernel::digest_bytes;
    use zip::write::SimpleFileOptions;

    fn build_test_zip(
        path: &Path,
        entries: &[(&str, &[u8], Option<u32>)],
        symlinks: &[(&str, &str)],
    ) {
        let file = File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        for (name, data, mode) in entries {
            let mut opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            if let Some(m) = mode {
                opts = opts.unix_permissions(*m);
            }
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        for (name, target) in symlinks {
            writer
                .add_symlink(*name, *target, SimpleFileOptions::default())
                .unwrap();
        }
        writer.finish().unwrap();
    }

    fn build_test_targz(path: &Path, files: &[(&str, &[u8])], symlinks: &[(&str, &str)]) {
        let file = File::create(path).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, *name, *data).unwrap();
        }
        for (name, target) in symlinks {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder.append_link(&mut header, *name, *target).unwrap();
        }
        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap();
    }

    #[test]
    fn validate_safe_rel_path_normalizes_curdir_and_rejects_traversal() {
        assert_eq!(
            validate_safe_rel_path("./webui/200.html").unwrap(),
            PathBuf::from("webui/200.html")
        );
        assert_eq!(
            validate_safe_rel_path("nodectl").unwrap(),
            PathBuf::from("nodectl")
        );
        for bad in [
            "",
            ".",
            "./",
            "/",
            "/etc/passwd",
            "../evil",
            "foo/../../evil",
            "foo\\bar",
            "foo\0bar",
        ] {
            let err = validate_safe_rel_path(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PolicyViolation,
                "expected rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn zip_extraction_succeeds_and_rejects_symlinks_traversal_and_bombs() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("sample.zip");
        let payload = vec![b'A'; 4096];
        build_test_zip(
            &zip_path,
            &[("xray", &payload, Some(0o100755))],
            &[("link", "/etc/passwd")],
        );

        let extracted = extract_zip_member(&zip_path, "xray", 8192).unwrap();
        assert_eq!(extracted, payload);

        // Symlink entry must be rejected with PolicyViolation
        let sym_err = extract_zip_member(&zip_path, "link", 8192).unwrap_err();
        assert_eq!(sym_err.code, ErrorCode::PolicyViolation);

        // Traversal member name must be rejected
        let trav_err = extract_zip_member(&zip_path, "../evil", 8192).unwrap_err();
        assert_eq!(trav_err.code, ErrorCode::PolicyViolation);

        // Decompression bomb cap must reject payloads exceeding max_bytes
        let bomb_err = extract_zip_member(&zip_path, "xray", 1024).unwrap_err();
        assert_eq!(bomb_err.code, ErrorCode::PolicyViolation);
    }

    #[test]
    fn targz_extraction_supports_single_multi_streaming_and_rejects_symlinks_and_bombs() {
        let tmp = tempfile::tempdir().unwrap();
        let tgz_path = tmp.path().join("release.tar.gz");
        let bin_data = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        let big_data = vec![b'Z'; 8192];
        build_test_targz(
            &tgz_path,
            &[
                ("nodectl", &bin_data),
                ("webui/index.html", b"<html>ok</html>"),
                ("big.bin", &big_data),
            ],
            &[],
        );

        // Single member into memory
        assert_eq!(
            extract_targz_member(&tgz_path, "./nodectl", 1024).unwrap(),
            bin_data
        );

        // Streaming to file + inline SHA-256
        let out_bin = tmp.path().join("nodectl-out");
        let sha = extract_targz_member_to_file(&tgz_path, "nodectl", &out_bin, 1024).unwrap();
        assert_eq!(sha, digest_bytes(&bin_data));
        assert_eq!(fs::read(&out_bin).unwrap(), bin_data);

        // Single-pass multi-member map
        let wanted = BTreeSet::from(["nodectl".to_owned(), "webui/index.html".to_owned()]);
        let map = extract_targz_members_map(&tgz_path, &wanted, 4096, 2048).unwrap();
        assert_eq!(map.get("nodectl").unwrap(), &bin_data);
        assert_eq!(map.get("webui/index.html").unwrap(), b"<html>ok</html>");

        // Decompression bomb cap rejection
        let cap_err = extract_targz_member(&tgz_path, "big.bin", 1024).unwrap_err();
        assert_eq!(cap_err.code, ErrorCode::PolicyViolation);

        // Bounded dir extraction succeeds for clean archive
        let dest = tmp.path().join("clean-dir");
        extract_targz_dir_bounded(&tgz_path, &dest, 1024 * 1024, 16).unwrap();
        assert_eq!(
            fs::read(dest.join("webui/index.html")).unwrap(),
            b"<html>ok</html>"
        );

        // File count cap rejection
        let count_err =
            extract_targz_dir_bounded(&tgz_path, &tmp.path().join("small"), 1024 * 1024, 2)
                .unwrap_err();
        assert_eq!(count_err.code, ErrorCode::PolicyViolation);

        // Symlink inside tar.gz must be rejected
        let sym_tgz = tmp.path().join("symlink.tar.gz");
        build_test_targz(&sym_tgz, &[], &[("evil-link", "/etc/shadow")]);
        let sym_err =
            extract_targz_dir_bounded(&sym_tgz, &tmp.path().join("sym-out"), 1024 * 1024, 16)
                .unwrap_err();
        assert_eq!(sym_err.code, ErrorCode::PolicyViolation);
    }

    #[test]
    fn extract_targz_dir_bounded_ignores_pax_global_header_and_counts_directories_and_stops_stream_bomb()
     {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Archive with `XGlobalHeader` (`pax_global_header`) + regular file succeeds.
        let pax_tgz = tmp.path().join("git-archive.tar.gz");
        {
            let file = File::create(&pax_tgz).unwrap();
            let enc = GzEncoder::new(file, Compression::default());
            let mut builder = tar::Builder::new(enc);

            let pax_payload = b"52 comment=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n";
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XGlobalHeader);
            pax_hdr.set_size(pax_payload.len() as u64);
            pax_hdr.set_mode(0o644);
            pax_hdr.set_cksum();
            builder
                .append_data(&mut pax_hdr, "pax_global_header", &pax_payload[..])
                .unwrap();

            let script = b"#!/bin/sh\necho acme\n";
            let mut file_hdr = tar::Header::new_ustar();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(script.len() as u64);
            file_hdr.set_mode(0o755);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "acme.sh-3.1.8/acme.sh", &script[..])
                .unwrap();

            let enc = builder.into_inner().unwrap();
            enc.finish().unwrap();
        }
        let pax_out = tmp.path().join("pax-out");
        extract_targz_dir_bounded(&pax_tgz, &pax_out, 1024 * 1024, 16).unwrap();
        assert_eq!(
            fs::read(pax_out.join("acme.sh-3.1.8/acme.sh")).unwrap(),
            b"#!/bin/sh\necho acme\n"
        );

        // 2. Directory entries count against `max_files` to prevent inode exhaustion.
        let dir_tgz = tmp.path().join("dirs.tar.gz");
        {
            let file = File::create(&dir_tgz).unwrap();
            let enc = GzEncoder::new(file, Compression::default());
            let mut builder = tar::Builder::new(enc);
            for idx in 0..4 {
                let mut dir_hdr = tar::Header::new_gnu();
                dir_hdr.set_entry_type(tar::EntryType::Directory);
                dir_hdr.set_size(0);
                dir_hdr.set_mode(0o755);
                dir_hdr.set_cksum();
                builder
                    .append_data(&mut dir_hdr, format!("d{idx}"), std::io::empty())
                    .unwrap();
            }
            let enc = builder.into_inner().unwrap();
            enc.finish().unwrap();
        }
        let dir_err =
            extract_targz_dir_bounded(&dir_tgz, &tmp.path().join("dirs-out"), 1024 * 1024, 3)
                .unwrap_err();
        assert_eq!(dir_err.code, ErrorCode::PolicyViolation);

        // 3. `BoundedReader` stops a decompressed stream-cap bomb (even inside skipped XGlobalHeader).
        let bomb_tgz = tmp.path().join("stream-bomb.tar.gz");
        {
            let file = File::create(&bomb_tgz).unwrap();
            let enc = GzEncoder::new(file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let big_pax = vec![b'0'; 256 * 1024];
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XGlobalHeader);
            pax_hdr.set_size(big_pax.len() as u64);
            pax_hdr.set_mode(0o644);
            pax_hdr.set_cksum();
            builder
                .append_data(&mut pax_hdr, "pax_global_header", &big_pax[..])
                .unwrap();
            let enc = builder.into_inner().unwrap();
            enc.finish().unwrap();
        }
        let bomb_err = extract_targz_dir_bounded(&bomb_tgz, &tmp.path().join("bomb-out"), 4096, 4)
            .unwrap_err();
        assert_eq!(bomb_err.code, ErrorCode::PolicyViolation);
        assert!(bomb_err.detail.contains(STREAM_CAP_ERR_MSG));
    }
}
