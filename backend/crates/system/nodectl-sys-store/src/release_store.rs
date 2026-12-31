use nodectl_contracts::{Config, Secrets, ValidatedConfig};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes, digest_file,
    fs_atomic::{atomic_write, check_private, private_dir, replace_link},
    lock::FileLockGuard,
};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::File;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Canonical Unix permission mode associated with a rendered release artifact path in the Merkle tree.
pub fn canonical_artifact_mode(rel_path: &str) -> u32 {
    match rel_path {
        "xray.json" | "source/node.toml" | "source/secrets.json" | "clients/profiles.json" => 0o600,
        _ => 0o644,
    }
}

/// Compute an RFC 6962 domain-separated binary Merkle root over sorted `(path, octal_mode, content_sha256)`.
///
/// Pure function of rendered file content and canonical file modes 閳?completely invariant across
/// `generator_version` bumps and build/render timestamps.
pub fn compute_merkle_tree_digest_from_hashes(hashes: &BTreeMap<String, String>) -> String {
    if hashes.is_empty() {
        return digest_bytes(b"nodectl-merkle-empty-v1");
    }
    let mut level: Vec<String> = hashes
        .iter()
        .map(|(path, content_sha)| {
            let mode = canonical_artifact_mode(path);
            let mut leaf = Vec::with_capacity(1 + path.len() + 6 + content_sha.len());
            leaf.push(0x00);
            leaf.extend_from_slice(path.as_bytes());
            leaf.push(0x00);
            leaf.extend_from_slice(format!("{mode:04o}").as_bytes());
            leaf.push(0x00);
            leaf.extend_from_slice(content_sha.as_bytes());
            digest_bytes(&leaf)
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut iter = level.into_iter();
        while let Some(left) = iter.next() {
            if let Some(right) = iter.next() {
                let mut node = Vec::with_capacity(1 + left.len() + 1 + right.len());
                node.push(0x01);
                node.extend_from_slice(left.as_bytes());
                node.push(0x00);
                node.extend_from_slice(right.as_bytes());
                next.push(digest_bytes(&node));
            } else {
                // Odd node promoted per RFC 6962 鎼?.1 (prevents duplicate-leaf forgery).
                next.push(left);
            }
        }
        level = next;
    }

    level
        .into_iter()
        .next()
        .unwrap_or_else(|| digest_bytes(b"nodectl-merkle-empty-v1"))
}

/// Compute the pure content Merkle `tree_digest` directly from a rendered file map.
pub fn compute_merkle_tree_digest(files: &BTreeMap<String, Vec<u8>>) -> String {
    let hashes: BTreeMap<String, String> = files
        .iter()
        .map(|(name, data)| (name.clone(), digest_bytes(data)))
        .collect();
    compute_merkle_tree_digest_from_hashes(&hashes)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub template_version: String,
    #[serde(default)]
    pub generator_version: String,
    pub input_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tree_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix: Option<u64>,
    pub files: BTreeMap<String, String>,
}

/// Content-addressed immutable release & configuration store.
#[derive(Clone, Debug)]
pub struct ReleaseStore {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl ReleaseStore {
    pub fn new(config_dir: PathBuf, state_dir: PathBuf) -> Result<Self, DomainError> {
        if !config_dir.is_absolute() || !state_dir.is_absolute() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "config_dir and state_dir must be absolute paths",
            ));
        }
        Ok(Self {
            config_dir,
            state_dir,
        })
    }

    pub fn recovery_lock(&self) -> Result<FileLockGuard, DomainError> {
        private_dir(&self.state_dir)?;
        let wait = self
            .state_dir
            .join("distribution/access.json")
            .exists()
            .then_some(Duration::from_secs(4));
        FileLockGuard::acquire(&self.state_dir.join("lock"), wait)
    }

    pub fn lock(&self) -> Result<FileLockGuard, DomainError> {
        let guard = self.recovery_lock()?;
        self.ensure_clean_journals()?;
        Ok(guard)
    }

    /// Non-blocking exclusive lock acquisition for background reconcilers.
    ///
    /// Returns `ErrorCode::Busy` immediately if another operation holds the lock, or
    /// `ErrorCode::InterruptedTransaction` if an interrupted transaction journal is present.
    pub fn try_lock(&self) -> Result<FileLockGuard, DomainError> {
        private_dir(&self.state_dir)?;
        let guard = FileLockGuard::acquire(&self.state_dir.join("lock"), None)?;
        self.ensure_clean_journals()?;
        Ok(guard)
    }

    fn ensure_clean_journals(&self) -> Result<(), DomainError> {
        for dirty in [
            "transaction.json",
            "uninstall.json",
            "deployment.json",
            "admin-input.json",
        ] {
            if self.state_dir.join(dirty).exists() {
                return Err(DomainError::new(
                    ErrorCode::InterruptedTransaction,
                    format!("interrupted state `{dirty}` exists; run `nodectl recover` first"),
                ));
            }
        }
        Ok(())
    }

    pub fn load_raw_inputs(&self) -> Result<(Config, Secrets), DomainError> {
        check_private(&self.config_dir, true)?;
        load_inputs_from_dir(&self.config_dir)
    }

    pub fn load_validated_inputs(&self) -> Result<ValidatedConfig, DomainError> {
        let (config, secrets) = self.load_raw_inputs()?;
        ValidatedConfig::try_new(config, secrets)
    }

    pub fn save_inputs(&self, validated: &ValidatedConfig) -> Result<(), DomainError> {
        private_dir(&self.config_dir)?;
        let toml_bytes = toml::to_string_pretty(validated.config()).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode node.toml").with_source(e)
        })?;
        let secrets_bytes = serde_json::to_vec_pretty(validated.secrets()).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode secrets.json").with_source(e)
        })?;
        atomic_write(&self.config_dir.join("node.toml"), toml_bytes.as_bytes())?;
        atomic_write(&self.config_dir.join("secrets.json"), &secrets_bytes)?;
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<String, DomainError> {
        let node = fs::read(self.config_dir.join("node.toml"))
            .map_err(|e| DomainError::io("read node.toml for fingerprint", e))?;
        let secret = fs::read(self.config_dir.join("secrets.json"))
            .map_err(|e| DomainError::io("read secrets.json for fingerprint", e))?;
        let current = self.pointer_raw("current")?;
        let payload = serde_json::to_vec(&(digest_bytes(&node), digest_bytes(&secret), current))
            .map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode fingerprint").with_source(e)
            })?;
        Ok(digest_bytes(&payload))
    }

    pub fn release_path(&self, id: &str) -> Result<PathBuf, DomainError> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid release id",
            ));
        }
        Ok(self.state_dir.join("releases").join(id))
    }

    /// Persist a deterministically rendered file tree + manifest under content-addressed `releases/<id>`.
    pub fn commit_rendered_release(
        &self,
        validated: &ValidatedConfig,
        template_version: &str,
        generator_version: &str,
        files: BTreeMap<String, Vec<u8>>,
    ) -> Result<String, DomainError> {
        let hashes: BTreeMap<String, String> = files
            .iter()
            .map(|(name, data)| (name.clone(), digest_bytes(data)))
            .collect();
        let tree_digest = compute_merkle_tree_digest_from_hashes(&hashes);
        let input_bytes =
            serde_json::to_vec(&(validated.config(), validated.secrets())).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode input digest").with_source(e)
            })?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let manifest = Manifest {
            schema_version: 2,
            template_version: template_version.to_owned(),
            generator_version: generator_version.to_owned(),
            input_digest: digest_bytes(&input_bytes),
            tree_digest: tree_digest.clone(),
            created_at_unix: Some(now_unix),
            files: hashes,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| DomainError::new(ErrorCode::Internal, "encode manifest").with_source(e))?;
        // Pure content-addressed ID derived strictly from Merkle `tree_digest` (decoupled from
        // provenance metadata `generator_version` and `created_at_unix`).
        let id = tree_digest[..32].to_owned();
        let dest = self.release_path(&id)?;
        if dest.exists() {
            self.verify_file_tree(&id, &manifest, &files)?;
            return Ok(id);
        }

        let releases_dir = self.state_dir.join("releases");
        private_dir(&releases_dir)?;
        let temp = tempfile::Builder::new()
            .prefix(".render-")
            .tempdir_in(&releases_dir)
            .map_err(|e| DomainError::io("create staging release dir", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
                .map_err(|e| DomainError::io("chmod staging release dir", e))?;
        }
        for (name, data) in &files {
            let target = temp.path().join(name);
            if let Some(parent) = target.parent() {
                private_dir(parent)?;
            }
            atomic_write(&target, data)?;
        }
        atomic_write(&temp.path().join("manifest.json"), &manifest_bytes)?;
        let staged = temp.keep();
        fs::rename(&staged, &dest).map_err(|e| DomainError::io("commit release directory", e))?;
        #[cfg(unix)]
        File::open(&releases_dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| DomainError::io("sync releases dir", e))?;
        Ok(id)
    }

    pub fn read_manifest(&self, id: &str) -> Result<(Manifest, Config, Secrets), DomainError> {
        let path = self.release_path(id)?;
        check_private(&self.state_dir, true)?;
        check_private(&self.state_dir.join("releases"), true)?;
        check_private(&path, true)?;
        check_private(&path.join("manifest.json"), false)?;
        let raw = fs::read(path.join("manifest.json"))
            .map_err(|e| DomainError::io("read release manifest", e))?;
        let mut manifest: Manifest = serde_json::from_slice(&raw).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "invalid manifest.json").with_source(e)
        })?;
        let computed_tree = compute_merkle_tree_digest_from_hashes(&manifest.files);
        if manifest.tree_digest.is_empty() {
            manifest.tree_digest = computed_tree.clone();
        } else if manifest.tree_digest != computed_tree {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "manifest tree_digest does not match files Merkle root",
            ));
        }
        // Accept both v2 pure Merkle CAS IDs (`tree_digest[..32]`) and legacy v1 IDs (`sha256(manifest.json)[..32]`).
        let matches_cas_id = &computed_tree[..32] == id;
        let matches_legacy_id = &digest_bytes(&raw)[..32] == id;
        if !matches_cas_id && !matches_legacy_id {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "manifest digest does not match release id",
            ));
        }
        check_private(&path.join("source"), true)?;
        let (config, secrets) = load_inputs_from_dir(&path.join("source"))?;
        let input_bytes = serde_json::to_vec(&(&config, &secrets)).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode source inputs").with_source(e)
        })?;
        if manifest.input_digest != digest_bytes(&input_bytes) {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "release source digest mismatch",
            ));
        }
        Ok((manifest, config, secrets))
    }

    pub fn verify_file_tree(
        &self,
        id: &str,
        manifest: &Manifest,
        expected: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), DomainError> {
        let path = self.release_path(id)?;
        if manifest.files.len() != expected.len() {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "unexpected release file count",
            ));
        }
        for (name, data) in expected {
            let file = path.join(name);
            if let Some(parent) = file.parent() {
                check_private(parent, true)?;
            }
            check_private(&file, false)?;
            let expected_hash = digest_bytes(data);
            if manifest.files.get(name) != Some(&expected_hash)
                || digest_file(&file)? != expected_hash
            {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    format!("release integrity check failed for {name}"),
                ));
            }
        }
        let mut actual = Vec::new();
        collect_files(&path, &path, &mut actual)?;
        actual.sort();
        let mut listed: Vec<String> = manifest
            .files
            .keys()
            .cloned()
            .chain(std::iter::once("manifest.json".to_owned()))
            .collect();
        listed.sort();
        if actual != listed {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "untracked files inside release directory",
            ));
        }
        Ok(())
    }

    pub fn pointer_raw(&self, name: &str) -> Result<Option<String>, DomainError> {
        if !matches!(name, "current" | "previous") {
            return Err(DomainError::new(ErrorCode::InvalidInput, "invalid pointer"));
        }
        let link = self.state_dir.join(name);
        #[cfg(unix)]
        {
            match fs::read_link(&link) {
                Ok(target) => {
                    let id = target.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
                        DomainError::new(ErrorCode::PolicyViolation, "invalid release link")
                    })?;
                    if target != PathBuf::from("releases").join(id) {
                        return Err(DomainError::new(
                            ErrorCode::PolicyViolation,
                            "release pointer escapes store",
                        ));
                    }
                    Ok(Some(id.to_owned()))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(DomainError::io("read release pointer", e)),
            }
        }
        #[cfg(not(unix))]
        {
            match fs::read_to_string(&link) {
                Ok(raw) => {
                    let id = raw.trim().trim_start_matches("releases/").to_owned();
                    let _ = self.release_path(&id)?;
                    Ok(Some(id))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(DomainError::io("read release pointer", e)),
            }
        }
    }

    pub fn set_pointer(&self, name: &str, id: Option<&str>) -> Result<(), DomainError> {
        if !matches!(name, "current" | "previous") {
            return Err(DomainError::new(ErrorCode::InvalidInput, "invalid pointer"));
        }
        let dest = self.state_dir.join(name);
        if let Some(id) = id {
            let _ = self.release_path(id)?;
            #[cfg(unix)]
            {
                replace_link(&PathBuf::from("releases").join(id), &dest)
            }
            #[cfg(not(unix))]
            {
                let _ = replace_link;
                private_dir(&self.state_dir)?;
                atomic_write(&dest, format!("releases/{id}\n").as_bytes())
            }
        } else {
            if fs::symlink_metadata(&dest).is_ok() {
                fs::remove_file(&dest).map_err(|e| DomainError::io("remove release pointer", e))?;
            }
            Ok(())
        }
    }
}

pub fn load_inputs_from_dir(dir: &Path) -> Result<(Config, Secrets), DomainError> {
    for name in ["node.toml", "secrets.json"] {
        check_private(&dir.join(name), false)?;
    }
    let node_raw = fs::read_to_string(dir.join("node.toml"))
        .map_err(|e| DomainError::io("read node.toml", e))?;
    let secret_raw =
        fs::read(dir.join("secrets.json")).map_err(|e| DomainError::io("read secrets.json", e))?;
    let config: Config = toml::from_str(&node_raw).map_err(|_| {
        DomainError::validation("invalid node.toml: check types, required fields, and unknown keys")
    })?;
    let secrets: Secrets = serde_json::from_slice(&secret_raw).map_err(|_| {
        DomainError::validation("invalid secrets.json: check field names and values")
    })?;
    Ok((config, secrets))
}

fn collect_files(base: &Path, path: &Path, result: &mut Vec<String>) -> Result<(), DomainError> {
    for entry in fs::read_dir(path).map_err(|e| DomainError::io("read release dir", e))? {
        let entry = entry.map_err(|e| DomainError::io("read release entry", e))?;
        let kind = entry
            .file_type()
            .map_err(|e| DomainError::io("stat release entry", e))?;
        if kind.is_symlink() {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "symlinks are not allowed inside release snapshots",
            ));
        }
        if kind.is_dir() {
            check_private(&entry.path(), true)?;
            collect_files(base, &entry.path(), result)?;
        } else {
            let rel = entry
                .path()
                .strip_prefix(base)
                .map_err(|_| DomainError::new(ErrorCode::Internal, "strip release prefix"))?
                .to_string_lossy()
                .replace('\\', "/");
            result.push(rel);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::config::{
        Clients, Node, Ports, Reality, Runtime, Tls, Transport, Warp, Website, Ws, Xhttp,
    };

    fn sample_validated() -> ValidatedConfig {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
                xhttp: Xhttp {
                    path: "/assets/modules/01/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/xhttp.sock".into(),
                },
                ws: Ws {
                    path: "/api/events/02/channel".into(),
                    socket: "/tmp/ws.sock".into(),
                },
                reality: Reality {
                    path: "/assets/modules/03/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec!["/.well-known/".into()],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        ValidatedConfig::try_new(cfg, secrets).unwrap()
    }

    #[test]
    fn merkle_tree_digest_is_invariant_across_version_bumps_and_reads_legacy_v1_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let validated = sample_validated();
        let files = BTreeMap::from([
            ("xray.json".to_owned(), b"{\"ok\":true}".to_vec()),
            (
                "nginx.conf".to_owned(),
                b"worker_processes auto;\n".to_vec(),
            ),
            (
                "source/node.toml".to_owned(),
                toml::to_string_pretty(validated.config())
                    .unwrap()
                    .into_bytes(),
            ),
            (
                "source/secrets.json".to_owned(),
                serde_json::to_vec_pretty(validated.secrets()).unwrap(),
            ),
        ]);

        let id_v23 = store
            .commit_rendered_release(&validated, "5", "0.23.0", files.clone())
            .unwrap();
        let id_v99 = store
            .commit_rendered_release(&validated, "5", "0.99.0", files.clone())
            .unwrap();
        assert_eq!(
            id_v23, id_v99,
            "identical rendered bytes must produce identical CAS release ID across generator_version bumps"
        );
        let (m, _, _) = store.read_manifest(&id_v23).unwrap();
        assert_eq!(m.tree_digest, compute_merkle_tree_digest(&files));
        assert_eq!(&m.tree_digest[..32], id_v23);

        // Verify backward compatibility with legacy v1 manifest.json lacking `tree_digest` and `created_at_unix`.
        let input_bytes = serde_json::to_vec(&(validated.config(), validated.secrets())).unwrap();
        let legacy_json = serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "template_version": "5",
            "generator_version": "0.19.0",
            "input_digest": digest_bytes(&input_bytes),
            "files": {
                "xray.json": digest_bytes(&files["xray.json"]),
                "nginx.conf": digest_bytes(&files["nginx.conf"]),
                "source/node.toml": digest_bytes(&files["source/node.toml"]),
                "source/secrets.json": digest_bytes(&files["source/secrets.json"]),
            }
        }))
        .unwrap();
        let legacy_id = digest_bytes(&legacy_json)[..32].to_owned();
        let legacy_dir = store.release_path(&legacy_id).unwrap();
        private_dir(&legacy_dir.join("source")).unwrap();
        for (k, v) in &files {
            atomic_write(&legacy_dir.join(k), v).unwrap();
        }
        atomic_write(&legacy_dir.join("manifest.json"), &legacy_json).unwrap();

        let (legacy_m, _, _) = store.read_manifest(&legacy_id).unwrap();
        assert_eq!(legacy_m.tree_digest, compute_merkle_tree_digest(&files));
        store
            .verify_file_tree(&legacy_id, &legacy_m, &files)
            .unwrap();
    }
}
