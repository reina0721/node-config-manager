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
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub template_version: String,
    pub generator_version: String,
    pub input_digest: String,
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
        Ok(guard)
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
        let input_bytes =
            serde_json::to_vec(&(validated.config(), validated.secrets())).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode input digest").with_source(e)
            })?;
        let manifest = Manifest {
            schema_version: 1,
            template_version: template_version.to_owned(),
            generator_version: generator_version.to_owned(),
            input_digest: digest_bytes(&input_bytes),
            files: hashes,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| DomainError::new(ErrorCode::Internal, "encode manifest").with_source(e))?;
        let id = digest_bytes(&manifest_bytes)[..32].to_owned();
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
        if &digest_bytes(&raw)[..32] != id {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "manifest digest does not match release id",
            ));
        }
        let manifest: Manifest = serde_json::from_slice(&raw).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "invalid manifest.json").with_source(e)
        })?;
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
