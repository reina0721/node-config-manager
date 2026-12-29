use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSnapshot {
    pub id: String,
    pub created: u64,
    pub reason: String,
    pub node_toml: String,
    pub secrets_json: String,
}

pub struct BackupStore {
    root: PathBuf,
}

impl BackupStore {
    pub fn new(admin_state_dir: PathBuf) -> Self {
        Self {
            root: admin_state_dir.join("backups"),
        }
    }

    pub fn create(
        &self,
        reason: &str,
        node_toml: String,
        secrets_json: String,
    ) -> Result<BackupSnapshot, DomainError> {
        private_dir(&self.root)?;
        let id = Uuid::new_v4().to_string();
        let dir = self.root.join(&id);
        private_dir(&dir)?;
        let snap = BackupSnapshot {
            id,
            created: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            reason: reason.to_owned(),
            node_toml,
            secrets_json,
        };
        let bytes = serde_json::to_vec_pretty(&snap)
            .map_err(|e| DomainError::new(ErrorCode::Internal, "encode snapshot").with_source(e))?;
        atomic_write(&dir.join("snapshot.json"), &bytes)?;
        Ok(snap)
    }

    pub fn read(&self, id: &str) -> Result<BackupSnapshot, DomainError> {
        if Uuid::parse_str(id).is_err() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid backup snapshot id",
            ));
        }
        let path = self.root.join(id).join("snapshot.json");
        if !path.exists() {
            return Err(DomainError::new(ErrorCode::NotFound, "backup not found"));
        }
        check_private(&path, false)?;
        let bytes = fs::read(&path).map_err(|e| DomainError::io("read backup snapshot", e))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "corrupt backup").with_source(e)
        })
    }

    pub fn list(&self) -> Result<Vec<(String, u64, String)>, DomainError> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        check_private(&self.root, true)?;
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|e| DomainError::io("list backups", e))? {
            let entry = entry.map_err(|e| DomainError::io("read backup entry", e))?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if let Ok(snap) = self.read(&id) {
                out.push((snap.id, snap.created, snap.reason));
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.1));
        Ok(out)
    }
}
