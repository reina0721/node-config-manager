use nodectl_kernel::{
    DomainError,
    fs_atomic::{check_private, private_dir},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_AUDIT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: u64,
    pub actor: String,
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct AuditLog {
    dir: PathBuf,
}

impl AuditLog {
    pub fn new(admin_state_dir: PathBuf) -> Self {
        Self {
            dir: admin_state_dir,
        }
    }

    pub fn append(
        &self,
        actor: &str,
        action: &str,
        ok: bool,
        detail: Option<Value>,
    ) -> Result<(), DomainError> {
        private_dir(&self.dir)?;
        let path = self.dir.join("audit.jsonl");
        if path.exists() {
            check_private(&path, false)?;
            let size = fs::metadata(&path)
                .map_err(|e| DomainError::io("stat audit.jsonl", e))?
                .len();
            if size >= MAX_AUDIT_BYTES {
                let rotated = self.dir.join("audit.jsonl.1");
                let _ = fs::rename(&path, rotated);
            }
        }
        let entry = AuditEntry {
            ts: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            ok,
            detail,
        };
        let mut line = serde_json::to_vec(&entry).map_err(|e| {
            DomainError::new(nodectl_kernel::ErrorCode::Internal, "encode audit entry")
                .with_source(e)
        })?;
        line.push(b'\n');

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| DomainError::io("open audit.jsonl", e))?;
        file.write_all(&line)
            .map_err(|e| DomainError::io("write audit.jsonl", e))?;
        file.sync_all()
            .map_err(|e| DomainError::io("sync audit.jsonl", e))?;
        Ok(())
    }

    pub fn recent(&self, limit: usize) -> Result<Vec<AuditEntry>, DomainError> {
        let path = self.dir.join("audit.jsonl");
        if !path.exists() {
            return Ok(Vec::new());
        }
        check_private(&path, false)?;
        let raw = fs::read_to_string(&path).map_err(|e| DomainError::io("read audit.jsonl", e))?;
        let mut entries: Vec<AuditEntry> = raw
            .lines()
            .filter_map(|line| serde_json::from_str::<AuditEntry>(line).ok())
            .collect();
        if entries.len() > limit {
            entries = entries.split_off(entries.len() - limit);
        }
        entries.reverse();
        Ok(entries)
    }
}
