use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BackupSnapshotItem {
    pub id: String,
    pub created: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BackupsListResponse {
    pub snapshots: Vec<BackupSnapshotItem>,
    pub current_release: Option<String>,
    pub previous_release: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct BackupCreateRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BackupCreateResponse {
    pub snapshot: BackupSnapshotItem,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct BackupRestoreRequest {
    pub snapshot: String,
    pub confirm: String,
}
