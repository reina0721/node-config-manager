use nodectl_contracts::FieldDiff;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigPresetDefaultsRequest {
    pub preset: String,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub confirm: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfigPresetDefaultsResponse {
    pub preset: String,
    pub plan: String,
    pub revision: String,
    pub changes: Vec<FieldDiff>,
    pub diff: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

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

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CredentialsRotateResponse {
    pub rotated: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}
