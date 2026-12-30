use nodectl_contracts::catalogue::CatalogueEdit;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CataloguePreviewRequest {
    #[serde(default)]
    pub base: Option<String>,
    #[serde(flatten)]
    pub edit: CatalogueEdit,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientExportData {
    pub format: String,
    pub filename: String,
    pub content_type: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientExportResponse {
    pub data: ClientExportData,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CopyClosurePreviewSummary {
    pub resolved_inbounds: Vec<Uuid>,
    pub diff: String,
}
