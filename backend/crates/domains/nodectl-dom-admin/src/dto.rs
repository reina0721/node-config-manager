use nodectl_contracts::DomainDescriptorSnapshot;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ArchitectureDiagnosticsResponse {
    pub version: String,
    pub host_state: String,
    pub topo_order: Vec<String>,
    pub managed_systemd_units: Vec<String>,
    pub modules: Vec<DomainDescriptorSnapshot>,
}
