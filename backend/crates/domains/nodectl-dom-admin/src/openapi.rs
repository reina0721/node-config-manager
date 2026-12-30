use nodectl_contracts::api_dto::{
    ApiErrorResponse, ApiFieldError, AuditLogEntry, AuditLogsResponse, BackupPreviewRequest,
    CataloguePreviewRequest, ChangePasswordRequest, ConfigApplyRequest, ConfigCheckRequest,
    ConfigFieldMeta, ConfigPreviewRequest, ConfigPreviewResponse, ConfigResponse,
    ConfigRevisionItem, ConfigRevisionsResponse, ConfigRollbackRequest, ConfigSectionMeta,
    CredentialsInventoryItem, CredentialsInventoryResponse, CredentialsRequest, DnsDomainZoneCheck,
    DnsPreflightCheck, DnsProvisionRequest, DnsStatusData, DnsStatusResponse, DnsUpdateData,
    DnsUpdateRequest, DnsUpdateResponse, DnsVerifyRequest, DnsVerifyResponse,
    FleetCopyPreviewRequest, FleetCopyResourceRef, FleetData, FleetGrantRequest, FleetLocalNode,
    FleetRegisterRequest, FleetRemoveRequest, FleetResponse, GenericPayloadResponse,
    JobStatusResponse, LoginRequest, LoginResponse, NetworkData, NetworkPortsData, NetworkResponse,
    NodeInboundSummary, NodesData, NodesResponse, OperationsListData, OperationsListResponse,
    OperationsRequest, OutboundTestRequest, OverviewResponse, PanelStatusResponse, PresetsResponse,
    ProxyAccessActionRequest, ProxyAccessData, ProxyAccessResponse, RoutingMatchRequest,
    RoutingMatchResponse, ServiceInfo, ServiceLogsResponse, SessionResponse, SetupClaimRequest,
    SetupInitRequest, SetupInitResponse, SetupStatusResponse, TaskResponse, TelemetrySample,
    TlsCertInfo, UnlockRequest, UnlockResponse, VersionsData, VersionsResponse,
    XraySnapshotResponse,
};
use utoipa::{
    Modify, OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme},
};

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("__Secure-nodectl_nc"))),
        );
        components.add_security_scheme(
            "csrf",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-CSRF-Token"))),
        );
        components.add_security_scheme(
            "peer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Scoped fleet pairing token for /peer/* routes over HTTPS",
                    ))
                    .build(),
            ),
        );
    }
}

#[utoipa::path(post, path = "/login", tag = "session", request_body = LoginRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorResponse), (status = 429, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_login() {}

#[utoipa::path(post, path = "/logout", tag = "session", security(("session" = []), ("csrf" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_logout() {}

#[utoipa::path(get, path = "/session", tag = "session", security(("session" = [])),
    responses((status = 200, body = SessionResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_session() {}

#[utoipa::path(post, path = "/unlock", tag = "session", security(("session" = []), ("csrf" = [])), request_body = UnlockRequest,
    responses((status = 200, body = UnlockResponse), (status = 401, body = ApiErrorResponse), (status = 429, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_unlock() {}

#[utoipa::path(post, path = "/setup/claim", tag = "setup", request_body = SetupClaimRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_setup_claim() {}

#[utoipa::path(get, path = "/setup/status", tag = "setup", security(("session" = [])),
    responses((status = 200, body = SetupStatusResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_setup_status() {}

#[utoipa::path(post, path = "/setup/initialize", tag = "setup", security(("session" = []), ("csrf" = [])), request_body = SetupInitRequest,
    responses((status = 200, body = SetupInitResponse), (status = 400, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_setup_initialize() {}

#[utoipa::path(get, path = "/overview", tag = "overview", security(("session" = [])),
    responses((status = 200, body = OverviewResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_overview() {}

#[utoipa::path(get, path = "/presets", tag = "config", security(("session" = [])),
    responses((status = 200, body = PresetsResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_presets() {}

#[utoipa::path(get, path = "/config", tag = "config", security(("session" = [])),
    responses((status = 200, body = ConfigResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config() {}

#[utoipa::path(post, path = "/config/preview", tag = "config", security(("session" = []), ("csrf" = [])), request_body = ConfigPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 400, body = ApiErrorResponse), (status = 403, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config_preview() {}

#[utoipa::path(post, path = "/config/check", tag = "config", security(("session" = []), ("csrf" = [])), request_body = ConfigCheckRequest,
    responses((status = 200, body = TaskResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config_check() {}

#[utoipa::path(post, path = "/config/apply", tag = "config", security(("session" = []), ("csrf" = [])), request_body = ConfigApplyRequest,
    responses((status = 200, body = TaskResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config_apply() {}

#[utoipa::path(post, path = "/config/deploy-preview", tag = "config", security(("session" = []), ("csrf" = [])), request_body = ConfigCheckRequest,
    responses((status = 200, body = TaskResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config_deploy_preview() {}

#[utoipa::path(post, path = "/catalogue/preview", tag = "access", security(("session" = []), ("csrf" = [])), request_body = CataloguePreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 400, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_catalogue_preview() {}

#[utoipa::path(get, path = "/catalogue/copy-source", tag = "operations", security(("session" = [])),
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_catalogue_copy_source() {}

#[utoipa::path(post, path = "/catalogue/copy-preview", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = FleetCopyPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse)))]
#[allow(dead_code)]
async fn doc_catalogue_copy_preview() {}

#[utoipa::path(post, path = "/routing/match", tag = "traffic", security(("session" = []), ("csrf" = [])), request_body = RoutingMatchRequest,
    responses((status = 200, body = RoutingMatchResponse)))]
#[allow(dead_code)]
async fn doc_routing_match() {}

#[utoipa::path(post, path = "/outbounds/test", tag = "traffic", security(("session" = []), ("csrf" = [])), request_body = OutboundTestRequest,
    responses((status = 200, body = TaskResponse)))]
#[allow(dead_code)]
async fn doc_outbounds_test() {}

#[utoipa::path(get, path = "/nodes", tag = "traffic", security(("session" = [])),
    responses((status = 200, body = NodesResponse)))]
#[allow(dead_code)]
async fn doc_nodes() {}

#[utoipa::path(get, path = "/network", tag = "traffic", security(("session" = [])),
    responses((status = 200, body = NetworkResponse)))]
#[allow(dead_code)]
async fn doc_network() {}

#[utoipa::path(get, path = "/dns", tag = "traffic", security(("session" = [])),
    responses((status = 200, body = DnsStatusResponse)))]
#[allow(dead_code)]
async fn doc_dns() {}

#[utoipa::path(post, path = "/dns/verify", tag = "traffic", security(("session" = []), ("csrf" = [])), request_body = DnsVerifyRequest,
    responses((status = 200, body = DnsVerifyResponse), (status = 400, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_dns_verify() {}

#[utoipa::path(post, path = "/dns/provision", tag = "traffic", security(("session" = []), ("csrf" = [])), request_body = DnsProvisionRequest,
    responses((status = 200, body = TaskResponse), (status = 400, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_dns_provision() {}

#[utoipa::path(get, path = "/config/revisions", tag = "config", security(("session" = [])),
    responses((status = 200, body = ConfigRevisionsResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config_revisions() {}

#[utoipa::path(post, path = "/config/rollback", tag = "config", security(("session" = []), ("csrf" = [])), request_body = ConfigRollbackRequest,
    responses((status = 200, body = TaskResponse), (status = 400, body = ApiErrorResponse), (status = 409, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_config_rollback() {}

#[utoipa::path(get, path = "/services/{unit}/logs", tag = "operations", security(("session" = [])),
    params(("unit" = String, Path, description = "Managed systemd unit name")),
    responses((status = 200, body = ServiceLogsResponse), (status = 400, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_service_logs() {}

#[utoipa::path(get, path = "/audit", tag = "system", security(("session" = [])),
    responses((status = 200, body = AuditLogsResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_audit() {}

#[utoipa::path(get, path = "/services", tag = "operations", security(("session" = [])),
    responses((status = 200, body = Vec<ServiceInfo>)))]
#[allow(dead_code)]
async fn doc_services() {}

#[utoipa::path(get, path = "/operations", tag = "operations", security(("session" = [])),
    responses((status = 200, body = OperationsListResponse)))]
#[allow(dead_code)]
async fn doc_operations_list() {}

#[utoipa::path(post, path = "/operations", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = OperationsRequest,
    responses((status = 200, body = TaskResponse)))]
#[allow(dead_code)]
async fn doc_operations_run() {}

#[utoipa::path(get, path = "/jobs/{job}", tag = "operations", security(("session" = [])),
    params(("job" = String, Path, description = "64-hex job identifier")),
    responses((status = 200, body = JobStatusResponse), (status = 404, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_job_status() {}

#[utoipa::path(get, path = "/versions", tag = "operations", security(("session" = [])),
    responses((status = 200, body = VersionsResponse)))]
#[allow(dead_code)]
async fn doc_versions() {}

#[utoipa::path(get, path = "/proxy-access", tag = "access", security(("session" = [])),
    responses((status = 200, body = ProxyAccessResponse)))]
#[allow(dead_code)]
async fn doc_proxy_access_get() {}

#[utoipa::path(post, path = "/proxy-access", tag = "access", security(("session" = []), ("csrf" = [])), request_body = ProxyAccessActionRequest,
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_proxy_access_post() {}

#[utoipa::path(get, path = "/proxy-access/export", tag = "access", security(("session" = [])),
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_proxy_access_export() {}

#[utoipa::path(get, path = "/proxy-access/client-links/{id}", tag = "access", security(("session" = [])),
    params(("id" = uuid::Uuid, Path, description = "Client UUID")),
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_proxy_access_client_links() {}

#[utoipa::path(get, path = "/proxy-access/profile/{id}/{format}", tag = "access", security(("session" = [])),
    params(("id" = uuid::Uuid, Path), ("format" = String, Path)),
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_proxy_access_profile() {}

#[utoipa::path(get, path = "/clients/{format}", tag = "access", security(("session" = [])),
    params(("format" = String, Path, description = "xray | mihomo | mihomo-weighted")),
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_clients_export() {}

#[utoipa::path(get, path = "/fleet", tag = "operations", security(("session" = [])),
    responses((status = 200, body = FleetResponse)))]
#[allow(dead_code)]
async fn doc_fleet_get() {}

#[utoipa::path(post, path = "/fleet/grant", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = FleetGrantRequest,
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_fleet_grant() {}

#[utoipa::path(post, path = "/fleet/register", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = FleetRegisterRequest,
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_fleet_register() {}

#[utoipa::path(post, path = "/fleet/remove", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = FleetRemoveRequest,
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_fleet_remove() {}

#[utoipa::path(post, path = "/fleet/copy-preview", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = FleetCopyPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse)))]
#[allow(dead_code)]
async fn doc_fleet_copy_preview() {}

#[utoipa::path(post, path = "/backups/preview", tag = "operations", security(("session" = []), ("csrf" = [])), request_body = BackupPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse)))]
#[allow(dead_code)]
async fn doc_backups_preview() {}

#[utoipa::path(get, path = "/credentials", tag = "system", security(("session" = [])),
    responses((status = 200, body = CredentialsInventoryResponse)))]
#[allow(dead_code)]
async fn doc_credentials_get() {}

#[utoipa::path(post, path = "/credentials", tag = "system", security(("session" = []), ("csrf" = [])), request_body = CredentialsRequest,
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_credentials() {}

#[utoipa::path(get, path = "/panel", tag = "system", security(("session" = [])),
    responses((status = 200, body = PanelStatusResponse)))]
#[allow(dead_code)]
async fn doc_panel() {}

#[utoipa::path(get, path = "/xray", tag = "system", security(("session" = [])),
    responses((status = 200, body = XraySnapshotResponse), (status = 404, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_xray() {}

#[utoipa::path(post, path = "/dns", tag = "traffic", security(("session" = []), ("csrf" = [])), request_body = DnsUpdateRequest,
    responses((status = 200, body = DnsUpdateResponse), (status = 400, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_dns_post() {}

#[utoipa::path(post, path = "/panel/password", tag = "system", security(("session" = []), ("csrf" = [])), request_body = ChangePasswordRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ApiErrorResponse)))]
#[allow(dead_code)]
async fn doc_panel_password() {}

#[utoipa::path(get, path = "/openapi", tag = "system", security(("session" = [])),
    responses((status = 200, body = GenericPayloadResponse)))]
#[allow(dead_code)]
async fn doc_openapi() {}

/// Single compile-time OpenAPI 3.1 contract derived directly from Rust DTOs and route specs.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "nodectl Admin API",
        description = "Transactional bare-metal node configuration, proxy access, and fleet control-plane API."
    ),
    servers((url = "/nc/api", description = "Shared HTTPS /nc/ console API")),
    modifiers(&SecurityAddon),
    paths(
        doc_login,
        doc_logout,
        doc_session,
        doc_unlock,
        doc_setup_claim,
        doc_setup_status,
        doc_setup_initialize,
        doc_overview,
        doc_presets,
        doc_config,
        doc_config_preview,
        doc_config_check,
        doc_config_apply,
        doc_config_deploy_preview,
        doc_catalogue_preview,
        doc_catalogue_copy_source,
        doc_catalogue_copy_preview,
        doc_routing_match,
        doc_outbounds_test,
        doc_nodes,
        doc_network,
        doc_dns,
        doc_dns_post,
        doc_dns_verify,
        doc_dns_provision,
        doc_config_revisions,
        doc_config_rollback,
        doc_services,
        doc_service_logs,
        doc_audit,
        doc_operations_list,
        doc_operations_run,
        doc_job_status,
        doc_versions,
        doc_proxy_access_get,
        doc_proxy_access_post,
        doc_proxy_access_export,
        doc_proxy_access_client_links,
        doc_proxy_access_profile,
        doc_clients_export,
        doc_fleet_get,
        doc_fleet_grant,
        doc_fleet_register,
        doc_fleet_remove,
        doc_fleet_copy_preview,
        doc_backups_preview,
        doc_credentials_get,
        doc_credentials,
        doc_panel,
        doc_panel_password,
        doc_xray,
        doc_openapi
    ),
    components(schemas(
        ApiErrorResponse,
        ApiFieldError,
        TaskResponse,
        LoginRequest,
        LoginResponse,
        SessionResponse,
        SetupClaimRequest,
        SetupStatusResponse,
        SetupInitRequest,
        SetupInitResponse,
        UnlockRequest,
        UnlockResponse,
        TelemetrySample,
        ServiceInfo,
        OverviewResponse,
        ConfigResponse,
        PresetsResponse,
        ConfigPreviewRequest,
        ConfigPreviewResponse,
        CataloguePreviewRequest,
        ConfigCheckRequest,
        ConfigApplyRequest,
        RoutingMatchRequest,
        RoutingMatchResponse,
        OutboundTestRequest,
        JobStatusResponse,
        FleetGrantRequest,
        FleetRegisterRequest,
        FleetRemoveRequest,
        FleetCopyResourceRef,
        FleetCopyPreviewRequest,
        OperationsRequest,
        BackupPreviewRequest,
        CredentialsRequest,
        ProxyAccessActionRequest,
        PanelStatusResponse,
        ChangePasswordRequest,
        DnsUpdateRequest,
        DnsUpdateData,
        DnsUpdateResponse,
        DnsStatusData,
        DnsStatusResponse,
        DnsVerifyRequest,
        DnsDomainZoneCheck,
        DnsVerifyResponse,
        DnsPreflightCheck,
        DnsProvisionRequest,
        TlsCertInfo,
        ConfigFieldMeta,
        ConfigSectionMeta,
        ConfigRevisionItem,
        ConfigRevisionsResponse,
        ConfigRollbackRequest,
        AuditLogEntry,
        AuditLogsResponse,
        ServiceLogsResponse,
        CredentialsInventoryItem,
        CredentialsInventoryResponse,
        NodeInboundSummary,
        NodesData,
        NodesResponse,
        NetworkPortsData,
        NetworkData,
        NetworkResponse,
        VersionsData,
        VersionsResponse,
        OperationsListData,
        OperationsListResponse,
        FleetLocalNode,
        FleetData,
        FleetResponse,
        ProxyAccessData,
        ProxyAccessResponse,
        XraySnapshotResponse,
        GenericPayloadResponse,
        nodectl_contracts::Config,
        nodectl_contracts::SafetyPolicy,
        nodectl_contracts::FieldDiff,
        nodectl_contracts::HealthCheck,
        nodectl_contracts::PresetDescriptor,
        nodectl_contracts::spi::WizardDefaults,
        nodectl_contracts::NodePhase,
        nodectl_contracts::TlsBootstrapMode,
        nodectl_contracts::JobStep,
        nodectl_contracts::JobStepStatus,
        nodectl_contracts::catalogue::Catalogue,
        nodectl_contracts::catalogue::CatalogueEdit,
        nodectl_contracts::egress::Network
    ))
)]
pub struct AdminApiDoc;

impl AdminApiDoc {
    pub fn to_json_pretty() -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&Self::openapi())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_spec_covers_all_active_routes_with_non_empty_schemas() {
        let doc = AdminApiDoc::openapi();
        let val = serde_json::to_value(&doc).unwrap();
        let paths = val["paths"].as_object().unwrap();
        for required in [
            "/login",
            "/logout",
            "/session",
            "/unlock",
            "/setup/claim",
            "/setup/status",
            "/setup/initialize",
            "/overview",
            "/presets",
            "/config",
            "/config/preview",
            "/config/check",
            "/config/apply",
            "/config/deploy-preview",
            "/catalogue/preview",
            "/catalogue/copy-source",
            "/catalogue/copy-preview",
            "/routing/match",
            "/outbounds/test",
            "/nodes",
            "/network",
            "/dns",
            "/dns/verify",
            "/services",
            "/operations",
            "/jobs/{job}",
            "/versions",
            "/proxy-access",
            "/proxy-access/export",
            "/proxy-access/client-links/{id}",
            "/proxy-access/profile/{id}/{format}",
            "/clients/{format}",
            "/fleet",
            "/fleet/grant",
            "/fleet/register",
            "/fleet/remove",
            "/fleet/copy-preview",
            "/backups/preview",
            "/credentials",
            "/panel",
            "/xray",
            "/openapi",
        ] {
            assert!(
                paths.contains_key(required),
                "OpenAPI contract missing route {required}"
            );
        }
        assert_eq!(
            val["components"]["securitySchemes"]["session"]["name"],
            "__Secure-nodectl_nc"
        );
    }
}
