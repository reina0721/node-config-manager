import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type PanelStatusResponse = ApiSchemas['PanelStatusResponse']
export type AuthPolicy = ApiSchemas['AuthPolicy']
export type SudoMode = ApiSchemas['SudoMode']
export type SessionInfo = ApiSchemas['SessionInfo']
export type SessionsListResponse = ApiSchemas['SessionsListResponse']
export type RevokeSessionRequest = ApiSchemas['RevokeSessionRequest']
export type RevokeSessionResponse = ApiSchemas['RevokeSessionResponse']
export type ChangePasswordRequest = ApiSchemas['ChangePasswordRequest']
export type LoginResponse = ApiSchemas['LoginResponse']
export type XraySnapshotResponse = ApiSchemas['XraySnapshotResponse']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type ConfigPreviewRequest = ApiSchemas['ConfigPreviewRequest']
export type ConfigPreviewResponse = ApiSchemas['ConfigPreviewResponse']
export type ConfigApplyRequest = ApiSchemas['ConfigApplyRequest']
export type Distribution = ApiSchemas['Distribution']
export type SubDefaultFormat = ApiSchemas['SubDefaultFormat']
export type DiagnosticActionRequest = ApiSchemas['DiagnosticActionRequest']
export type SafeAdminActionResult = ApiSchemas['SafeAdminActionResult']
export type XrayRuntimeConfig = ApiSchemas['XrayRuntimeConfig']
export type XrayLogConfig = ApiSchemas['XrayLogConfig']
export type XrayLogLevel = ApiSchemas['XrayLogLevel']
export type XrayMaskAddress = ApiSchemas['XrayMaskAddress']
export type XrayPolicyConfig = ApiSchemas['XrayPolicyConfig']
export type XrayFakeDnsConfig = ApiSchemas['XrayFakeDnsConfig']
export type XrayFakeDnsPool = ApiSchemas['XrayFakeDnsPool']
export type XrayObservatoryConfig = ApiSchemas['XrayObservatoryConfig']
export type XrayDomainStrategy = ApiSchemas['XrayDomainStrategy']
export type XrayDomainMatcher = ApiSchemas['XrayDomainMatcher']
export type XrayDnsConfig = ApiSchemas['XrayDnsConfig']
export type XrayDnsQueryStrategy = ApiSchemas['XrayDnsQueryStrategy']
export type XrayDnsServer = ApiSchemas['XrayDnsServer']
export type CatalogueOverviewResponse = ApiSchemas['CatalogueOverviewResponse']
export type Upstream = ApiSchemas['Upstream']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type AuditLogEntry = ApiSchemas['AuditLogEntry']
export type AuditLogsResponse = ApiSchemas['AuditLogsResponse']
export type CredentialsInventoryItem = ApiSchemas['CredentialsInventoryItem']
export type CredentialsInventoryResponse = ApiSchemas['CredentialsInventoryResponse']
export type CredentialsRequest = ApiSchemas['CredentialsRequest']
export type TaskResponse = ApiSchemas['TaskResponse']
export type ArchitectureDiagnosticsResponse = ApiSchemas['ArchitectureDiagnosticsResponse']
export type TotpSetupResponse = ApiSchemas['TotpSetupResponse']
export type TotpEnableRequest = ApiSchemas['TotpEnableRequest']
export type TotpEnableResponse = ApiSchemas['TotpEnableResponse']
export type TotpDisableResponse = ApiSchemas['TotpDisableResponse']

export function fetchPanelStatus(): Promise<PanelStatusResponse> {
  return useApiClient().get<PanelStatusResponse>('/panel')
}

export function updateAuthPolicy(req: AuthPolicy): Promise<AuthPolicy> {
  return useApiClient().post<AuthPolicy>('/panel/auth-policy', req, { injectUnlock: true })
}

export function fetchSessions(): Promise<SessionsListResponse> {
  return useApiClient().get<SessionsListResponse>('/sessions', { localOnly: true })
}

export function revokeSessions(req: RevokeSessionRequest): Promise<RevokeSessionResponse> {
  return useApiClient().post<RevokeSessionResponse>('/sessions/revoke', req, {
    localOnly: true,
    injectUnlock: true,
  })
}

export function fetchArchitectureDiagnostics(): Promise<ArchitectureDiagnosticsResponse> {
  return useApiClient().get<ArchitectureDiagnosticsResponse>('/system/architecture')
}

export function changeAdminPassword(req: ChangePasswordRequest): Promise<LoginResponse> {
  return useApiClient().post<LoginResponse>('/panel/password', req, { injectUnlock: true })
}

export function setupTotp(): Promise<TotpSetupResponse> {
  return useApiClient().post<TotpSetupResponse>('/panel/totp/setup', {}, {
    localOnly: true,
    injectUnlock: true,
  })
}

export function enableTotp(req: TotpEnableRequest): Promise<TotpEnableResponse> {
  return useApiClient().post<TotpEnableResponse>('/panel/totp/enable', req, {
    localOnly: true,
    injectUnlock: true,
  })
}

export function disableTotp(): Promise<TotpDisableResponse> {
  return useApiClient().post<TotpDisableResponse>('/panel/totp/disable', {}, {
    localOnly: true,
    injectUnlock: true,
  })
}

export function fetchXraySnapshot(): Promise<XraySnapshotResponse> {
  return useApiClient().get<XraySnapshotResponse>('/xray')
}

export function fetchCatalogueOverviewForSystem(): Promise<CatalogueOverviewResponse> {
  return useApiClient().get<CatalogueOverviewResponse>('/catalogue/overview')
}

export function fetchNodeConfigForXray(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export function fetchNodeConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export function previewXrayConfig(req: ConfigPreviewRequest): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/config/preview', req, { injectUnlock: true })
}

export function previewNodeConfig(req: ConfigPreviewRequest): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/config/preview', req, { injectUnlock: true })
}

export function applyXrayConfig(req: ConfigApplyRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/apply', req)
}

export function applyNodeConfig(req: ConfigApplyRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/apply', req)
}

export function runDiagnosticAction(req: DiagnosticActionRequest): Promise<SafeAdminActionResult> {
  return useApiClient().post<SafeAdminActionResult>('/diagnostics/actions', req)
}

export function fetchOpenApiSpec(): Promise<Record<string, unknown>> {
  return useApiClient().get<Record<string, unknown>>('/openapi')
}

export function fetchAuditLogs(limit = 100): Promise<AuditLogsResponse> {
  return useApiClient().get<AuditLogsResponse>(`/audit?limit=${limit}`)
}

export function fetchCredentials(): Promise<CredentialsInventoryResponse> {
  return useApiClient().get<CredentialsInventoryResponse>('/credentials')
}

export function rotateCredentials(req: CredentialsRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/credentials', req, { injectUnlock: true })
}
