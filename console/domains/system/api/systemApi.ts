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
