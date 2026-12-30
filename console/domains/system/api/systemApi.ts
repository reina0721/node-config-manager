import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type PanelStatusResponse = ApiSchemas['PanelStatusResponse']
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

export function fetchPanelStatus(): Promise<PanelStatusResponse> {
  return useApiClient().get<PanelStatusResponse>('/panel')
}

export function fetchArchitectureDiagnostics(): Promise<ArchitectureDiagnosticsResponse> {
  return useApiClient().get<ArchitectureDiagnosticsResponse>('/system/architecture')
}

export function changeAdminPassword(req: ChangePasswordRequest): Promise<LoginResponse> {
  return useApiClient().post<LoginResponse>('/panel/password', req)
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
  return useApiClient().post<TaskResponse>('/credentials', req)
}
