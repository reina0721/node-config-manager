import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type PanelStatusResponse = ApiSchemas['PanelStatusResponse']
export type ChangePasswordRequest = ApiSchemas['ChangePasswordRequest']
export type LoginResponse = ApiSchemas['LoginResponse']
export type XraySnapshotResponse = ApiSchemas['XraySnapshotResponse']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']

export function fetchPanelStatus(): Promise<PanelStatusResponse> {
  return useApiClient().get<PanelStatusResponse>('/panel')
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
