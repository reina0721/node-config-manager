import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type PresetsResponse = ApiSchemas['PresetsResponse']
export type ConfigPreviewRequest = ApiSchemas['ConfigPreviewRequest']
export type ConfigPreviewResponse = ApiSchemas['ConfigPreviewResponse']
export type ConfigApplyRequest = ApiSchemas['ConfigApplyRequest']
export type TaskResponse = ApiSchemas['TaskResponse']

export function fetchNodeConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export function fetchPresets(): Promise<PresetsResponse> {
  return useApiClient().get<PresetsResponse>('/presets')
}

export function previewNodeConfig(req: ConfigPreviewRequest): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/config/preview', req, { injectUnlock: true })
}

export function applyNodeConfig(req: ConfigApplyRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/apply', req)
}
