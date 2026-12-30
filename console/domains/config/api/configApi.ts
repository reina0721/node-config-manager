import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type ConfigPreviewRequest = ApiSchemas['ConfigPreviewRequest']
export type ConfigPreviewResponse = ApiSchemas['ConfigPreviewResponse']
export type ConfigCheckRequest = ApiSchemas['ConfigCheckRequest']
export type ConfigApplyRequest = ApiSchemas['ConfigApplyRequest']
export type ConfigRevisionsResponse = ApiSchemas['ConfigRevisionsResponse']
export type ConfigRollbackRequest = ApiSchemas['ConfigRollbackRequest']
export type ConfigPresetDefaultsRequest = ApiSchemas['ConfigPresetDefaultsRequest']
export type ConfigPresetDefaultsResponse = ApiSchemas['ConfigPresetDefaultsResponse']
export type ConfigRevisionItem = ApiSchemas['ConfigRevisionItem']
export type ConfigSectionMeta = ApiSchemas['ConfigSectionMeta']
export type PresetsResponse = ApiSchemas['PresetsResponse']
export type TaskResponse = ApiSchemas['TaskResponse']

export function fetchNodeConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export function previewNodeConfig(req: ConfigPreviewRequest): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/config/preview', req, { injectUnlock: true })
}

export function applyPresetDefaults(
  req: ConfigPresetDefaultsRequest,
): Promise<ConfigPresetDefaultsResponse> {
  return useApiClient().post<ConfigPresetDefaultsResponse>('/config/preset-defaults', req, {
    injectUnlock: true,
  })
}

export function checkNodeConfig(req: ConfigCheckRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/check', req)
}

export function applyNodeConfig(req: ConfigApplyRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/apply', req)
}

export function fetchConfigRevisions(): Promise<ConfigRevisionsResponse> {
  return useApiClient().get<ConfigRevisionsResponse>('/config/revisions')
}

export function rollbackConfigRevision(req: ConfigRollbackRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/rollback', req, { injectUnlock: true })
}

export function fetchPresets(): Promise<PresetsResponse> {
  return useApiClient().get<PresetsResponse>('/presets')
}
