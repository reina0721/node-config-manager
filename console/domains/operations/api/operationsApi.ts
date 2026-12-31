import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ServiceInfo = ApiSchemas['ServiceInfo']
export type ServiceLogsResponse = ApiSchemas['ServiceLogsResponse']
export type OperationsListResponse = ApiSchemas['OperationsListResponse']
export type FleetResponse = ApiSchemas['FleetResponse']
export type FleetGrantSummary = ApiSchemas['FleetGrantSummary']
export type FleetPeerSummary = ApiSchemas['FleetPeerSummary']
export type FleetGrantRequest = ApiSchemas['FleetGrantRequest']
export type FleetGrantCreatedResponse = ApiSchemas['FleetGrantCreatedResponse']
export type FleetRegisterRequest = ApiSchemas['FleetRegisterRequest']
export type FleetRegisterResponse = ApiSchemas['FleetRegisterResponse']
export type FleetRemoveRequest = ApiSchemas['FleetRemoveRequest']
export type FleetRemoveResponse = ApiSchemas['FleetRemoveResponse']
export type FleetProbeResponse = ApiSchemas['FleetProbeResponse']
export type FleetCopyPreviewRequest = ApiSchemas['FleetCopyPreviewRequest']
export type FleetCopyResourceRef = ApiSchemas['FleetCopyResourceRef']
export type CatalogueOverviewResponse = ApiSchemas['CatalogueOverviewResponse']
export type CatalogueCommitRequest = ApiSchemas['CatalogueCommitRequest']
export type CatalogueCommitResponse = ApiSchemas['CatalogueCommitResponse']
export type CatalogueEdit = ApiSchemas['CatalogueEdit']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type BackupsListResponse = ApiSchemas['BackupsListResponse']
export type BackupSnapshotItem = ApiSchemas['BackupSnapshotItem']
export type BackupCreateResponse = ApiSchemas['BackupCreateResponse']
export type ConfigPreviewResponse = ApiSchemas['ConfigPreviewResponse']
export type VersionsResponse = ApiSchemas['VersionsResponse']
export type UpdateCheckResponse = ApiSchemas['UpdateCheckResponse']
export type ReleaseSummaryDto = ApiSchemas['ReleaseSummaryDto']
export type SelfUpdateRequest = ApiSchemas['SelfUpdateRequest']
export type SelfUpdateResultDto = ApiSchemas['SelfUpdateResultDto']
export type SelfUpdateLastResultResponse = ApiSchemas['SelfUpdateLastResultResponse']
export type HealthResponse = ApiSchemas['HealthResponse']
export type OperationsRequest = ApiSchemas['OperationsRequest']
export type ConfigRollbackRequest = ApiSchemas['ConfigRollbackRequest']
export type TaskResponse = ApiSchemas['TaskResponse']
export type JobStatusResponse = ApiSchemas['JobStatusResponse']
export type DiagnosticProbeKind = ApiSchemas['DiagnosticProbeKind']
export type DiagnosticProbeResult = ApiSchemas['DiagnosticProbeResult']
export type DiagnosticSuiteReport = ApiSchemas['DiagnosticSuiteReport']
export type DiagnosticLogReport = ApiSchemas['DiagnosticLogReport']
export type DiagnosticLogEvent = ApiSchemas['DiagnosticLogEvent']
export type SafeAdminAction = ApiSchemas['SafeAdminAction']
export type SafeAdminActionResult = ApiSchemas['SafeAdminActionResult']
export type DiagnosticBundleReport = ApiSchemas['DiagnosticBundleReport']

export function fetchServices(): Promise<ServiceInfo[]> {
  return useApiClient().get<ServiceInfo[]>('/services')
}

export function fetchServiceLogs(unit: string, lines = 120): Promise<ServiceLogsResponse> {
  return useApiClient().get<ServiceLogsResponse>(`/services/${encodeURIComponent(unit)}/logs?lines=${lines}`)
}

export function fetchOperations(): Promise<OperationsListResponse> {
  return useApiClient().get<OperationsListResponse>('/operations')
}

export function runOperation(req: OperationsRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/operations', req, { injectUnlock: true })
}

export function rollbackRelease(req: ConfigRollbackRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/rollback', req, { injectUnlock: true })
}

export function fetchBackups(): Promise<BackupsListResponse> {
  return useApiClient().get<BackupsListResponse>('/backups')
}

export function createBackupSnapshot(reason?: string): Promise<BackupCreateResponse> {
  return useApiClient().post<BackupCreateResponse>('/backups', { reason })
}

export function previewBackupSnapshot(snapshot: string): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/backups/preview', { snapshot })
}

export function restoreBackupSnapshot(snapshot: string, confirm: string): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/backups/restore', { snapshot, confirm }, { injectUnlock: true })
}

export function fetchFleet(): Promise<FleetResponse> {
  return useApiClient().get<FleetResponse>('/fleet', { localOnly: true })
}

export function createFleetGrant(req: FleetGrantRequest): Promise<FleetGrantCreatedResponse> {
  return useApiClient().post<FleetGrantCreatedResponse>('/fleet/grant', req, { localOnly: true })
}

export function registerFleetPeer(req: FleetRegisterRequest): Promise<FleetRegisterResponse> {
  return useApiClient().post<FleetRegisterResponse>('/fleet/register', req, { localOnly: true })
}

export function removeFleetItem(req: FleetRemoveRequest): Promise<FleetRemoveResponse> {
  return useApiClient().post<FleetRemoveResponse>('/fleet/remove', req, { localOnly: true })
}

export function probeFleetPeer(peerId: string): Promise<FleetProbeResponse> {
  return useApiClient().post<FleetProbeResponse>(
    `/fleet/peers/${encodeURIComponent(peerId)}/probe`,
    {},
    { localOnly: true },
  )
}

export function fetchVersions(): Promise<VersionsResponse> {
  return useApiClient().get<VersionsResponse>('/versions')
}

export function fetchHealth(): Promise<HealthResponse> {
  return useApiClient().get<HealthResponse>('/health', { localOnly: true, noDedup: true })
}

export function checkVersionUpdate(force = false): Promise<UpdateCheckResponse> {
  return useApiClient().get<UpdateCheckResponse>(force ? '/versions/check?force=true' : '/versions/check')
}

export function fetchLastSelfUpdateResult(): Promise<SelfUpdateLastResultResponse> {
  return useApiClient().get<SelfUpdateLastResultResponse>('/versions/last-result')
}

export function triggerSelfUpdate(req: SelfUpdateRequest = {}): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/versions/upgrade', req, { injectUnlock: true })
}

export function fetchOperationJobStatus(jobId: string): Promise<JobStatusResponse> {
  return useApiClient().get<JobStatusResponse>(`/jobs/${encodeURIComponent(jobId)}`)
}

export function fetchDiagnosticLogs(source: string, lines = 150): Promise<DiagnosticLogReport> {
  return useApiClient().get<DiagnosticLogReport>(
    `/diagnostics/logs?source=${encodeURIComponent(source)}&lines=${lines}`,
  )
}

export function buildDiagnosticLogStreamUrl(
  baseURL: string,
  source: string,
  lines = 150,
  peer?: string | null,
): string {
  const trimmed = baseURL.trim()
  const normalizedBase = trimmed === '/' ? '' : trimmed.replace(/\/+$/, '') || '/nc'
  const clampedLines = Math.max(1, Math.min(200, Math.floor(lines) || 150))
  const params = new URLSearchParams({
    source,
    lines: String(clampedLines),
  })
  if (peer && peer !== 'local') {
    params.set('peer', peer)
  }
  return `${normalizedBase}/api/diagnostics/logs/stream?${params.toString()}`
}

export function runDiagnosticProbe(probe: DiagnosticProbeKind): Promise<DiagnosticSuiteReport> {
  return useApiClient().post<DiagnosticSuiteReport>('/diagnostics/probe', { probe })
}

export function runSafeDiagnosticAction(action: SafeAdminAction): Promise<SafeAdminActionResult> {
  return useApiClient().post<SafeAdminActionResult>(
    '/diagnostics/actions',
    { action },
    { injectUnlock: true },
  )
}

export function fetchDiagnosticsBundle(): Promise<DiagnosticBundleReport> {
  return useApiClient().get<DiagnosticBundleReport>('/diagnostics/bundle', {
    injectUnlock: true,
    noDedup: true,
  })
}

export function triggerRecovery(): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/recovery', {}, { injectUnlock: true })
}

export function fetchPeerCatalogueOverview(peerId?: string): Promise<CatalogueOverviewResponse> {
  if (peerId && peerId !== 'local') {
    return useApiClient().get<CatalogueOverviewResponse>('/catalogue/overview', {
      localOnly: true,
      noDedup: true,
      headers: { 'X-Nodectl-Peer': peerId },
      query: { peer: peerId },
    })
  }
  return useApiClient().get<CatalogueOverviewResponse>('/catalogue/overview', {
    localOnly: true,
    noDedup: true,
  })
}

export function previewFleetCopy(req: FleetCopyPreviewRequest): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/fleet/copy-preview', req, { localOnly: true })
}

export function commitCatalogue(req: CatalogueCommitRequest): Promise<CatalogueCommitResponse> {
  return useApiClient().post<CatalogueCommitResponse>('/catalogue/commit', req, {
    localOnly: true,
    injectUnlock: !req.dry_run,
  })
}
