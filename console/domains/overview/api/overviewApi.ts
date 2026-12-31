import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type OverviewResponse = ApiSchemas['OverviewResponse']
export type TelemetrySample = ApiSchemas['TelemetrySample']
export type TelemetryHistoryResponse = ApiSchemas['TelemetryHistoryResponse']
export type TelemetryHistorySample = ApiSchemas['TelemetryHistorySample']
export type ServiceInfo = ApiSchemas['ServiceInfo']
export type HealthCheck = ApiSchemas['HealthCheck']
export type TrafficStatsResponse = ApiSchemas['TrafficStatsResponse']
export type TrafficStatsResetRequest = ApiSchemas['TrafficStatsResetRequest']
export type SetupStatusResponse = ApiSchemas['SetupStatusResponse']
export type TaskResponse = ApiSchemas['TaskResponse']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type SafeAdminActionResult = ApiSchemas['SafeAdminActionResult']
export type ServiceLogsResponse = ApiSchemas['ServiceLogsResponse']

export type TelemetryRange = '10m' | '24h' | '7d'
export type ServiceOperationKind = 'start' | 'stop' | 'restart' | 'reload'

export function fetchOverview(): Promise<OverviewResponse> {
  return useApiClient().get<OverviewResponse>('/overview')
}

export function fetchOverviewTelemetry(range: TelemetryRange = '10m'): Promise<TelemetryHistoryResponse> {
  return useApiClient().get<TelemetryHistoryResponse>('/overview/telemetry', {
    query: { range },
  })
}

export function fetchTrafficStats(): Promise<TrafficStatsResponse> {
  return useApiClient().get<TrafficStatsResponse>('/traffic/stats')
}

export function resetTrafficStats(req: TrafficStatsResetRequest = { scope: 'all' }): Promise<TrafficStatsResponse> {
  return useApiClient().post<TrafficStatsResponse>('/traffic/stats/reset', req, {
    injectUnlock: true,
  })
}

export function fetchNodeSetupStatus(): Promise<SetupStatusResponse> {
  return useApiClient().get<SetupStatusResponse>('/setup/status', {
    localOnly: true,
  })
}

export function triggerRecovery(): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/recovery', {}, {
    injectUnlock: true,
  })
}

export function runServiceOperation(operation: ServiceOperationKind, name: string): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>(
    '/operations',
    { operation, service: name, confirm: name },
    { injectUnlock: true },
  )
}

export function runXrayConfigTest(): Promise<SafeAdminActionResult> {
  return useApiClient().post<SafeAdminActionResult>(
    '/diagnostics/actions',
    { action: 'xray_config_test' },
    { injectUnlock: true },
  )
}

export function fetchXrayLogs(lines = 120): Promise<ServiceLogsResponse> {
  return useApiClient().get<ServiceLogsResponse>(`/services/xray/logs?lines=${lines}`)
}
