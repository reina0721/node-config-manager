import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type OverviewResponse = ApiSchemas['OverviewResponse']
export type TelemetrySample = ApiSchemas['TelemetrySample']
export type TelemetryHistoryResponse = ApiSchemas['TelemetryHistoryResponse']
export type TelemetryHistorySample = ApiSchemas['TelemetryHistorySample']
export type ServiceInfo = ApiSchemas['ServiceInfo']
export type HealthCheck = ApiSchemas['HealthCheck']

export function fetchOverview(): Promise<OverviewResponse> {
  return useApiClient().get<OverviewResponse>('/overview')
}

export function fetchOverviewTelemetry(): Promise<TelemetryHistoryResponse> {
  return useApiClient().get<TelemetryHistoryResponse>('/overview/telemetry')
}
