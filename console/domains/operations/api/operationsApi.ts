import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ServiceInfo = ApiSchemas['ServiceInfo']
export type ServiceLogsResponse = ApiSchemas['ServiceLogsResponse']
export type OperationsListResponse = ApiSchemas['OperationsListResponse']
export type FleetResponse = ApiSchemas['FleetResponse']
export type FleetGrantRequest = ApiSchemas['FleetGrantRequest']
export type FleetRegisterRequest = ApiSchemas['FleetRegisterRequest']
export type FleetRemoveRequest = ApiSchemas['FleetRemoveRequest']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type VersionsResponse = ApiSchemas['VersionsResponse']
export type OperationsRequest = ApiSchemas['OperationsRequest']
export type ConfigRollbackRequest = ApiSchemas['ConfigRollbackRequest']
export type TaskResponse = ApiSchemas['TaskResponse']
export type JobStatusResponse = ApiSchemas['JobStatusResponse']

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
  return useApiClient().post<TaskResponse>('/operations', req)
}

export function rollbackRelease(req: ConfigRollbackRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/rollback', req)
}

export function fetchFleet(): Promise<FleetResponse> {
  return useApiClient().get<FleetResponse>('/fleet', { localOnly: true })
}

export function createFleetGrant(req: FleetGrantRequest): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/fleet/grants', req, { localOnly: true })
}

export function registerFleetPeer(req: FleetRegisterRequest): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/fleet/peers', req, { localOnly: true })
}

export function removeFleetItem(req: FleetRemoveRequest): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/fleet/remove', req, { localOnly: true })
}

export function fetchVersions(): Promise<VersionsResponse> {
  return useApiClient().get<VersionsResponse>('/versions')
}
