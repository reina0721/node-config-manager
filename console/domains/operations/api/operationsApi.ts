import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ServiceInfo = ApiSchemas['ServiceInfo']
export type OperationsListResponse = ApiSchemas['OperationsListResponse']
export type FleetResponse = ApiSchemas['FleetResponse']
export type VersionsResponse = ApiSchemas['VersionsResponse']
export type OperationsRequest = ApiSchemas['OperationsRequest']
export type TaskResponse = ApiSchemas['TaskResponse']
export type JobStatusResponse = ApiSchemas['JobStatusResponse']

export function fetchServices(): Promise<ServiceInfo[]> {
  return useApiClient().get<ServiceInfo[]>('/services')
}

export function fetchOperations(): Promise<OperationsListResponse> {
  return useApiClient().get<OperationsListResponse>('/operations')
}

export function runOperation(req: OperationsRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/operations', req)
}

export function fetchFleet(): Promise<FleetResponse> {
  return useApiClient().get<FleetResponse>('/fleet', { localOnly: true })
}

export function fetchVersions(): Promise<VersionsResponse> {
  return useApiClient().get<VersionsResponse>('/versions')
}
