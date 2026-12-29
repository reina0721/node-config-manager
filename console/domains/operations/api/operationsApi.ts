import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ServiceInfo = ApiSchemas['ServiceInfo']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type OperationsRequest = ApiSchemas['OperationsRequest']
export type TaskResponse = ApiSchemas['TaskResponse']

export function fetchServices(): Promise<ServiceInfo[]> {
  return useApiClient().get<ServiceInfo[]>('/services')
}

export function fetchOperations(): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>('/operations')
}

export function runOperation(req: OperationsRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/operations', req)
}

export function fetchFleet(): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>('/fleet', { localOnly: true })
}

export function fetchVersions(): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>('/versions')
}
