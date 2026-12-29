import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type DnsUpdateRequest = ApiSchemas['DnsUpdateRequest']
export type RoutingMatchRequest = ApiSchemas['RoutingMatchRequest']
export type RoutingMatchResponse = ApiSchemas['RoutingMatchResponse']

export function fetchNodes(): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>('/nodes')
}

export function fetchNetwork(): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>('/network')
}

export function fetchDns(): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>('/dns')
}

export function updateDns(req: DnsUpdateRequest): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/dns', req)
}

export function matchRoute(req: RoutingMatchRequest): Promise<RoutingMatchResponse> {
  return useApiClient().post<RoutingMatchResponse>('/routing/match', req)
}
