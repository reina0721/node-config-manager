import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type ProxyAccessResponse = ApiSchemas['ProxyAccessResponse']
export type ProxyAccessActionRequest = ApiSchemas['ProxyAccessActionRequest']

export function fetchAccessConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export function fetchProxyAccess(): Promise<ProxyAccessResponse> {
  return useApiClient().get<ProxyAccessResponse>('/proxy-access')
}

export function runProxyAccessAction(req: ProxyAccessActionRequest): Promise<GenericPayloadResponse> {
  return useApiClient().post<GenericPayloadResponse>('/proxy-access', req)
}

export function fetchClientExport(format: 'xray' | 'mihomo' | 'mihomo-weighted'): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>(`/clients/${format}`)
}
