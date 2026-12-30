import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type ProxyAccessResponse = ApiSchemas['ProxyAccessResponse']
export type ProxyAccessData = ApiSchemas['ProxyAccessData']
export type ProxyAccountSummary = ApiSchemas['ProxyAccountSummary']
export type ProxyDeviceSummary = ApiSchemas['ProxyDeviceSummary']
export type ProxyAccessActionRequest = ApiSchemas['ProxyAccessActionRequest']
export type ProxyAccessActionResponse = ApiSchemas['ProxyAccessActionResponse']
export type DeviceLinksResponse = ApiSchemas['DeviceLinksResponse']
export type DeviceProfileResponse = ApiSchemas['DeviceProfileResponse']
export type ShareStatusResponse = ApiSchemas['ShareStatusResponse']
export type ShareRotateResponse = ApiSchemas['ShareRotateResponse']
export type ShareRevokeResponse = ApiSchemas['ShareRevokeResponse']

export function fetchAccessConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export function fetchProxyAccess(): Promise<ProxyAccessResponse> {
  return useApiClient().get<ProxyAccessResponse>('/proxy-access')
}

export function runProxyAccessAction(req: ProxyAccessActionRequest): Promise<ProxyAccessActionResponse> {
  return useApiClient().post<ProxyAccessActionResponse>('/proxy-access', req)
}

export function fetchDeviceLinks(deviceId: string): Promise<DeviceLinksResponse> {
  return useApiClient().get<DeviceLinksResponse>(`/proxy-access/client-links/${encodeURIComponent(deviceId)}`)
}

export function fetchDeviceProfile(
  deviceId: string,
  format: 'xray' | 'mihomo' | 'mihomo-weighted',
): Promise<DeviceProfileResponse> {
  return useApiClient().get<DeviceProfileResponse>(
    `/proxy-access/profile/${encodeURIComponent(deviceId)}/${format}`,
  )
}

export function fetchShareStatus(): Promise<ShareStatusResponse> {
  return useApiClient().get<ShareStatusResponse>('/share')
}

export function rotateShareToken(): Promise<ShareRotateResponse> {
  return useApiClient().post<ShareRotateResponse>('/share/rotate', {}, { injectUnlock: true })
}

export function revokeShareToken(): Promise<ShareRevokeResponse> {
  return useApiClient().post<ShareRevokeResponse>('/share/revoke', {}, { injectUnlock: true })
}

export function fetchClientExport(format: 'xray' | 'mihomo' | 'mihomo-weighted'): Promise<GenericPayloadResponse> {
  return useApiClient().get<GenericPayloadResponse>(`/clients/${format}`)
}
