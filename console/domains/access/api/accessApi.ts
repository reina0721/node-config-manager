import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type GenericPayloadResponse = ApiSchemas['GenericPayloadResponse']
export type ProxyAccessResponse = ApiSchemas['ProxyAccessResponse']
export type ProxyAccessData = ApiSchemas['ProxyAccessData']
export type ProxyAccountSummary = ApiSchemas['ProxyAccountSummary']
export type ProxyAuthMode = ApiSchemas['ProxyAuthMode']
export type ClientResetCycle = ApiSchemas['ClientResetCycle']
export type ProxyDeviceSummary = ApiSchemas['ProxyDeviceSummary']
export type ProxyAccessActionRequest = ApiSchemas['ProxyAccessActionRequest']
export type ProxyAccessActionResponse = ApiSchemas['ProxyAccessActionResponse']
export type ProxyAccessExportData = ApiSchemas['ProxyAccessExportData']
export type ProxyAccessExportResponse = ApiSchemas['ProxyAccessExportResponse']
export type DeviceLinksResponse = ApiSchemas['DeviceLinksResponse']
export type DeviceProfileResponse = ApiSchemas['DeviceProfileResponse']
export type ShareStatusResponse = ApiSchemas['ShareStatusResponse']
export type ShareRotateResponse = ApiSchemas['ShareRotateResponse']
export type ShareRevokeResponse = ApiSchemas['ShareRevokeResponse']

export type CatalogueOverviewResponse = ApiSchemas['CatalogueOverviewResponse']
export type CatalogueCapabilitiesResponse = ApiSchemas['CatalogueCapabilitiesResponse']
export type ProtocolCapabilityEntry = ApiSchemas['ProtocolCapabilityEntry']
export type BuiltinInboundKind = ApiSchemas['BuiltinInboundKind']
export type BuiltinInboundPatch = ApiSchemas['BuiltinInboundPatch']
export type BuiltinWeightsPatch = ApiSchemas['BuiltinWeightsPatch']
export type BuiltinInboundView = ApiSchemas['BuiltinInboundView']
export type SubSortMode = ApiSchemas['SubSortMode']
export type SwrrSlotShare = ApiSchemas['SwrrSlotShare']
export type InboundStackCapability = ApiSchemas['InboundStackCapability']
export type TrafficStatsResponse = ApiSchemas['TrafficStatsResponse']
export type TrafficStatsResetRequest = ApiSchemas['TrafficStatsResetRequest']
export type TrafficCounterDto = ApiSchemas['TrafficCounterDto']
export type DeviceTrafficCounterDto = ApiSchemas['DeviceTrafficCounterDto']
export type Catalogue = ApiSchemas['Catalogue']
export type Host = ApiSchemas['Host']
export type HostSecurity = ApiSchemas['HostSecurity']
export type Inbound = ApiSchemas['Inbound']
export type InboundProtocolSettings = ApiSchemas['InboundProtocolSettings']
export type InboundTransportSettings = ApiSchemas['InboundTransportSettings']
export type InboundSecuritySettings = ApiSchemas['InboundSecuritySettings']
export type InboundFallback = ApiSchemas['InboundFallback']
export type ProxyAccountCred = ApiSchemas['ProxyAccountCred']
export type WireguardPeer = ApiSchemas['WireguardPeer']
export type HysteriaCongestion = ApiSchemas['HysteriaCongestion']
export type HysteriaMasquerade = ApiSchemas['HysteriaMasquerade']
export type HysteriaMasqueradeKind = ApiSchemas['HysteriaMasqueradeKind']
export type HysteriaUdphop = ApiSchemas['HysteriaUdphop']
export type MixedAuth = ApiSchemas['MixedAuth']
export type MkcpHeaderType = ApiSchemas['MkcpHeaderType']
export type RawHttpHeaderObfs = ApiSchemas['RawHttpHeaderObfs']
export type XmuxSettings = ApiSchemas['XmuxSettings']
export type SockoptSettings = ApiSchemas['SockoptSettings']
export type RealityLimitFallback = ApiSchemas['RealityLimitFallback']
export type InboundSecretPatch = ApiSchemas['InboundSecretPatch']
export type Group = ApiSchemas['Group']
export type CatalogueEdit = ApiSchemas['CatalogueEdit']
export type CatalogueAppliedResource = ApiSchemas['CatalogueAppliedResource']
export type CatalogueCommitRequest = ApiSchemas['CatalogueCommitRequest']
export type CatalogueCommitResponse = ApiSchemas['CatalogueCommitResponse']
export type SeedDefaultHostsRequest = ApiSchemas['SeedDefaultHostsRequest']
export type SeedDefaultHostsResponse = ApiSchemas['SeedDefaultHostsResponse']
export type ShareLinksRequest = ApiSchemas['ShareLinksRequest']
export type ShareLinksResponse = ApiSchemas['ShareLinksResponse']
export type ShareLinkItem = ApiSchemas['ShareLinkItem']
export type Format = ApiSchemas['Format']
export type IpVersion = ApiSchemas['IpVersion']
export type Protocol = ApiSchemas['Protocol']
export type CatalogueTransport = ApiSchemas['CatalogueTransport']
export type Security = ApiSchemas['Security']
export type Listener = ApiSchemas['Listener']
export type XhttpMode = ApiSchemas['XhttpMode']
export type VlessFlow = ApiSchemas['VlessFlow']
export type Tunnel = ApiSchemas['Tunnel']
export type TunnelNetwork = ApiSchemas['TunnelNetwork']
export type Tun = ApiSchemas['Tun']
export type KeygenKind = ApiSchemas['KeygenKind']
export type KeygenRequest = ApiSchemas['KeygenRequest']
export type KeygenResponse = ApiSchemas['KeygenResponse']

export function fetchAccessConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config')
}

export async function fetchCatalogueOverview(): Promise<CatalogueOverviewResponse> {
  const res = await useApiClient().get<CatalogueOverviewResponse>('/catalogue/overview')
  const raw = res.catalogue as Partial<Catalogue> | undefined
  return {
    ...res,
    catalogue: {
      inbounds: raw?.inbounds ?? {},
      hosts: raw?.hosts ?? {},
      groups: raw?.groups ?? {},
      upstreams: raw?.upstreams ?? {},
      rules: raw?.rules ?? {},
      sub_sort_mode: raw?.sub_sort_mode ?? 'host-order',
      materialized_builtins: raw?.materialized_builtins ?? true,
    },
  }
}

export function fetchTrafficStats(): Promise<TrafficStatsResponse> {
  return useApiClient().get<TrafficStatsResponse>('/traffic/stats')
}

export function resetTrafficStats(req: TrafficStatsResetRequest): Promise<TrafficStatsResponse> {
  return useApiClient().post<TrafficStatsResponse>('/traffic/stats/reset', req)
}

export function fetchCatalogueCapabilities(): Promise<CatalogueCapabilitiesResponse> {
  return useApiClient().get<CatalogueCapabilitiesResponse>('/catalogue/capabilities')
}

export function generateCatalogueKey(req: KeygenRequest): Promise<KeygenResponse> {
  return useApiClient().post<KeygenResponse>('/catalogue/keygen', req)
}

export function seedDefaultHosts(req: SeedDefaultHostsRequest): Promise<SeedDefaultHostsResponse> {
  return useApiClient().post<SeedDefaultHostsResponse>('/catalogue/hosts/seed-defaults', req, { injectUnlock: true })
}

export function fetchShareLinks(req: ShareLinksRequest): Promise<ShareLinksResponse> {
  return useApiClient().post<ShareLinksResponse>('/catalogue/share-links', req)
}

export function commitCatalogue(req: CatalogueCommitRequest): Promise<CatalogueCommitResponse> {
  return useApiClient().post<CatalogueCommitResponse>('/catalogue/commit', req, { injectUnlock: true })
}

export function fetchProxyAccess(): Promise<ProxyAccessResponse> {
  return useApiClient().get<ProxyAccessResponse>('/proxy-access')
}

export function runProxyAccessAction(req: ProxyAccessActionRequest): Promise<ProxyAccessActionResponse> {
  return useApiClient().post<ProxyAccessActionResponse>('/proxy-access', req)
}

export function fetchProxyAccessExport(): Promise<ProxyAccessExportResponse> {
  return useApiClient().get<ProxyAccessExportResponse>('/proxy-access/export', { noDedup: true })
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
