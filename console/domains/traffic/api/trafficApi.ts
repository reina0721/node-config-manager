import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']
export type NodesResponse = ApiSchemas['NodesResponse']
export type NetworkResponse = ApiSchemas['NetworkResponse']
export type DnsStatusResponse = ApiSchemas['DnsStatusResponse']
export type DnsUpdateRequest = ApiSchemas['DnsUpdateRequest']
export type DnsUpdateResponse = ApiSchemas['DnsUpdateResponse']
export type DnsVerifyRequest = ApiSchemas['DnsVerifyRequest']
export type DnsVerifyResponse = ApiSchemas['DnsVerifyResponse']
export type DnsProvisionRequest = ApiSchemas['DnsProvisionRequest']
export type TaskResponse = ApiSchemas['TaskResponse']
export type JobStatusResponse = ApiSchemas['JobStatusResponse']
export type RoutingMatchRequest = ApiSchemas['RoutingMatchRequest']
export type RoutingMatchResponse = ApiSchemas['RoutingMatchResponse']
export type CatalogueOverviewResponse = ApiSchemas['CatalogueOverviewResponse']
export type CatalogueCommitRequest = ApiSchemas['CatalogueCommitRequest']
export type CatalogueCommitResponse = ApiSchemas['CatalogueCommitResponse']
export type CatalogueEdit = ApiSchemas['CatalogueEdit']
export type Upstream = ApiSchemas['Upstream']
export type UpstreamStreamSettings = ApiSchemas['UpstreamStreamSettings']
export type UpstreamMultiplex = ApiSchemas['UpstreamMultiplex']
export type UpstreamSockopt = ApiSchemas['UpstreamSockopt']
export type UpstreamWireguardSettings = ApiSchemas['UpstreamWireguardSettings']
export type XudpProxyUdp443 = ApiSchemas['XudpProxyUdp443']
export type OutboundTransport = ApiSchemas['OutboundTransport']
export type OutboundSecurity = ApiSchemas['OutboundSecurity']
export type VlessFlow = ApiSchemas['VlessFlow']
export type XhttpMode = ApiSchemas['XhttpMode']
export type KeygenKind = ApiSchemas['KeygenKind']
export type KeygenRequest = ApiSchemas['KeygenRequest']
export type KeygenResponse = ApiSchemas['KeygenResponse']
export type CnWarp = ApiSchemas['CnWarp']
export type Rule = ApiSchemas['Rule']
export type EgressProtocol = ApiSchemas['EgressProtocol']
export type Network = ApiSchemas['Network']
export type OutboundTestRequest = ApiSchemas['OutboundTestRequest']
export type OutboundProbeResult = ApiSchemas['OutboundProbeResult']
export type EgressProbeRequest = ApiSchemas['EgressProbeRequest']
export type EgressProbeResponse = ApiSchemas['EgressProbeResponse']
export type EgressProbeTarget = ApiSchemas['EgressProbeTarget']
export type BuiltinInboundView = ApiSchemas['BuiltinInboundView']
export type BuiltinOutboundView = ApiSchemas['BuiltinOutboundView']
export type Inbound = ApiSchemas['Inbound']
export type TrafficStatsResponse = ApiSchemas['TrafficStatsResponse']
export type TrafficCounterDto = ApiSchemas['TrafficCounterDto']
export type ConfigResponse = ApiSchemas['ConfigResponse']
export type ConfigPreviewRequest = ApiSchemas['ConfigPreviewRequest']
export type ConfigPreviewResponse = ApiSchemas['ConfigPreviewResponse']
export type ConfigApplyRequest = ApiSchemas['ConfigApplyRequest']

export function fetchNodes(): Promise<NodesResponse> {
  return useApiClient().get<NodesResponse>('/nodes')
}

export function fetchNetwork(): Promise<NetworkResponse> {
  return useApiClient().get<NetworkResponse>('/network')
}

export function fetchDns(): Promise<DnsStatusResponse> {
  return useApiClient().get<DnsStatusResponse>('/dns')
}

export function updateDns(req: DnsUpdateRequest): Promise<DnsUpdateResponse> {
  return useApiClient().post<DnsUpdateResponse>('/dns', req)
}

export function verifyDnsToken(req: DnsVerifyRequest): Promise<DnsVerifyResponse> {
  return useApiClient().post<DnsVerifyResponse>('/dns/verify', req)
}

export function startDnsProvision(req: DnsProvisionRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/dns/provision', req)
}

export function fetchDnsJob(jobId: string): Promise<JobStatusResponse> {
  return useApiClient().get<JobStatusResponse>(`/jobs/${encodeURIComponent(jobId)}`, { noDedup: true })
}

export function fetchRecentDnsJobs(): Promise<{ data?: { jobs?: JobStatusResponse[] } }> {
  return useApiClient().get<{ data?: { jobs?: JobStatusResponse[] } }>('/operations', { noDedup: true })
}

export function matchRoute(req: RoutingMatchRequest): Promise<RoutingMatchResponse> {
  return useApiClient().post<RoutingMatchResponse>('/routing/match', req)
}

export async function fetchCatalogueOverview(): Promise<CatalogueOverviewResponse> {
  const res = await useApiClient().get<CatalogueOverviewResponse>('/catalogue/overview')
  const raw = res.catalogue as Partial<CatalogueOverviewResponse['catalogue']> | undefined
  return {
    ...res,
    catalogue: {
      ...raw,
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

export function commitCatalogue(req: CatalogueCommitRequest): Promise<CatalogueCommitResponse> {
  return useApiClient().post<CatalogueCommitResponse>('/catalogue/commit', req, { injectUnlock: true })
}

export function generateCatalogueKey(req: KeygenRequest): Promise<KeygenResponse> {
  return useApiClient().post<KeygenResponse>('/catalogue/keygen', req)
}

export function testOutbound(req: OutboundTestRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/outbounds/test', req)
}

export function probeEgress(req: EgressProbeRequest): Promise<EgressProbeResponse> {
  return useApiClient().post<EgressProbeResponse>('/catalogue/egress/probe', req)
}

export function fetchTrafficStats(): Promise<TrafficStatsResponse> {
  return useApiClient().get<TrafficStatsResponse>('/traffic/stats')
}

export function fetchTrafficNodeConfig(): Promise<ConfigResponse> {
  return useApiClient().get<ConfigResponse>('/config', { noDedup: true })
}

export function previewTrafficNodeConfig(req: ConfigPreviewRequest): Promise<ConfigPreviewResponse> {
  return useApiClient().post<ConfigPreviewResponse>('/config/preview', req, { injectUnlock: true })
}

export function applyTrafficNodeConfig(req: ConfigApplyRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/config/apply', req)
}
