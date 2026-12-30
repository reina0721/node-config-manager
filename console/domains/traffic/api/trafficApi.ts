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
