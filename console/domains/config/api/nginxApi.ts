import type { components } from '~/sdk'
import { useApiClient } from '~/platform/data'

type ApiSchemas = components['schemas']

export type EdgeBackend = ApiSchemas['EdgeBackend']
export type EdgeCertRef = ApiSchemas['EdgeCertRef']
export type EdgeConfig = ApiSchemas['EdgeConfig']
export type EdgeEdit = ApiSchemas['EdgeEdit']
export type EdgeLocation = ApiSchemas['EdgeLocation']
export type EdgeLogPolicy = ApiSchemas['EdgeLogPolicy']
export type EdgeMatchKind = ApiSchemas['EdgeMatchKind']
export type EdgeResponseHeader = ApiSchemas['EdgeResponseHeader']
export type EdgeSite = ApiSchemas['EdgeSite']
export type EdgeSiteKind = ApiSchemas['EdgeSiteKind']
export type Effective443Route = ApiSchemas['Effective443Route']
export type Effective443RouteMap = ApiSchemas['Effective443RouteMap']
export type EffectiveRouteSource = ApiSchemas['EffectiveRouteSource']
export type LoopbackProxyProfile = ApiSchemas['LoopbackProxyProfile']
export type LoopbackProxyProtocol = ApiSchemas['LoopbackProxyProtocol']
export type NginxCertificatesSummary = ApiSchemas['NginxCertificatesSummary']
export type NginxOverviewResponse = ApiSchemas['NginxOverviewResponse']
export type NginxReloadResponse = ApiSchemas['NginxReloadResponse']
export type NginxRenderedResponse = ApiSchemas['NginxRenderedResponse']
export type NginxSitesCommitRequest = ApiSchemas['NginxSitesCommitRequest']
export type NginxSitesCommitResponse = ApiSchemas['NginxSitesCommitResponse']
export type NginxTestRequest = ApiSchemas['NginxTestRequest']
export type NginxTestResponse = ApiSchemas['NginxTestResponse']
export type RouteConflict = ApiSchemas['RouteConflict']
export type RouteConflictKind = ApiSchemas['RouteConflictKind']
export type RouteConflictSeverity = ApiSchemas['RouteConflictSeverity']

export type DnsStatusResponse = ApiSchemas['DnsStatusResponse']
export type DnsUpdateRequest = ApiSchemas['DnsUpdateRequest']
export type DnsUpdateResponse = ApiSchemas['DnsUpdateResponse']
export type DnsVerifyRequest = ApiSchemas['DnsVerifyRequest']
export type DnsVerifyResponse = ApiSchemas['DnsVerifyResponse']
export type DnsProvisionRequest = ApiSchemas['DnsProvisionRequest']
export type TlsCertInfo = ApiSchemas['TlsCertInfo']
export type JobStatusResponse = ApiSchemas['JobStatusResponse']
export type TaskResponse = ApiSchemas['TaskResponse']

export function fetchNginxOverview(): Promise<NginxOverviewResponse> {
  return useApiClient().get<NginxOverviewResponse>('/web/nginx/overview')
}

export function commitNginxSites(req: NginxSitesCommitRequest): Promise<NginxSitesCommitResponse> {
  return useApiClient().post<NginxSitesCommitResponse>('/web/nginx/sites/commit', req, {
    injectUnlock: true,
  })
}

export function fetchNginxRendered(siteId?: string | null): Promise<NginxRenderedResponse> {
  return useApiClient().get<NginxRenderedResponse>('/web/nginx/rendered', {
    query: siteId ? { site_id: siteId } : undefined,
    noDedup: true,
  })
}

export function testNginxConfig(req: NginxTestRequest = {}): Promise<NginxTestResponse> {
  return useApiClient().post<NginxTestResponse>('/web/nginx/test', req)
}

export function reloadNginxConfig(): Promise<NginxReloadResponse> {
  return useApiClient().post<NginxReloadResponse>('/web/nginx/reload', {})
}

export function fetchDnsStatus(): Promise<DnsStatusResponse> {
  return useApiClient().get<DnsStatusResponse>('/dns')
}

export function updateDnsCredentials(req: DnsUpdateRequest): Promise<DnsUpdateResponse> {
  return useApiClient().post<DnsUpdateResponse>('/dns', req)
}

export function verifyDnsToken(req: DnsVerifyRequest): Promise<DnsVerifyResponse> {
  return useApiClient().post<DnsVerifyResponse>('/dns/verify', req)
}

export function startDnsProvision(req: DnsProvisionRequest): Promise<TaskResponse> {
  return useApiClient().post<TaskResponse>('/dns/provision', req)
}

export function fetchProvisionJob(jobId: string): Promise<JobStatusResponse> {
  return useApiClient().get<JobStatusResponse>(`/jobs/${encodeURIComponent(jobId)}`, { noDedup: true })
}

export function fetchRecentProvisionJobs(): Promise<{ data?: { jobs?: JobStatusResponse[] } }> {
  return useApiClient().get<{ data?: { jobs?: JobStatusResponse[] } }>('/operations', { noDedup: true })
}
