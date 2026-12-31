import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { useToast } from '~/ui'
import { computed, ref } from 'vue'
import {
  commitCatalogue,
  fetchCatalogueOverview,
  type CatalogueCommitResponse,
  type CatalogueEdit,
  type EgressProtocol,
  type Upstream,
} from '../api/trafficApi.ts'

export function upstreamOutboundTag(id: string): string {
  return `upstream-${id.replace(/-/g, '')}`
}

export function upstreamBalancerTag(id: string): string {
  return `balancer-${id.replace(/-/g, '')}`
}

export function isPoolProtocol(protocol: EgressProtocol): boolean {
  return protocol === 'round-robin' || protocol === 'least-ping'
}

export function protocolUsesTls(protocol: EgressProtocol): boolean {
  return (
    protocol !== 'socks5'
    && protocol !== 'shadowsocks'
    && protocol !== 'shadowsocks-2022'
    && protocol !== 'wireguard'
    && !isPoolProtocol(protocol)
  )
}

export function resolveOutboundName(
  tag: string,
  upstreams: Record<string, Upstream> | undefined,
): { label: string; kind: 'builtin' | 'upstream' | 'balancer'; tone: 'neutral' | 'success' | 'danger' | 'info' | 'primary' } {
  if (tag === 'direct') return { label: 'direct', kind: 'builtin', tone: 'success' }
  if (tag === 'block') return { label: 'block', kind: 'builtin', tone: 'danger' }
  if (tag === 'warp') return { label: 'warp', kind: 'builtin', tone: 'info' }
  if (tag === 'cn-warp') return { label: 'cn-warp', kind: 'builtin', tone: 'info' }

  if (upstreams) {
    for (const [id, up] of Object.entries(upstreams)) {
      if (tag === upstreamBalancerTag(id) || tag === `balancer-${id}`) {
        return { label: up.name, kind: 'balancer', tone: 'info' }
      }
      if (tag === upstreamOutboundTag(id) || tag === `upstream-${id}` || tag === id) {
        return {
          label: up.name,
          kind: isPoolProtocol(up.protocol) ? 'balancer' : 'upstream',
          tone: isPoolProtocol(up.protocol) ? 'info' : 'primary',
        }
      }
    }
  }
  return { label: tag, kind: 'upstream', tone: 'neutral' }
}

export function useTrafficCatalogue() {
  const { t } = useConsoleI18n()
  const toast = useToast()
  const queryClient = useQueryClient()
  const jobTracker = useJobTracker()

  const overviewQuery = useScopedQuery({
    queryKey: ['nodectl', 'catalogue', 'overview'],
    queryFn: fetchCatalogueOverview,
  })

  const overview = computed(() => overviewQuery.data.value)
  const committing = ref(false)

  async function invalidateCatalogueCaches() {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'catalogue'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'network'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
    ])
  }

  async function runDryRun(edits: CatalogueEdit[]): Promise<CatalogueCommitResponse | null> {
    committing.value = true
    try {
      return await commitCatalogue({
        base_revision: overview.value?.revision ?? null,
        edits,
        dry_run: true,
      })
    } catch (err) {
      reportApiErrorToast(err)
      return null
    } finally {
      committing.value = false
    }
  }

  async function commitEdits(edits: CatalogueEdit[]): Promise<CatalogueCommitResponse | null> {
    committing.value = true
    try {
      const res = await commitCatalogue({
        base_revision: overview.value?.revision ?? null,
        edits,
        dry_run: false,
      })
      if (res.job) {
        const status = await jobTracker.pollJob(res.job, 800, 180)
        if (status.ok === false) {
          const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
          toast.error(
            t('traffic.common.commitFailed'),
            failedStep || status.message || status.error || undefined,
          )
          await invalidateCatalogueCaches()
          return null
        }
      }
      toast.success(t('traffic.common.commitSuccess'))
      await invalidateCatalogueCaches()
      return res
    } catch (err) {
      reportApiErrorToast(err)
      return null
    } finally {
      committing.value = false
    }
  }

  return {
    overviewQuery,
    overview,
    committing,
    runDryRun,
    commitEdits,
    invalidateCatalogueCaches,
  }
}
