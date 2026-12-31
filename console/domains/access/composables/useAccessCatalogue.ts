import { useQueryClient } from '@tanstack/vue-query'
import { useJobTracker, useScopedQuery } from '~/platform/data'
import {
  commitCatalogue,
  fetchCatalogueCapabilities,
  fetchCatalogueOverview,
  fetchTrafficStats,
  resetTrafficStats,
  seedDefaultHosts,
  type CatalogueCommitResponse,
  type CatalogueEdit,
  type SeedDefaultHostsRequest,
  type SeedDefaultHostsResponse,
  type TrafficStatsResetRequest,
  type TrafficStatsResponse,
} from '../api/accessApi.ts'

export function useCatalogueOverviewQuery() {
  return useScopedQuery({
    queryKey: ['nodectl', 'catalogue', 'overview'],
    queryFn: fetchCatalogueOverview,
  })
}

export function useCatalogueCapabilitiesQuery() {
  return useScopedQuery({
    queryKey: ['nodectl', 'catalogue', 'capabilities'],
    queryFn: fetchCatalogueCapabilities,
    staleTime: 60_000,
  })
}

export function useTrafficStatsQuery() {
  return useScopedQuery({
    queryKey: ['nodectl', 'traffic', 'stats'],
    queryFn: async () => {
      try {
        return await fetchTrafficStats()
      } catch {
        return null
      }
    },
    refetchInterval: 15_000,
    retry: false,
  })
}

export function useAccessCatalogueMutations() {
  const queryClient = useQueryClient()
  const { pollJob } = useJobTracker()

  async function invalidateAll() {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'catalogue'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'nodes'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
    ])
  }

  async function commitEdits(
    edits: CatalogueEdit[],
    options: { dryRun?: boolean; baseRevision?: string | null } = {},
  ): Promise<CatalogueCommitResponse> {
    const res = await commitCatalogue({
      edits,
      dry_run: options.dryRun ?? false,
      base_revision: options.baseRevision ?? null,
    })
    if (!options.dryRun && res.job) {
      const jobStatus = await pollJob(res.job, 800, 180)
      if (jobStatus.ok === false) {
        throw new Error(jobStatus.error || jobStatus.message || 'Catalogue commit job failed')
      }
      await invalidateAll()
    } else if (!options.dryRun) {
      await invalidateAll()
    }
    return res
  }

  async function seedDefaults(req: SeedDefaultHostsRequest): Promise<SeedDefaultHostsResponse> {
    const res = await seedDefaultHosts(req)
    if (req.commit && res.job) {
      const jobStatus = await pollJob(res.job, 800, 180)
      if (jobStatus.ok === false) {
        throw new Error(jobStatus.error || jobStatus.message || 'Seed default hosts job failed')
      }
      await invalidateAll()
    } else if (req.commit) {
      await invalidateAll()
    }
    return res
  }

  async function resetStats(req: TrafficStatsResetRequest): Promise<TrafficStatsResponse> {
    const res = await resetTrafficStats(req)
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'traffic', 'stats'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'proxy-access'] }),
    ])
    return res
  }

  return {
    invalidateAll,
    commitEdits,
    seedDefaults,
    resetStats,
  }
}

export function formatImpactToken(token: string, t: (key: string, params?: Record<string, string | number>) => string): {
  label: string
  tone: 'success' | 'info' | 'warning' | 'neutral'
} {
  if (token === 'noop') {
    return { label: t('access.impact.noop'), tone: 'neutral' }
  }
  if (token === 'symlink_flip') {
    return { label: t('access.impact.symlinkFlip'), tone: 'success' }
  }
  if (token.startsWith('reload:')) {
    const unit = token.slice('reload:'.length)
    return { label: t('access.impact.reloadUnit', { unit }), tone: 'info' }
  }
  if (token.startsWith('restart:')) {
    const unit = token.slice('restart:'.length)
    return { label: t('access.impact.restartUnit', { unit }), tone: 'warning' }
  }
  if (token.startsWith('stop_orphan:')) {
    const unit = token.slice('stop_orphan:'.length)
    return { label: t('access.impact.stopOrphan', { unit }), tone: 'warning' }
  }
  return { label: token, tone: 'neutral' }
}
