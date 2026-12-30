import { useQuery, type UseQueryReturnType } from '@tanstack/vue-query'
import { computed, toValue, type MaybeRefOrGetter } from 'vue'
import { getActivePeerId, useFleetContext } from './useFleetContext.ts'

export interface ScopedQueryOptions<TData> {
  queryKey: MaybeRefOrGetter<readonly unknown[]>
  queryFn: () => Promise<TData>
  enabled?: MaybeRefOrGetter<boolean>
  staleTime?: number
  gcTime?: number
  refetchInterval?: number | false
  retry?: boolean | number
  /** Opt out of active fleet peer scoping strictly for local-only endpoints (e.g. `/fleet`). */
  localOnly?: boolean
}

export function scopedQueryKey(
  baseKey: readonly unknown[],
  localOnly = false,
): readonly unknown[] {
  const peer = localOnly ? 'local' : getActivePeerId()
  return [...baseKey, { peer }]
}

/**
 * Peer-isolated TanStack Query wrapper for all domain queries.
 *
 * Appends `{ peer: currentPeer }` to the reactive query key so switching fleet nodes
 * immediately isolates cached server state and triggers fresh fetches, while preserving
 * prefix-based `queryClient.invalidateQueries({ queryKey: baseKey })` ergonomics.
 */
export function useScopedQuery<TData, TError = Error>(
  options: ScopedQueryOptions<TData>,
): UseQueryReturnType<TData, TError> {
  const { currentPeer } = useFleetContext()
  const { queryKey, localOnly, ...rest } = options
  const resolvedKey = computed<readonly unknown[]>(() => {
    const base = toValue(queryKey)
    const peer = localOnly ? 'local' : currentPeer.value
    return [...base, { peer }]
  })

  return useQuery<TData, TError>({
    ...rest,
    queryKey: resolvedKey,
  })
}
