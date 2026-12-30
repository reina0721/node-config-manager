import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'

export interface RouteQueryStateOptions<T extends string> {
  allowed?: readonly T[]
}

/**
 * URL-synced reactive query parameter state (modeled after project-dokidoki).
 * Keeps active tabs, sections, and filters bookmarkable and refresh-safe.
 */
export function useRouteQueryState<T extends string = string>(
  key: string,
  defaultValue: T,
  options: RouteQueryStateOptions<T> = {},
) {
  const route = useRoute()
  const router = useRouter()

  return computed<T>({
    get() {
      const raw = route.query[key]
      const val = Array.isArray(raw) ? raw[0] : raw
      if (typeof val === 'string' && val.length > 0) {
        if (!options.allowed || options.allowed.includes(val as T)) {
          return val as T
        }
      }
      return defaultValue
    },
    set(next: T) {
      const current = route.query[key]
      const nextQuery = { ...route.query }
      if (!next || next === defaultValue) {
        delete nextQuery[key]
      } else {
        nextQuery[key] = next
      }
      if (current === nextQuery[key]) return
      void router.replace({ query: nextQuery })
    },
  })
}
