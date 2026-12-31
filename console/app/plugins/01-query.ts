import { QueryClient, VueQueryPlugin } from '@tanstack/vue-query'
import { isApiError } from '~/sdk'

export default defineNuxtPlugin((nuxtApp) => {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        gcTime: 5 * 60_000,
        refetchOnWindowFocus: false,
        retry: (failureCount, err) => {
          if (err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError') {
            return false
          }
          if (isApiError(err) && err.status >= 400 && err.status < 500) {
            return false
          }
          return failureCount < 2
        },
      },
      mutations: {
        retry: false,
      },
    },
  })

  nuxtApp.vueApp.use(VueQueryPlugin, { queryClient })
})
