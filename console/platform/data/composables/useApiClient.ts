import {
  createNodectlClient,
  isApiError,
  type NodectlClient,
  type StepUpElevationContext,
} from '~/sdk'
import { translateErrorCode } from '~/platform/i18n'
import { useToast } from '~/ui'

export interface ApiClientHooks {
  getCsrfToken?: () => string | null
  getUnlockTicket?: () => string | null
  getActivePeer?: () => string | null
  onUnauthorized?: () => void
  elevateStepUp?: (ctx: StepUpElevationContext) => Promise<string | null>
}

let boundHooks: ApiClientHooks = {}
let singleton: NodectlClient | null = null

export function bindApiClientHooks(hooks: ApiClientHooks): void {
  boundHooks = { ...boundHooks, ...hooks }
}

export function useApiClient(): NodectlClient {
  if (!singleton) {
    singleton = createNodectlClient({
      baseURL: '/nc/api',
      getCsrfToken: () => boundHooks.getCsrfToken?.() ?? null,
      getUnlockTicket: () => boundHooks.getUnlockTicket?.() ?? null,
      getActivePeer: () => boundHooks.getActivePeer?.() ?? null,
      onUnauthorized: () => boundHooks.onUnauthorized?.(),
      elevateStepUp: ctx => (boundHooks.elevateStepUp ? boundHooks.elevateStepUp(ctx) : Promise.resolve(null)),
      onRateLimited: (seconds) => {
        useToast().warning(`${translateErrorCode('rate_limited')} (${seconds}s)`)
      },
    })
  }
  return singleton
}

export function reportApiErrorToast(err: unknown, fallback?: string): void {
  const toast = useToast()
  if (isApiError(err)) {
    const title = translateErrorCode(err.code, err.message || fallback)
    const rawDetail = err.message?.trim()
    const detail = rawDetail && rawDetail !== err.code && rawDetail !== title ? rawDetail : undefined
    toast.error(title, detail)
    return
  }
  toast.error(err instanceof Error ? err.message : (fallback ?? 'Request failed'))
}
