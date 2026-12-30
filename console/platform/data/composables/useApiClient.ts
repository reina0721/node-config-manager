import {
  StepUpCancelledError,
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
  if (err instanceof StepUpCancelledError) {
    return
  }
  const toast = useToast()
  if (isApiError(err)) {
    const title = translateErrorCode(err.code, err.message || fallback, err.params)
    const parts: string[] = []
    if (err.fieldErrors && err.fieldErrors.length > 0) {
      parts.push(
        err.fieldErrors
          .map(fe => (fe.field ? `${fe.field}: ${fe.message}` : fe.message))
          .join(' · '),
      )
    }
    const rawDetail = err.message?.trim()
    if (rawDetail && rawDetail !== err.code && rawDetail !== title) {
      parts.push(rawDetail)
    }
    if (err.params && Object.keys(err.params).length > 0 && parts.length === 0) {
      const unresolved = Object.entries(err.params)
        .filter(([, val]) => !title.includes(String(val)))
        .map(([k, val]) => `${k}=${val}`)
      if (unresolved.length > 0) {
        parts.push(unresolved.join(', '))
      }
    }
    toast.error(title, parts.length > 0 ? parts.join(' — ') : undefined)
    return
  }
  toast.error(err instanceof Error ? err.message : (fallback ?? 'Request failed'))
}
