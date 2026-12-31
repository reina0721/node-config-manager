import { ofetch, type $Fetch } from 'ofetch'
import { StepUpCancelledError, normalizeApiError } from './errors.ts'
import type { paths } from './generated/openapi.d.ts'
import type { ApiError } from './http.ts'

/** Recursively expand OpenAPI `{param}` path templates into TypeScript template literal patterns. */
type ExpandPathParams<S extends string> = S extends `${infer Head}{${string}}${infer Tail}`
  ? `${Head}${string}${ExpandPathParams<Tail>}`
  : S

/** Compile-time verified API path derived directly from Rust `utoipa` OpenAPI 3.1 `paths`. */
export type ApiPath = ExpandPathParams<keyof paths & string> | `${ExpandPathParams<keyof paths & string>}?${string}`

export interface StepUpElevationContext {
  readonly err: ApiError
  readonly path: string
}

export interface NodectlClientOptions {
  baseURL?: string
  getCsrfToken?: () => string | null
  getUnlockTicket?: () => string | null
  getActivePeer?: () => string | null
  onUnauthorized?: (err: ApiError) => void
  elevateStepUp?: (ctx: StepUpElevationContext) => Promise<string | null>
  onRateLimited?: (retryAfterSeconds: number, err: ApiError) => void
  fetchImpl?: $Fetch
}

export interface RequestOptions {
  method?: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  query?: Record<string, unknown>
  body?: unknown
  headers?: Record<string, string>
  signal?: AbortSignal
  /** Automatically inject active unlock ticket into JSON object body when available */
  injectUnlock?: boolean
  /** Skip fleet peer scoping for endpoints that only apply to local host */
  localOnly?: boolean
  /** Disable GET singleflight deduplication for this request */
  noDedup?: boolean
  /** Maximum automatic backoff wait (seconds) for idempotent GET 429 retries */
  maxRetryAfterSeconds?: number
}

export interface NodectlClient {
  request<T>(path: ApiPath, options?: RequestOptions): Promise<T>
  get<T>(path: ApiPath, options?: Omit<RequestOptions, 'method' | 'body'>): Promise<T>
  post<T>(path: ApiPath, body?: unknown, options?: Omit<RequestOptions, 'method' | 'body'>): Promise<T>
}

export function createNodectlClient(opts: NodectlClientOptions = {}): NodectlClient {
  const fetcher = opts.fetchImpl ?? ofetch
  const inflightGets = new Map<string, Promise<unknown>>()

  const resolveUrl = (path: string): string => {
    const cleanPath = path.startsWith('/') ? path : `/${path}`
    const base = (opts.baseURL ?? '/nc/api').replace(/\/$/, '')
    return `${base}${cleanPath}`
  }

  const buildHeaders = (method: string, options: RequestOptions): Record<string, string> => {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...options.headers,
    }
    if ((method !== 'GET' && method !== 'HEAD') || options.injectUnlock) {
      const csrf = opts.getCsrfToken?.()
      if (csrf && !headers['X-CSRF-Token']) {
        headers['X-CSRF-Token'] = csrf
      }
    }
    if (!options.localOnly) {
      const peer = opts.getActivePeer?.()
      if (peer && peer !== 'local' && !headers['X-Nodectl-Peer']) {
        headers['X-Nodectl-Peer'] = peer
      }
    }
    return headers
  }

  const cleanQuery = (query?: Record<string, unknown>, localOnly?: boolean): Record<string, unknown> | undefined => {
    const out: Record<string, unknown> = {}
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') {
          out[k] = v
        }
      }
    }
    if (!localOnly) {
      const peer = opts.getActivePeer?.()
      if (peer && peer !== 'local' && out.peer === undefined) {
        out.peer = peer
      }
    }
    return Object.keys(out).length > 0 ? out : undefined
  }

  const attachUnlock = (body: unknown, ticket: string | null): unknown => {
    if (!ticket || !body || typeof body !== 'object' || Array.isArray(body)) {
      return body
    }
    return { ...(body as Record<string, unknown>), unlock: ticket }
  }

  const exec = async <T>(path: string, options: RequestOptions): Promise<T> => {
    const method = options.method ?? 'GET'
    const query = cleanQuery(options.query, options.localOnly)
    const maxRetryAfter = options.maxRetryAfterSeconds ?? 5
    let retriedStepUp = false
    let overrideTicket: string | null = null

    const runOnce = async (): Promise<T> => {
      const url = resolveUrl(path)
      const headers = buildHeaders(method, options)
      const effectiveTicket = overrideTicket ?? (options.injectUnlock ? opts.getUnlockTicket?.() ?? null : null)
      if (effectiveTicket && !headers['X-Unlock-Ticket']) {
        headers['X-Unlock-Ticket'] = effectiveTicket
      }
      const payload = attachUnlock(options.body, effectiveTicket)
      try {
        return await fetcher<T>(url, {
          method,
          query,
          body: payload as BodyInit | Record<string, unknown> | undefined,
          headers,
          signal: options.signal,
          credentials: 'include',
          retry: 0,
        })
      } catch (err) {
        if (options.signal?.aborted || isAbortError(err)) {
          throw err
        }
        const apiErr = normalizeApiError(err, method, path)
        if (apiErr.status === 401) {
          opts.onUnauthorized?.(apiErr)
        } else if (apiErr.stepUpRequired && !retriedStepUp && !options.signal?.aborted && opts.elevateStepUp) {
          const ticket = await opts.elevateStepUp({ err: apiErr, path })
          if (ticket) {
            retriedStepUp = true
            overrideTicket = ticket
            return runOnce()
          }
          throw new StepUpCancelledError()
        }
        if (apiErr.status === 429) {
          const waitSeconds = apiErr.retryAfterSeconds ?? 1
          opts.onRateLimited?.(waitSeconds, apiErr)
          if (method === 'GET' && waitSeconds <= maxRetryAfter && !options.signal?.aborted) {
            await sleepWithAbort(waitSeconds * 1000, options.signal)
            return runOnce()
          }
        }
        throw apiErr
      }
    }

    const canDedup = method === 'GET' && !options.noDedup && !options.signal
    if (!canDedup) return runOnce()

    const dedupKey = `${resolveUrl(path)}?${stableStringify(query)}`
    const existing = inflightGets.get(dedupKey)
    if (existing) return existing as Promise<T>
    const pending = runOnce().finally(() => {
      inflightGets.delete(dedupKey)
    })
    inflightGets.set(dedupKey, pending)
    return pending
  }

  return {
    request: <T>(path: string, options: RequestOptions = {}) => exec<T>(path, options),
    get: <T>(path: string, options: Omit<RequestOptions, 'method' | 'body'> = {}) =>
      exec<T>(path, { ...options, method: 'GET' }),
    post: <T>(path: string, body?: unknown, options: Omit<RequestOptions, 'method' | 'body'> = {}) =>
      exec<T>(path, { ...options, method: 'POST', body }),
  }
}

export function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  const e = err as { name?: string; cause?: { name?: string } }
  return e.name === 'AbortError' || e.cause?.name === 'AbortError'
}

function stableStringify(obj: Record<string, unknown> | undefined): string {
  if (!obj) return ''
  return Object.keys(obj)
    .sort()
    .map(k => `${encodeURIComponent(k)}=${encodeURIComponent(String(obj[k]))}`)
    .join('&')
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}
