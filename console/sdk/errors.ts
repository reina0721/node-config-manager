import { ApiError, type ErrorBody } from './http.ts'

export class StepUpCancelledError extends Error {
  constructor() {
    super('Step-up unlock cancelled by operator')
    this.name = 'StepUpCancelledError'
  }
}

export interface ApiDiagnosticRecord {
  readonly timestamp: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly code: string
}

const MAX_DIAGNOSTICS = 60
const diagnosticRing: ApiDiagnosticRecord[] = []

export function recordApiDiagnostic(entry: ApiDiagnosticRecord): void {
  diagnosticRing.push(entry)
  if (diagnosticRing.length > MAX_DIAGNOSTICS) {
    diagnosticRing.shift()
  }
}

export function getApiDiagnostics(): readonly ApiDiagnosticRecord[] {
  return [...diagnosticRing].reverse()
}

export function clearApiDiagnostics(): void {
  diagnosticRing.length = 0
}

export function parseRetryAfterSeconds(headerValue: string | null | undefined): number | undefined {
  if (!headerValue) return undefined
  const trimmed = headerValue.trim()
  const numeric = Number.parseInt(trimmed, 10)
  if (Number.isFinite(numeric) && numeric > 0) {
    return numeric
  }
  const dateMs = Date.parse(trimmed)
  if (Number.isFinite(dateMs)) {
    const delta = Math.ceil((dateMs - Date.now()) / 1000)
    return delta > 0 ? delta : 1
  }
  return undefined
}

export function normalizeApiError(err: unknown, method = 'GET', path = ''): ApiError {
  if (err instanceof ApiError) {
    return err
  }
  const fetchErr = err as {
    statusCode?: number
    status?: number
    response?: { status?: number; headers?: Headers; _data?: unknown }
    data?: unknown
    message?: string
  }
  const status = fetchErr?.response?.status ?? fetchErr?.statusCode ?? fetchErr?.status ?? 0
  const retryAfter = parseRetryAfterSeconds(fetchErr?.response?.headers?.get?.('retry-after'))
  const rawBody = (fetchErr?.data ?? fetchErr?.response?._data) as Partial<ErrorBody> | undefined

  if (rawBody && typeof rawBody === 'object' && typeof rawBody.error === 'string') {
    const apiErr = new ApiError({
      status,
      code: rawBody.error,
      message: typeof rawBody.message === 'string' ? rawBody.message : rawBody.error,
      params: rawBody.params,
      fieldErrors: rawBody.field_errors,
      retryAfterSeconds: retryAfter,
    })
    recordApiDiagnostic({
      timestamp: new Date().toISOString(),
      method,
      path: sanitizePathForDiagnostics(path),
      status,
      code: apiErr.code,
    })
    return apiErr
  }

  const fallbackCode = status === 0 ? 'network_unreachable' : `http_${status}`
  const apiErr = new ApiError({
    status,
    code: fallbackCode,
    message: fetchErr?.message || 'Network or transport error',
    retryAfterSeconds: retryAfter,
  })
  recordApiDiagnostic({
    timestamp: new Date().toISOString(),
    method,
    path: sanitizePathForDiagnostics(path),
    status,
    code: apiErr.code,
  })
  return apiErr
}

function sanitizePathForDiagnostics(raw: string): string {
  const idx = raw.indexOf('?')
  return idx === -1 ? raw : raw.slice(0, idx)
}
