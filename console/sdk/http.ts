export interface ApiFieldError {
  readonly field: string
  readonly code: string
  readonly message: string
}

export interface ErrorBody {
  readonly error: string
  readonly message: string
  readonly params?: Record<string, string>
  readonly field_errors?: readonly ApiFieldError[]
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly params?: Record<string, string>
  readonly fieldErrors?: readonly ApiFieldError[]
  readonly retryAfterSeconds?: number
  stepUpRequired?: boolean

  constructor(init: {
    status: number
    code: string
    message: string
    params?: Record<string, string>
    fieldErrors?: readonly ApiFieldError[]
    retryAfterSeconds?: number
    stepUpRequired?: boolean
  }) {
    super(init.message)
    this.name = 'ApiError'
    this.status = init.status
    this.code = init.code
    this.params = init.params
    this.fieldErrors = init.fieldErrors
    this.retryAfterSeconds = init.retryAfterSeconds
    this.stepUpRequired =
      init.stepUpRequired
      ?? (init.status === 403 && (init.code === 'step_up_required' || init.code === 'protected_field'))
  }
}

export function isApiError(value: unknown): value is ApiError {
  return value instanceof ApiError
}
