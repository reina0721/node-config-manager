import { ApiError } from '~/sdk'
import { describe, expect, it } from 'vitest'
import { isTotpRequiredError } from './useAuth.ts'

describe('isTotpRequiredError', () => {
  it('matches 401 with code === totp_required', () => {
    const err = new ApiError({ status: 401, code: 'totp_required', message: 'TOTP required' })
    expect(isTotpRequiredError(err)).toBe(true)
  })

  it('matches 401 with unauthorized code and totp_required message/detail', () => {
    const byMessage = new ApiError({ status: 401, code: 'unauthorized', message: 'totp_required' })
    const byDetail = new ApiError({
      status: 401,
      code: 'unauthorized',
      message: 'Authentication failed',
      params: { detail: 'totp_required' },
    })
    expect(isTotpRequiredError(byMessage)).toBe(true)
    expect(isTotpRequiredError(byDetail)).toBe(true)
  })

  it('rejects non-401 or ordinary credential errors', () => {
    const wrongPass = new ApiError({ status: 401, code: 'unauthorized', message: 'invalid credentials' })
    const forbidden = new ApiError({ status: 403, code: 'totp_required', message: 'totp_required' })
    expect(isTotpRequiredError(wrongPass)).toBe(false)
    expect(isTotpRequiredError(forbidden)).toBe(false)
    expect(isTotpRequiredError(new Error('totp_required'))).toBe(false)
  })
})
