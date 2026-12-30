import { beforeEach, describe, expect, it } from 'vitest'
import { ApiError, StepUpCancelledError } from '~/sdk'
import { useToast } from '~/ui'
import { reportApiErrorToast } from './useApiClient.ts'

describe('reportApiErrorToast', () => {
  beforeEach(() => {
    const toast = useToast()
    toast.items.splice(0, toast.items.length)
  })

  it('silently ignores StepUpCancelledError without emitting a toast', () => {
    const toast = useToast()
    reportApiErrorToast(new StepUpCancelledError())
    expect(toast.items).toHaveLength(0)
  })

  it('renders fieldErrors and params in toast detail', () => {
    const toast = useToast()
    const err = new ApiError({
      status: 400,
      code: 'validation_failed',
      message: 'Validation failed',
      params: { field: 'node.domain' },
      fieldErrors: [
        { field: 'node.domain', code: 'invalid', message: 'must be a valid FQDN' },
        { field: 'ports.https', code: 'range', message: 'must be 1..65535' },
      ],
    })
    reportApiErrorToast(err)
    expect(toast.items).toHaveLength(1)
    expect(toast.items[0]?.tone).toBe('error')
    expect(toast.items[0]?.detail).toContain('node.domain: must be a valid FQDN')
    expect(toast.items[0]?.detail).toContain('ports.https: must be 1..65535')
  })
})
