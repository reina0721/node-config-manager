import { describe, expect, it, vi } from 'vitest'
import { createNodectlClient } from './client.ts'
import { ApiError } from './http.ts'

describe('sdk/client', () => {
  it('injects X-CSRF-Token on POST, replays on 403 protected_field after step-up unlock, and preserves body draft', async () => {
    const calls: Array<{ url: string; method?: string; headers?: Record<string, string>; body?: any }> = []
    const fetchImpl = vi.fn(async (url: string, init: any) => {
      calls.push({ url, method: init?.method, headers: init?.headers, body: init?.body })
      if (calls.length === 1) {
        throw {
          status: 403,
          data: {
            error: 'protected_field',
            message: 'advanced unlock required',
          },
        }
      }
      return { plan: 'plan-123', revision: 'rev-1', changes: [], diff: '' }
    }) as any

    const client = createNodectlClient({
      baseURL: '/nc/api',
      getCsrfToken: () => 'csrf-secret',
      getActivePeer: () => 'peer-tokyo',
      elevateStepUp: async () => 'ticket-300s',
      fetchImpl,
    })

    const res = await client.post<{ plan: string }>('/config/preview', { config: { ports: { reality: 9444 } } })
    expect(res.plan).toBe('plan-123')
    expect(calls).toHaveLength(2)
    expect(calls[0]?.headers?.['X-CSRF-Token']).toBe('csrf-secret')
    expect(calls[0]?.headers?.['X-Nodectl-Peer']).toBe('peer-tokyo')
    expect(calls[1]?.body).toEqual({
      config: { ports: { reality: 9444 } },
      unlock: 'ticket-300s',
    })
  })

  it('deduplicates concurrent identical GET requests and maps structured backend ErrorCodes', async () => {
    let count = 0
    const fetchImpl = vi.fn(async () => {
      count++
      await new Promise(r => setTimeout(r, 15))
      return { version: '0.14.0' }
    }) as any

    const client = createNodectlClient({ baseURL: '/nc/api', fetchImpl })
    const [a, b] = await Promise.all([
      client.get<{ version: string }>('/overview'),
      client.get<{ version: string }>('/overview'),
    ])
    expect(a.version).toBe('0.14.0')
    expect(b.version).toBe('0.14.0')
    expect(count).toBe(1)

    const failing = createNodectlClient({
      baseURL: '/nc/api',
      fetchImpl: vi.fn(async () => {
        throw { status: 409, data: { error: 'stale_revision', message: 'reload config first' } }
      }) as any,
    })
    await expect(failing.get('/config')).rejects.toMatchObject({
      name: 'ApiError',
      status: 409,
      code: 'stale_revision',
    } satisfies Partial<ApiError>)
  })
})
