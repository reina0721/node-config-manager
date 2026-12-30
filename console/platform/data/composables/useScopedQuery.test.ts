import { QueryClient, VueQueryPlugin } from '@tanstack/vue-query'
import { mount } from '@vue/test-utils'
import { defineComponent, nextTick } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useFleetContext } from './useFleetContext.ts'
import { scopedQueryKey, useScopedQuery } from './useScopedQuery.ts'

describe('useScopedQuery', () => {
  beforeEach(() => {
    const fleet = useFleetContext()
    fleet.registerPeers([
      { id: 'peer-1', label: 'Tokyo Edge' },
      { id: 'peer-2', label: 'Frankfurt Edge' },
    ])
    fleet.setActivePeer('local')
  })

  it('appends active peer scope to query keys and refetches when peer switches', async () => {
    const fleet = useFleetContext()
    expect(scopedQueryKey(['nodectl', 'overview'])).toEqual(['nodectl', 'overview', { peer: 'local' }])

    const seenPeers: string[] = []
    const fetcher = vi.fn(async () => {
      const p = fleet.currentPeer.value
      seenPeers.push(p)
      return { peer: p }
    })

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })

    const TestComp = defineComponent({
      setup() {
        const q = useScopedQuery({
          queryKey: ['nodectl', 'overview'],
          queryFn: fetcher,
        })
        return { q }
      },
      template: '<div>{{ q.data.value?.peer ?? "loading" }}</div>',
    })

    const wrapper = mount(TestComp, {
      global: {
        plugins: [[VueQueryPlugin, { queryClient }]],
      },
    })

    await nextTick()
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(seenPeers).toContain('local')

    fleet.setActivePeer('peer-1')
    expect(scopedQueryKey(['nodectl', 'overview'])).toEqual(['nodectl', 'overview', { peer: 'peer-1' }])
    await nextTick()
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(seenPeers).toContain('peer-1')
    wrapper.unmount()
  })
})
