import { h } from 'vue'
import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import DkAsyncBoundary from '../feedback/DkAsyncBoundary.vue'
import DkDataTable from './DkDataTable.vue'
import DkLocaleProvider from './DkLocaleProvider.vue'
import DkQueryError from './DkQueryError.vue'

describe('DkQueryError error context & DkDataTable keyboard / filtered empty UX', () => {
  it('renders backward-compatible localized fallback when :error is omitted', () => {
    const onRetry = vi.fn()
    const wrapper = mount(DkLocaleProvider, {
      props: { locale: 'zh-Hans' },
      slots: {
        default: () => h(DkQueryError, { onRetry }),
      },
    })
    expect(wrapper.text()).toContain('记录加载失败')
    expect(wrapper.text()).toContain('检查连接后重试。')
    wrapper.find('button').trigger('click')
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it('displays localized status title, error message, HTTP status/code badges, and copyable requestId via DkQueryError and DkAsyncBoundary', () => {
    const apiErr = {
      status: 503,
      code: 'storage.primary_offline',
      message: 'Primary relational cluster is draining.',
      requestId: 'req-778899',
    }
    const boundary = mount(DkLocaleProvider, {
      props: { locale: 'en' },
      slots: {
        default: () =>
          h(DkAsyncBoundary, {
            failed: true,
            error: apiErr,
            hasData: false,
          }),
      },
    })
    expect(boundary.text()).toContain('Service error')
    expect(boundary.text()).toContain('Primary relational cluster is draining.')
    expect(boundary.text()).toContain('HTTP 503')
    expect(boundary.text()).toContain('storage.primary_offline')
    expect(boundary.text()).toContain('Request ID: req-778899')

    // Raw JS TypeError text is never dumped over localized human guidance
    const rawJsErr = new TypeError("Cannot read properties of undefined (reading 'items')")
    const jsBoundary = mount(DkLocaleProvider, {
      props: { locale: 'ja' },
      slots: {
        default: () => h(DkQueryError, { error: rawJsErr }),
      },
    })
    expect(jsBoundary.text()).toContain('レコードを読み込めませんでした')
    expect(jsBoundary.text()).not.toContain('Cannot read properties')
  })

  it('supports ArrowDown/ArrowUp row focus navigation and @clear-filters in filtered empty state on DkDataTable', async () => {
    const height = vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(320)
    const table = mount(DkDataTable, {
      attachTo: document.body,
      props: {
        rows: [
          { id: 'row-1', title: 'Alpha' },
          { id: 'row-2', title: 'Beta' },
          { id: 'row-3', title: 'Gamma' },
        ],
        columns: [{ key: 'title', label: 'Title' }],
        rowActionLabel: 'Inspect',
      },
    })

    try {
      await vi.waitFor(() => expect(table.findAll('.dk-table__row')).toHaveLength(3))
      const rows = table.findAll('.dk-table__row')
      ;(rows[0]!.element as HTMLElement).focus()
      expect(document.activeElement).toBe(rows[0]!.element)

      await rows[0]!.trigger('keydown', { key: 'ArrowDown' })
      expect(document.activeElement).toBe(rows[1]!.element)

      await rows[1]!.trigger('keydown', { key: 'ArrowDown' })
      expect(document.activeElement).toBe(rows[2]!.element)

      await rows[2]!.trigger('keydown', { key: 'ArrowUp' })
      expect(document.activeElement).toBe(rows[1]!.element)

      // Filtered empty state renders Clear filters action and emits clear-filters
      await table.setProps({
        rows: [],
        filtered: true,
        pageMeta: { page: 1, pageSize: 20, total: 0, hasMore: false },
      })
      const emptyBtn = table.find('.dk-empty button')
      expect(emptyBtn.exists()).toBe(true)
      expect(emptyBtn.text()).toBe('Clear filters')
      await emptyBtn.trigger('click')
      expect(table.emitted('clear-filters')).toHaveLength(1)
    } finally {
      table.unmount()
      height.mockRestore()
    }
  })
})
