import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import DkTrafficPill, { formatBytesCompact } from './DkTrafficPill.vue'

describe('formatBytesCompact', () => {
  it('formats zero, negative, and non-finite inputs as 0 B', () => {
    expect(formatBytesCompact(0)).toBe('0 B')
    expect(formatBytesCompact(-1024)).toBe('0 B')
    expect(formatBytesCompact(Number.NaN)).toBe('0 B')
    expect(formatBytesCompact(Number.POSITIVE_INFINITY)).toBe('0 B')
  })

  it('formats bytes, KB, MB, GB, and TB compactly across scales', () => {
    expect(formatBytesCompact(512)).toBe('512 B')
    expect(formatBytesCompact(1.2 * 1024)).toBe('1.2 KB')
    expect(formatBytesCompact(45.8 * 1024 ** 2)).toBe('45.8 MB')
    expect(formatBytesCompact(12.4 * 1024 ** 3)).toBe('12.4 GB')
    expect(formatBytesCompact(1.05 * 1024 ** 4)).toBe('1.05 TB')
    expect(formatBytesCompact(512 * 1024)).toBe('512 KB')
  })

  it('promotes boundary values cleanly instead of rendering 1024 of the lower unit', () => {
    expect(formatBytesCompact(1023.96 * 1024)).toBe('1.0 MB')
  })
})

describe('DkTrafficPill', () => {
  it('renders upload/download hierarchy with tabular numbers and zero inline styles', () => {
    const wrapper = mount(DkTrafficPill, {
      props: {
        upBytes: 1.2 * 1024,
        downBytes: 45.8 * 1024 ** 2,
      },
    })

    expect(wrapper.find('.dk-traffic-pill__metric--up').text()).toBe('↑1.2 KB')
    expect(wrapper.find('.dk-traffic-pill__metric--down').text()).toBe('↓45.8 MB')
    expect(wrapper.findAll('.dk-tabular').length).toBeGreaterThanOrEqual(2)
    expect(wrapper.find('.dk-traffic-pill__dot').exists()).toBe(false)
    expect(wrapper.find('.dk-traffic-pill__bar').exists()).toBe(false)
    expect(wrapper.html()).not.toContain('style=')
  })

  it('renders online/offline dot and compact styling when requested', () => {
    const onlineWrapper = mount(DkTrafficPill, {
      props: {
        upBytes: 0,
        downBytes: 0,
        online: true,
        compact: true,
      },
    })
    expect(onlineWrapper.classes()).toContain('dk-traffic-pill--compact')
    expect(onlineWrapper.find('.dk-traffic-pill__dot--online').exists()).toBe(true)

    const offlineWrapper = mount(DkTrafficPill, {
      props: {
        upBytes: 0,
        downBytes: 0,
        online: false,
      },
    })
    expect(offlineWrapper.find('.dk-traffic-pill__dot--offline').exists()).toBe(true)
  })

  it('renders CSP-safe SVG quota progress bar with primary, warning, and danger tones', () => {
    const gb = 1024 ** 3

    const normal = mount(DkTrafficPill, {
      props: {
        upBytes: 2 * gb,
        downBytes: 3 * gb,
        quotaBytes: 10 * gb,
      },
    })
    expect(normal.classes()).toContain('dk-traffic-pill--primary')
    expect(normal.find('[role="progressbar"]').attributes('aria-valuenow')).toBe('50')
    expect(normal.find('.dk-traffic-pill__bar-fill').attributes('width')).toBe('50')
    expect(normal.html()).not.toContain('style=')

    const warning = mount(DkTrafficPill, {
      props: {
        upBytes: 4 * gb,
        downBytes: 4.5 * gb,
        quotaBytes: 10 * gb,
      },
    })
    expect(warning.classes()).toContain('dk-traffic-pill--warning')
    expect(warning.find('[role="progressbar"]').attributes('aria-valuenow')).toBe('85')

    const danger = mount(DkTrafficPill, {
      props: {
        upBytes: 6 * gb,
        downBytes: 6 * gb,
        quotaBytes: 10 * gb,
      },
    })
    expect(danger.classes()).toContain('dk-traffic-pill--danger')
    expect(danger.find('[role="progressbar"]').attributes('aria-valuenow')).toBe('100')
    expect(danger.find('.dk-traffic-pill__bar-fill').attributes('width')).toBe('100')
    expect(danger.html()).not.toContain('style=')
  })
})
