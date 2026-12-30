import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import DkSparkline from './DkSparkline.vue'

describe('DkSparkline', () => {
  it('renders a smooth primary path, area fill, and accessible label with zero inline styles', () => {
    const wrapper = mount(DkSparkline, {
      props: {
        data: [12, 24, 18, 42, 36],
        ariaLabel: 'CPU utilization trend',
        size: 'compact',
        tone: 'primary',
      },
    })

    const svg = wrapper.find('svg')
    expect(svg.exists()).toBe(true)
    expect(svg.attributes('role')).toBe('img')
    expect(svg.attributes('aria-label')).toBe('CPU utilization trend')
    expect(wrapper.find('.dk-sparkline--compact').exists()).toBe(true)

    const line = wrapper.find('.dk-sparkline__series-primary .dk-sparkline__line')
    expect(line.exists()).toBe(true)
    expect(line.attributes('d')).toContain('M ')
    expect(line.attributes('d')).toContain('C ')
    expect(line.attributes('d')).not.toContain('NaN')

    const area = wrapper.find('.dk-sparkline__series-primary .dk-sparkline__area')
    expect(area.exists()).toBe(true)
    expect(area.attributes('d')).toContain('Z')

    // Strict static CSP safety: no inline style attributes anywhere
    expect(wrapper.html()).not.toContain('style=')
  })

  it('supports dual series (e.g. TX + RX) and dashed mean line in chart mode', () => {
    const wrapper = mount(DkSparkline, {
      props: {
        data: [100, 180, 140, 260],
        secondaryData: [40, 90, 65, 110],
        tone: 'info',
        secondaryTone: 'success',
        size: 'chart',
        showMean: true,
        smooth: false,
      },
    })

    expect(wrapper.find('.dk-sparkline--chart').exists()).toBe(true)
    expect(wrapper.find('.dk-sparkline__series-primary .dk-sparkline__line').attributes('d')).toContain('L ')
    expect(wrapper.find('.dk-sparkline__series-secondary .dk-sparkline__line').exists()).toBe(true)
    expect(wrapper.find('.dk-sparkline__tone--success').exists()).toBe(true)

    const meanLine = wrapper.find('.dk-sparkline__mean')
    expect(meanLine.exists()).toBe(true)
    expect(meanLine.attributes('stroke-dasharray')).toBe('4 4')
  })

  it('handles empty, single-point, and flat series safely without NaN coordinates', () => {
    const empty = mount(DkSparkline, { props: { data: [] } })
    expect(empty.find('.dk-sparkline__series-primary').exists()).toBe(false)

    const single = mount(DkSparkline, { props: { data: [50], showMean: true } })
    expect(single.find('.dk-sparkline__line').attributes('d')).not.toContain('NaN')
    expect(single.find('.dk-sparkline__mean').exists()).toBe(true)

    const flat = mount(DkSparkline, { props: { data: [0, 0, 0, 0] } })
    expect(flat.find('.dk-sparkline__line').attributes('d')).not.toContain('NaN')
  })
})
