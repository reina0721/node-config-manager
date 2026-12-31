// @vitest-environment happy-dom
import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import DkQrCode from './DkQrCode.vue'

describe('DkQrCode (pure inline SVG via uqr)', () => {
  it('renders a CSP-safe inline SVG with quiet zone and path modules', () => {
    const wrapper = mount(DkQrCode, {
      props: {
        value: 'vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#demo',
        size: 144,
        label: 'Demo QR',
      },
    })

    const container = wrapper.find('.dk-qr')
    expect(container.attributes('role')).toBe('img')
    expect(container.attributes('aria-label')).toBe('Demo QR')

    const svg = wrapper.find('svg.dk-qr__svg')
    expect(svg.exists()).toBe(true)
    expect(svg.attributes('viewBox')).toMatch(/^0 0 \d+ \d+$/)

    const path = svg.find('path')
    expect(path.exists()).toBe(true)
    expect(path.attributes('d')?.length ?? 0).toBeGreaterThan(20)
    expect(wrapper.find('canvas').exists()).toBe(false)
    expect(wrapper.find('img').exists()).toBe(false)
  })

  it('renders a clean empty fallback when value is blank', () => {
    const wrapper = mount(DkQrCode, {
      props: {
        value: '   ',
      },
    })

    expect(wrapper.find('svg').exists()).toBe(false)
    expect(wrapper.find('.dk-qr__empty').exists()).toBe(true)
  })
})
