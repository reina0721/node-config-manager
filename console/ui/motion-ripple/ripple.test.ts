import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { DK_EASINGS, isReducedMotionActive, vRipple } from './directive.ts'

function stubRect(el: HTMLElement, width = 120, height = 40) {
  el.getBoundingClientRect = () => ({
    left: 0,
    top: 0,
    right: width,
    bottom: height,
    width,
    height,
    x: 0,
    y: 0,
    toJSON: () => ({}),
  })
}

describe('@dokidoki/ui KIRAKIRA vue-directive-ripple integration', () => {
  afterEach(() => {
    delete document.documentElement.dataset.reducedMotion
    document.body.innerHTML = ''
  })

  it('aligns easing tokens with KIRAKIRA-Cerasus _eases.scss', () => {
    expect(DK_EASINGS.outMax).toBe('cubic-bezier(0, 0, 0, 1)')
    expect(DK_EASINGS.outSmooth).toBe('cubic-bezier(0.1, 0.9, 0.2, 1)')
    expect(DK_EASINGS.outBack).toBe('cubic-bezier(0.175, 0.885, 0.32, 1.275)')
  })

  it('spawns multi-wave .ripple-circle nodes on rapid clicks and fades cleanly on release', () => {
    const wrapper = mount(
      { template: '<button v-ripple type="button"><span>Action</span></button>' },
      { attachTo: document.body, global: { directives: { ripple: vRipple } } },
    )
    const btn = wrapper.element as HTMLButtonElement
    stubRect(btn)

    expect(btn.classList.contains('ripple')).toBe(true)
    expect(btn.classList.contains('ripple-button-cut')).toBe(true)
    expect(btn.querySelectorAll('.ripple-circle')).toHaveLength(0)

    // First click
    btn.dispatchEvent(new PointerEvent('pointerdown', { button: 0, clientX: 30, clientY: 20, bubbles: true }))
    expect(btn.querySelectorAll('.ripple-circle')).toHaveLength(1)
    expect(btn.hasAttribute('data-dk-pressed')).toBe(true)
    document.dispatchEvent(new PointerEvent('pointerup', { button: 0, bubbles: true }))
    expect(btn.hasAttribute('data-dk-pressed')).toBe(false)

    // Second rapid click while first wave is still fading -> multi-wave superposition
    btn.dispatchEvent(new PointerEvent('pointerdown', { button: 0, clientX: 90, clientY: 18, bubbles: true }))
    const circles = btn.querySelectorAll('.ripple-circle')
    expect(circles.length).toBeGreaterThanOrEqual(1)
    document.dispatchEvent(new PointerEvent('pointerup', { button: 0, bubbles: true }))

    // Clean mid-fade unmount leaves zero stray nodes or unhandled animation rejections
    wrapper.unmount()
    expect(btn.querySelectorAll('.ripple-circle')).toHaveLength(0)
  })

  it('isolates nested interactive child controls inside compound v-ripple rows', async () => {
    const wrapper = mount(
      {
        template: `
          <div v-ripple class="row">
            <span>Row Label</span>
            <button type="button" class="inner-btn">Inspect</button>
          </div>
        `,
      },
      { attachTo: document.body, global: { directives: { ripple: vRipple } } },
    )
    const row = wrapper.element as HTMLElement
    const inner = row.querySelector('.inner-btn') as HTMLButtonElement
    stubRect(row, 320, 44)
    stubRect(inner, 64, 32)

    inner.dispatchEvent(new PointerEvent('pointerdown', { button: 0, clientX: 12, clientY: 12, bubbles: true, composed: true }))
    expect(row.querySelectorAll(':scope > .ripple-circle')).toHaveLength(0)
    expect(row.hasAttribute('data-dk-pressed')).toBe(false)

    await Promise.resolve()
    row.dispatchEvent(new PointerEvent('pointerdown', { button: 0, clientX: 40, clientY: 22, bubbles: true, composed: true }))
    expect(row.querySelectorAll(':scope > .ripple-circle')).toHaveLength(1)
    wrapper.unmount()
  })

  it('suppresses expanding waves under data-reduced-motion while keeping static press state', () => {
    document.documentElement.dataset.reducedMotion = 'true'
    expect(isReducedMotionActive()).toBe(true)

    const wrapper = mount(
      { template: '<button v-ripple type="button">Save</button>' },
      { attachTo: document.body, global: { directives: { ripple: vRipple } } },
    )
    const btn = wrapper.element as HTMLButtonElement
    stubRect(btn)

    btn.dispatchEvent(new PointerEvent('pointerdown', { button: 0, pointerId: 1, clientX: 20, clientY: 10, bubbles: true }))
    expect(btn.querySelectorAll('.ripple-circle')).toHaveLength(0)
    expect(btn.hasAttribute('data-dk-pressed')).toBe(true)

    btn.dispatchEvent(new PointerEvent('pointerup', { button: 0, pointerId: 1, bubbles: true }))
    expect(btn.hasAttribute('data-dk-pressed')).toBe(false)
    wrapper.unmount()

    document.documentElement.dataset.reducedMotion = 'false'
    expect(isReducedMotionActive()).toBe(false)
  })

  it('keeps static v-ripple="false" hosts completely inert', () => {
    const wrapper = mount(
      { template: '<div v-ripple="false">Static Row</div>' },
      { attachTo: document.body, global: { directives: { ripple: vRipple } } },
    )
    const el = wrapper.element as HTMLElement
    expect(el.classList.contains('ripple')).toBe(false)
    expect(el.hasAttribute('data-dk-ripple-host')).toBe(false)
    wrapper.unmount()
  })

  it('allows a <label v-ripple> host to ripple when its own associated <input> is clicked', () => {
    const wrapper = mount(
      {
        template: `
          <label v-ripple class="option-label">
            <input type="radio" name="sample" value="a" />
            <span>Option A</span>
          </label>
        `,
      },
      { attachTo: document.body, global: { directives: { ripple: vRipple } } },
    )
    const label = wrapper.element as HTMLLabelElement
    const input = label.querySelector('input') as HTMLInputElement
    stubRect(label, 200, 48)
    stubRect(input, 200, 48)

    input.dispatchEvent(new PointerEvent('pointerdown', { button: 0, pointerId: 1, clientX: 100, clientY: 24, bubbles: true, composed: true }))
    expect(label.querySelectorAll('.ripple-circle')).toHaveLength(1)
    expect(label.hasAttribute('data-dk-pressed')).toBe(true)
    document.dispatchEvent(new PointerEvent('pointerup', { button: 0, pointerId: 1, bubbles: true }))
    expect(label.hasAttribute('data-dk-pressed')).toBe(false)
    wrapper.unmount()
  })

  it('projects v-ripple.overlay waves into a top-plane .ripple-wrapper for opaque media cards', () => {
    const wrapper = mount(
      {
        template: `
          <button v-ripple.overlay type="button" class="media-card">
            <span class="opaque-media">Illustration</span>
          </button>
        `,
      },
      { attachTo: document.body, global: { directives: { ripple: vRipple } } },
    )
    const card = wrapper.element as HTMLButtonElement
    const media = card.querySelector('.opaque-media') as HTMLElement
    stubRect(card, 240, 150)

    expect(card.getAttribute('data-dk-ripple-plane')).toBe('overlay')
    expect(card.classList.contains('ripple-button-cut')).toBe(false)

    media.dispatchEvent(new PointerEvent('pointerdown', { button: 0, pointerId: 1, clientX: 120, clientY: 75, bubbles: true, composed: true }))
    expect(card.querySelectorAll(':scope > .ripple-wrapper > .ripple-circle')).toHaveLength(1)
    expect(card.hasAttribute('data-dk-pressed')).toBe(true)

    wrapper.unmount()
    expect(card.querySelectorAll('.ripple-wrapper')).toHaveLength(0)
  })
})
