import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import DkField from './DkField.vue'

function pressEnter(listener?: () => void, composing = false, type: 'text' | 'textarea' = 'text') {
  const field = mount(DkField, { props: { type }, attrs: listener ? { onEnter: listener } : {} })
  const input = field.get(type === 'textarea' ? 'textarea' : 'input').element
  const key = new KeyboardEvent('keydown', {
    key: 'Enter',
    cancelable: true,
    bubbles: true,
    composed: true,
    isComposing: composing,
  })
  input.dispatchEvent(key)
  field.unmount()
  return key.defaultPrevented
}

describe('field Enter and implicit activation', () => {
  it('consumes the native default when Enter invokes a supplied action', () => {
    const action = vi.fn()
    expect(pressEnter(action)).toBe(true)
    expect(action).toHaveBeenCalledTimes(1)
  })
  it('preserves the native submit default without a listener and the IME and textarea defaults', () => {
    expect(pressEnter()).toBe(false)
    const action = vi.fn()
    expect(pressEnter(action, true)).toBe(false)
    expect(pressEnter(action, false, 'textarea')).toBe(false)
    expect(action).not.toHaveBeenCalled()
  })

  it('guards Safari/WebKit CJK post-compositionend trailing Enter (< 24ms) and keyCode 229', () => {
    let now = 1_000
    const nowSpy = vi.spyOn(performance, 'now').mockImplementation(() => now)
    const action = vi.fn()
    const field = mount(DkField, { props: { type: 'text' }, attrs: { onEnter: action } })
    const input = field.get('input').element

    try {
      // 1. keyCode 229 IME keydown is ignored
      const ime229 = new KeyboardEvent('keydown', {
        key: 'Enter',
        keyCode: 229,
        cancelable: true,
        bubbles: true,
        composed: true,
      })
      input.dispatchEvent(ime229)
      expect(action).not.toHaveBeenCalled()

      // 2. Safari dispatches compositionend, then trailing Enter 6ms later with isComposing = false
      input.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true }))
      input.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true }))
      now = 1_006
      const safariConfirmEnter = new KeyboardEvent('keydown', {
        key: 'Enter',
        cancelable: true,
        bubbles: true,
        composed: true,
        isComposing: false,
      })
      input.dispatchEvent(safariConfirmEnter)
      expect(action).not.toHaveBeenCalled()
      expect(safariConfirmEnter.defaultPrevented).toBe(true)

      // 3. After >= 24ms, real Enter submits normally
      now = 1_035
      const realEnter = new KeyboardEvent('keydown', {
        key: 'Enter',
        cancelable: true,
        bubbles: true,
        composed: true,
        isComposing: false,
      })
      input.dispatchEvent(realEnter)
      expect(action).toHaveBeenCalledTimes(1)
      expect(realEnter.defaultPrevented).toBe(true)
    } finally {
      field.unmount()
      nowSpy.mockRestore()
    }
  })
})
