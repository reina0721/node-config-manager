import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import DkButton from './DkButton.vue'
import DkDataTable from './DkDataTable.vue'
import DkDrawer from './DkDrawer.vue'
import DkToastHost from './DkToastHost.vue'
import { dismissToast, pushToast, useToast } from './toast.ts'

describe('Wave 5A KIRAKIRA UI & interaction polish', () => {
  it('preserves icon-less DkButton inline label layout while overlaying DkSpinner on loading', async () => {
    const iconLess = mount(DkButton, {
      props: { variant: 'filled', loading: false },
      slots: { default: 'Save Changes' },
    })
    expect(iconLess.find('.dk-btn__label').exists()).toBe(true)
    expect(iconLess.find('.dk-btn__label--hidden').exists()).toBe(false)
    expect(iconLess.find('.dk-btn__spinner-overlay').exists()).toBe(false)

    await iconLess.setProps({ loading: true })
    expect(iconLess.find('.dk-btn__label').exists()).toBe(true)
    expect(iconLess.find('.dk-btn__label').text()).toBe('Save Changes')
    expect(iconLess.find('.dk-btn__label--hidden').exists()).toBe(true)
    expect(iconLess.find('.dk-btn__spinner-overlay').exists()).toBe(true)

    const withIcon = mount(DkButton, {
      props: { variant: 'filled', icon: 'check', loading: true },
      slots: { default: 'Save' },
    })
    expect(withIcon.find('.dk-btn__spinner-overlay').exists()).toBe(false)
    expect(withIcon.find('.dk-spinner').exists()).toBe(true)
  })

  it('captures opener focus, locks body scroll via single-source modal lock without poisoning initialOverflow, and restores focus when DkDrawer closes', async () => {
    const opener = document.createElement('button')
    opener.textContent = 'Inspect Record'
    document.body.appendChild(opener)
    opener.focus()
    expect(document.activeElement).toBe(opener)
    expect(document.body.style.overflow).toBe('')

    const drawer = mount(DkDrawer, {
      attachTo: document.body,
      props: { open: true, title: 'Audit Record' },
      slots: { default: '<p>Payload</p>' },
    })
    await nextTick()
    await nextTick()
    expect(document.body.style.overflow).toBe('hidden')

    await drawer.setProps({ open: false })
    await nextTick()
    await nextTick()
    // Single-source lock guarantees initialOverflow was never poisoned with 'hidden'
    expect(document.body.style.overflow).toBe('')

    // Re-opening and closing a second time also leaves zero lingering scroll or pointer locks
    await drawer.setProps({ open: true })
    await nextTick()
    await nextTick()
    expect(document.body.style.overflow).toBe('hidden')

    await drawer.setProps({ open: false })
    await nextTick()
    await nextTick()
    expect(document.body.style.overflow).toBe('')
    expect(document.body.style.pointerEvents).not.toBe('none')

    drawer.unmount()
    await nextTick()
    expect(document.activeElement).toBe(opener)
    opener.remove()
  })

  it('attaches lightweight DkToastHost listeners lazily only while toasts exist without body MutationObserver', async () => {
    const toast = useToast()
    while (toast.items.length > 0) {
      dismissToast(toast.items[0]!.id)
    }

    const observeSpy = vi.spyOn(MutationObserver.prototype, 'observe')
    const addListenerSpy = vi.spyOn(document, 'addEventListener')
    const removeListenerSpy = vi.spyOn(document, 'removeEventListener')

    try {
      const host = mount(DkToastHost, { attachTo: document.body })
      await nextTick()

      // Zero active toasts on mount -> zero listeners or body MutationObserver attached
      expect(observeSpy).not.toHaveBeenCalledWith(document.body, expect.anything())
      expect(addListenerSpy).not.toHaveBeenCalledWith('focusin', expect.any(Function))

      const id = pushToast({ tone: 'success', title: 'Saved' })
      await nextTick()
      // Never attaches an expensive subtree/childList MutationObserver on document.body
      expect(observeSpy).not.toHaveBeenCalledWith(document.body, expect.anything())
      expect(addListenerSpy).toHaveBeenCalledWith('focusin', expect.any(Function))

      dismissToast(id)
      await nextTick()
      expect(removeListenerSpy).toHaveBeenCalledWith('focusin', expect.any(Function))

      host.unmount()
    } finally {
      observeSpy.mockRestore()
      addListenerSpy.mockRestore()
      removeListenerSpy.mockRestore()
    }
  })

  it('accepts readonly rows and columns on DkDataTable without shallow cloning', () => {
    const rows = Object.freeze([{ id: '1', name: 'Cerasus' }] as const)
    const columns = Object.freeze([{ key: 'name', label: 'Name' }] as const)
    const table = mount(DkDataTable, {
      props: { rows, columns },
    })
    expect(table.find('.dk-table__header').text()).toContain('Name')
  })
})
