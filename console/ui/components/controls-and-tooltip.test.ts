import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { nextTick } from 'vue'
import {
  getInputModality,
  installFocusModalityTracker,
  isFocusRestorationActive,
  restoreOverlayFocus,
} from '../overlays-adapter/focus-modality.ts'
import DkButton from './DkButton.vue'
import DkCheckbox from './DkCheckbox.vue'
import DkField from './DkField.vue'
import DkFilterBar from './DkFilterBar.vue'
import DkFilterChips from './DkFilterChips.vue'
import DkIconButton from './DkIconButton.vue'
import DkOptionCard from './DkOptionCard.vue'
import DkRadio from './DkRadio.vue'
import DkSegmentedControl from './DkSegmentedControl.vue'
import DkSelect from './DkSelect.vue'
import DkSwitch from './DkSwitch.vue'
import DkTabs from './DkTabs.vue'
import DkVerticalTabs from './DkVerticalTabs.vue'

describe('@dokidoki/ui unified Vue & Reka control semantics', () => {
  it('syncs boolean attributes and external/inline labels on DkField', async () => {
    const wrapper = mount(DkField, {
      props: { label: 'Email', modelValue: '', disabled: false, readonly: false, required: true, maxlength: 10 },
    })
    expect(wrapper.find('.dk-field__label').text()).toBe('Email')
    const input = wrapper.find('input').element
    expect(input.hasAttribute('disabled')).toBe(false)
    expect(input.hasAttribute('readonly')).toBe(false)
    expect(input.getAttribute('maxlength')).toBe('10')
    expect(input.hasAttribute('aria-invalid')).toBe(false)
    expect(input.hasAttribute('required')).toBe(true)

    await wrapper.setProps({ disabled: true, readonly: true, error: 'Required' })
    expect(input.hasAttribute('disabled')).toBe(true)
    expect(input.hasAttribute('readonly')).toBe(true)
    expect(input.getAttribute('aria-invalid')).toBe('true')
    expect(wrapper.find('.dk-field__hint').text()).toBe('Required')

    await wrapper.setProps({ disabled: false, readonly: false, error: undefined })
    expect(input.hasAttribute('disabled')).toBe(false)
    expect(input.hasAttribute('readonly')).toBe(false)
    expect(input.hasAttribute('aria-invalid')).toBe(false)

    // Inside DkFilterBar, DkField switches automatically to inline single-row mode without an external top label
    const toolbar = mount(DkFilterBar, {
      props: { showSearch: false },
      slots: { default: '<div id="slot-anchor"></div>' },
    })
    expect(toolbar.find('.dk-filter-bar').exists()).toBe(true)
    const inlineField = mount(DkField, { props: { label: 'Locale', inline: true } })
    expect(inlineField.find('.dk-field__label').exists()).toBe(false)
    expect(inlineField.find('input').attributes('placeholder')).toBe('Locale')
  })

  it('omits disabled attribute on DkButton, DkIconButton and DkFilterChips when enabled', async () => {
    const btn = mount(DkButton, {
      props: { variant: 'filled', disabled: false, loading: false },
      slots: { default: 'Sign In' },
    })
    const btnEl = btn.find('button.dk-btn').element
    expect(btnEl.hasAttribute('disabled')).toBe(false)
    expect(btnEl.classList.contains('ripple')).toBe(true)

    await btn.setProps({ loading: true })
    expect(btnEl.hasAttribute('disabled')).toBe(true)

    await btn.setProps({ loading: false })
    expect(btnEl.hasAttribute('disabled')).toBe(false)

    const iconBtn = mount(DkIconButton, {
      props: { icon: 'x', label: 'Close', disabled: false },
    })
    const iconEl = iconBtn.find('button.dk-icon-btn').element
    expect(iconEl.hasAttribute('disabled')).toBe(false)
    expect(iconEl.classList.contains('ripple')).toBe(true)

    const chips = mount(DkFilterChips, {
      props: { label: 'Status', options: ['open', 'locked'], modelValue: ['open'], disabledOptions: ['locked'] },
    })
    const chipBtns = chips.findAll('button.dk-filter-chip')
    expect(chipBtns[0]!.attributes('aria-pressed')).toBe('true')
    expect(chipBtns[0]!.element.hasAttribute('disabled')).toBe(false)
    expect(chipBtns[1]!.element.hasAttribute('disabled')).toBe(true)
    await chipBtns[0]!.trigger('click')
    expect(chips.emitted('update:modelValue')).toEqual([[[]]])
  })

  it('keeps DkCheckbox, DkSwitch, and DkRadio strictly controlled', async () => {
    const cb = mount(DkCheckbox, {
      props: { modelValue: false, indeterminate: false, disabled: false, label: 'Select row' },
    })
    const cbInput = cb.find('input[type="checkbox"]').element as HTMLInputElement
    expect(cbInput.checked).toBe(false)
    expect(cbInput.indeterminate).toBe(false)
    expect(cbInput.hasAttribute('disabled')).toBe(false)

    await cb.setProps({ indeterminate: true })
    expect(cbInput.indeterminate).toBe(true)
    await cb.setProps({ modelValue: true, indeterminate: false })
    expect(cbInput.checked).toBe(true)

    const sw = mount(DkSwitch, {
      props: { modelValue: false, disabled: false, label: 'Flat surfaces', justify: 'between' },
    })
    const swBtn = sw.find('[role="switch"]')
    expect(swBtn.attributes('aria-checked')).toBe('false')
    expect(swBtn.element.hasAttribute('disabled')).toBe(false)
    await swBtn.trigger('click')
    expect(sw.emitted('update:modelValue')).toEqual([[true]])
    // Controlled state remains false until parent updates modelValue
    expect(swBtn.attributes('aria-checked')).toBe('false')
    await sw.setProps({ modelValue: true })
    expect(swBtn.attributes('aria-checked')).toBe('true')

    const radio = mount(DkRadio, {
      props: { name: 'theme', value: 'dark', modelValue: 'light', label: 'Dark' },
    })
    const radioInput = radio.find('input[type="radio"]').element as HTMLInputElement
    expect(radioInput.checked).toBe(false)
    await radio.setProps({ modelValue: 'dark' })
    expect(radioInput.checked).toBe(true)

    const seg = mount(DkSegmentedControl, {
      props: {
        modelValue: 'all',
        label: 'Category',
        options: [
          { value: 'all', label: 'All' },
          { value: 'domains', label: 'Domains', icon: 'layers' },
        ],
      },
    })
    const segItems = seg.findAll('[role="radio"]')
    expect(segItems).toHaveLength(2)
    expect(segItems[0]!.attributes('aria-checked')).toBe('true')
    expect(segItems[1]!.element.classList.contains('ripple')).toBe(true)
    await segItems[1]!.trigger('click')
    expect(seg.emitted('update:modelValue')).toEqual([['domains']])

    const card = mount(DkOptionCard, {
      props: {
        name: 'mode',
        value: 'light',
        modelValue: 'dark',
        title: 'Light',
        variant: 'media',
      },
      slots: { media: '<span>Preview</span>' },
    })
    const cardBtn = card.find('button[role="radio"]')
    expect(cardBtn.attributes('aria-checked')).toBe('false')
    expect(cardBtn.attributes('data-dk-ripple-plane')).toBe('overlay')
    await cardBtn.trigger('click')
    expect(card.emitted('update:modelValue')).toEqual([['light']])

    const vtabs = mount(DkVerticalTabs, {
      props: {
        modelValue: 'appearance',
        label: 'Settings',
        items: [
          { id: 'appearance', label: 'Appearance', icon: 'palette' },
          { id: 'motion', label: 'Motion', icon: 'sparkles' },
        ],
      },
    })
    const vtabItems = vtabs.findAll('[role="tab"]')
    expect(vtabItems[0]!.attributes('aria-selected')).toBe('true')
    expect(vtabItems[1]!.element.classList.contains('ripple')).toBe(true)
    await vtabItems[1]!.trigger('click')
    expect(vtabs.emitted('update:modelValue')).toEqual([['motion']])
  })

  it('preserves empty-string select options, swatches, and live localized labels', async () => {
    const wrapper = mount(DkSelect, {
      attachTo: document.body,
      props: {
        modelValue: 'a',
        placeholder: 'All',
        label: 'Filter',
        options: [
          { value: 'a', label: 'Apple', swatch: '#f06e8e' },
          { value: 'b', label: 'Banana', disabled: true },
        ],
      },
    })
    expect(wrapper.find('.dk-select__label').text()).toBe('Filter')
    expect(wrapper.find('.dk-select__trigger').classes()).toContain('ripple')
    expect(wrapper.find('.dk-select__value').text()).toBe('Apple')
    expect(wrapper.find('.dk-select__swatch').exists()).toBe(true)

    await wrapper.setProps({ options: [{ value: 'a', label: '苹果' }] })
    expect(wrapper.find('.dk-select__value').text()).toBe('苹果')

    await wrapper.setProps({ modelValue: '' })
    expect(wrapper.find('.dk-select__value').text()).toBe('All')

    await wrapper.setProps({ options: [{ value: '', label: 'Any' }] })
    expect(wrapper.find('.dk-select__value').text()).toBe('Any')
    wrapper.unmount()
  })

  it('maps active tab IDs and emits selection even when current model is absent', async () => {
    const a = { id: 'a', label: 'First' }
    const b = { id: 'b', label: 'Second', badge: 0 }
    const wrapper = mount(DkTabs, { props: { items: [a, b], modelValue: 'b' } })
    const tabs = wrapper.findAll('[role="tab"]')
    expect(tabs[1]!.attributes('aria-selected')).toBe('true')
    expect(tabs[1]!.classes()).toContain('ripple')
    expect(tabs[1]!.text()).toContain('0')

    await wrapper.setProps({ items: [b, a] })
    expect(wrapper.findAll('[role="tab"]')[0]!.attributes('aria-selected')).toBe('true')
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()

    await wrapper.setProps({ modelValue: 'removed' })
    await wrapper.findAll('[role="tab"]')[0]!.trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([['b']])
  })

  it('tracks pointer vs keyboard modality and suppresses ghost focus rings & tooltips on overlay focus restore', async () => {
    installFocusModalityTracker(document)
    const wrapper = mount(DkIconButton, {
      attachTo: document.body,
      props: { icon: 'sliders', label: 'Appearance' },
    })
    const btn = wrapper.find('button.dk-icon-btn').element as HTMLButtonElement

    // Simulate pointer modality (mouse click closing a dialog)
    document.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
    expect(getInputModality(document)).toBe('pointer')

    restoreOverlayFocus(btn)
    await nextTick()

    expect(document.activeElement).toBe(btn)
    expect(btn.hasAttribute('data-dk-pointer-restored')).toBe(true)
    expect(isFocusRestorationActive(btn)).toBe(true)
    // Tooltip must NOT open on overlay focus restoration
    expect(document.body.querySelector('.dk-tooltip')).toBeNull()

    // Pressing screenshot / modifier keys or typing inside a search input does NOT flip a pointer-focused button into keyboard ring mode
    document.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
    btn.focus()
    expect(btn.hasAttribute('data-dk-pointer-focus')).toBe(true)
    expect(document.documentElement.dataset.inputModality).toBe('pointer')
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Shift', bubbles: true }))
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'PrintScreen', bubbles: true }))
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 's', ctrlKey: true, shiftKey: true, bubbles: true }))
    expect(document.documentElement.dataset.inputModality).toBe('pointer')
    expect(btn.hasAttribute('data-dk-pointer-focus')).toBe(true)

    // Pressing Tab switches back to keyboard modality and clears pointer focus suppression
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true }))
    expect(getInputModality(document)).toBe('keyboard')
    expect(document.documentElement.dataset.inputModality).toBe('keyboard')
    expect(btn.hasAttribute('data-dk-pointer-restored')).toBe(false)
    expect(btn.hasAttribute('data-dk-pointer-focus')).toBe(false)

    wrapper.unmount()
  })
})
