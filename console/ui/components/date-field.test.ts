import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import DkField from './DkField.vue'
import { formatDateValue, readDateValue } from './date-field.ts'

describe('date field contract', () => {
  it('round-trips a local wall clock including the spring-forward gap and optional seconds', () => {
    for (const raw of ['2026-03-08T02:30', '2026-11-01T01:30', '2028-02-29T23:59:18']) {
      expect(formatDateValue(readDateValue(raw, 'datetime-local'), 'datetime-local')).toBe(raw)
    }
    expect(formatDateValue(readDateValue('', 'date'), 'date')).toBe('')
    expect(readDateValue('not-a-date', 'date')).toBeUndefined()
    expect(readDateValue('2026-01-01', 'datetime-local')).toBeUndefined()
    expect(readDateValue('2026-01-00T12:34', 'datetime-local')).toBeUndefined()
    expect(formatDateValue(readDateValue('2026-01-01 12:34', 'datetime-local'), 'datetime-local')).toBe('2026-01-01T12:34')
  })

  it('keeps native form values, required/readonly/disabled semantics, focus and hint associations', async () => {
    const form = document.createElement('form')
    document.body.append(form)
    const wrapper = mount(DkField, {
      attachTo: form,
      props: {
        id: 'expiry', name: 'expires', label: 'Expires', type: 'datetime-local',
        supportingText: 'Local time', modelValue: '', required: true,
      },
    })
    try {
      const input = wrapper.get('input').element as HTMLInputElement
      expect(input.required).toBe(true)
      expect(input.validity.valueMissing).toBe(true)
      expect(wrapper.get('label').attributes('for')).toBe(input.id)
      expect(wrapper.get('[role=group]').attributes('aria-describedby')).toBe('expiry-hint')
      await wrapper.setProps({ readonly: true })
      expect(input.readOnly).toBe(true)
      expect(wrapper.get('button').element.disabled).toBe(true)
      expect(input.willValidate).toBe(false)
      await wrapper.setProps({ readonly: false, modelValue: '2026-02-28T07:12', error: 'Unavailable' })
      expect(wrapper.get('[role=group]').attributes('aria-invalid')).toBe('true')
      expect(new FormData(form).get('expires')).toBe('2026-02-28T07:12')
      await wrapper.vm.focus()
      expect(document.activeElement?.getAttribute('role')).toBe('spinbutton')
      await wrapper.setProps({ disabled: true })
      expect(input.disabled).toBe(true)
      expect(wrapper.get('button').element.disabled).toBe(true)
      expect(new FormData(form).has('expires')).toBe(false)
    } finally {
      wrapper.unmount()
      form.remove()
    }
  })
})
