import { mount } from '@vue/test-utils'
import { expect, it, vi } from 'vitest'
import DkCheckbox from './DkCheckbox.vue'
import DkDataTable from './DkDataTable.vue'

it('names the page selector and each virtual row selector by its stable key', async () => {
  const height = vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(240)
  const table = mount(DkDataTable, {
    attachTo: document.body,
    global: { stubs: { DkCheckbox: true } },
    props: {
      rows: [{ id: 'case-a' }, { id: 'case-b' }],
      columns: [{ key: 'id', label: 'Case' }],
      selectable: true,
    },
  })
  try {
    await vi.waitFor(() => expect(table.findAllComponents(DkCheckbox)).toHaveLength(3))
    expect(table.findAllComponents(DkCheckbox).map(control => control.props('ariaLabel'))).toEqual([
      'Select all rows on this page', 'Select row case-a', 'Select row case-b',
    ])
  } finally {
    table.unmount()
    height.mockRestore()
  }
})

it('the page selector changes only keys on the current page', async () => {
  const table = mount(DkDataTable, {
    global: { stubs: { DkCheckbox: true } },
    props: {
      rows: [{ id: 'page-2-a' }, { id: 'page-2-b' }], columns: [{ key: 'id', label: 'Record' }],
      selectable: true, selectedKeys: ['page-1-a', 'page-2-b'],
    },
  })
  try {
    const all = table.findComponent(DkCheckbox)
    expect(all.props('indeterminate')).toBe(true)
    all.vm.$emit('update:modelValue', true)
    const keys = table.emitted<[string[]]>('update:selectedKeys')![0]![0]
    expect(new Set(keys)).toEqual(new Set(['page-1-a', 'page-2-a', 'page-2-b']))
    await table.setProps({ selectedKeys: keys })
    expect(all.props('modelValue')).toBe(true)
    all.vm.$emit('update:modelValue', false)
    expect(table.emitted('update:selectedKeys')!.at(-1)).toEqual([['page-1-a']])
  } finally { table.unmount() }
})
