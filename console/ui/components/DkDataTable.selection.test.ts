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

it('scopes selection and row checkboxes with rowSelectable', async () => {
  const height = vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(240)
  const table = mount(DkDataTable, {
    attachTo: document.body,
    global: { stubs: { DkCheckbox: true } },
    props: {
      rows: [
        { id: 'ib:1', rowType: 'inbound' },
        { id: 'host:1:a', rowType: 'host' },
        { id: 'ib:2', rowType: 'inbound' },
      ],
      columns: [{ key: 'id', label: 'ID' }],
      selectable: true,
      rowSelectable: (row: Record<string, unknown>) => row.rowType === 'inbound',
      selectedKeys: ['ib:1'],
    },
  })
  try {
    await vi.waitFor(() => expect(table.findAllComponents(DkCheckbox)).toHaveLength(3))
    const checkboxes = table.findAllComponents(DkCheckbox)
    expect(checkboxes.map(control => control.props('ariaLabel'))).toEqual([
      'Select all rows on this page', 'Select row ib:1', 'Select row ib:2',
    ])
    const all = checkboxes[0]!
    expect(all.props('indeterminate')).toBe(true)
    all.vm.$emit('update:modelValue', true)
    const selected = table.emitted<[string[]]>('update:selectedKeys')![0]![0]
    expect(selected).toEqual(['ib:1', 'ib:2'])
    await table.setProps({ selectedKeys: selected })
    expect(all.props('modelValue')).toBe(true)
    expect(all.props('indeterminate')).toBe(false)
  } finally {
    table.unmount()
    height.mockRestore()
  }
})

it('applies sticky-right classes to actions columns by default and respects explicit sticky overrides', async () => {
  const height = vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(240)
  const table = mount(DkDataTable, {
    attachTo: document.body,
    props: {
      rows: [{ id: 'row-1', name: 'Alpha' }],
      columns: [
        { key: 'name', label: 'Name', sticky: 'left' },
        { key: 'actions', label: 'Actions', width: '120px', align: 'right' },
      ],
    },
  })
  try {
    await vi.waitFor(() => expect(table.findAll('.dk-table__row')).toHaveLength(1))
    const headers = table.findAll('.dk-table__th')
    expect(headers[0]?.classes()).toContain('dk-table__th--sticky-left')
    expect(headers[1]?.classes()).toContain('dk-table__th--sticky-right')
    const cells = table.findAll('.dk-table__row .dk-table__td')
    expect(cells[0]?.classes()).toContain('dk-table__td--sticky-left')
    expect(cells[1]?.classes()).toContain('dk-table__td--sticky-right')

    await table.setProps({
      columns: [
        { key: 'name', label: 'Name' },
        { key: 'actions', label: 'Actions', width: '120px', align: 'right', sticky: 'none' },
      ],
    })
    const updatedHeaders = table.findAll('.dk-table__th')
    expect(updatedHeaders[1]?.classes()).not.toContain('dk-table__th--sticky-right')
    const updatedCells = table.findAll('.dk-table__row .dk-table__td')
    expect(updatedCells[1]?.classes()).not.toContain('dk-table__td--sticky-right')
  } finally {
    table.unmount()
    height.mockRestore()
  }
})
