import { h, ref } from 'vue'
import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import DkAvatar from '../components/DkAvatar.vue'
import DkBreadcrumbs from '../components/DkBreadcrumbs.vue'
import DkButton from '../components/DkButton.vue'
import DkConfirmDangerDialog from '../components/DkConfirmDangerDialog.vue'
import DkDataTable from '../components/DkDataTable.vue'
import DkDialog from '../components/DkDialog.vue'
import DkDrawer from '../components/DkDrawer.vue'
import DkLocaleProvider from '../components/DkLocaleProvider.vue'
import DkMeter from '../components/DkMeter.vue'
import DkOptionCard from '../components/DkOptionCard.vue'
import DkPagination from '../components/DkPagination.vue'
import DkSegmentedControl from '../components/DkSegmentedControl.vue'
import DkSimpleTable from '../components/DkSimpleTable.vue'
import DkStatCard from '../components/DkStatCard.vue'
import DkStepper from '../components/DkStepper.vue'
import DkAsyncBoundary from '../feedback/DkAsyncBoundary.vue'
import DkBanner from '../feedback/DkBanner.vue'
import DkLinearProgress from '../feedback/DkLinearProgress.vue'
import DkSkeleton from '../feedback/DkSkeleton.vue'
import DkGrid from '../layout/DkGrid.vue'
import DkNavItem from '../layout/DkNavItem.vue'
import DkQueueItem from '../layout/DkQueueItem.vue'
import DkSection from '../layout/DkSection.vue'
import DkStack from '../layout/DkStack.vue'
import DkVerticalTabs from '../components/DkVerticalTabs.vue'
import DkSkeletonChart from '../skeleton/DkSkeletonChart.vue'
import DkSkeletonForm from '../skeleton/DkSkeletonForm.vue'
import DkSkeletonGroup from '../skeleton/DkSkeletonGroup.vue'
import DkSkeletonKeyValue from '../skeleton/DkSkeletonKeyValue.vue'
import DkSkeletonSplitView from '../skeleton/DkSkeletonSplitView.vue'
import DkSkeletonStatGrid from '../skeleton/DkSkeletonStatGrid.vue'
import DkSkeletonTable from '../skeleton/DkSkeletonTable.vue'
import DkCellMeta from '../typography/DkCellMeta.vue'
import DkCodeBlock from '../typography/DkCodeBlock.vue'
import DkCopyable from '../typography/DkCopyable.vue'
import DkKbd from '../typography/DkKbd.vue'
import DkKeyValue from '../typography/DkKeyValue.vue'
import DkText from '../typography/DkText.vue'
import DkRefreshVeil from './DkRefreshVeil.vue'
import DkRouteProgress from './DkRouteProgress.vue'
import DkStageTransition from './DkStageTransition.vue'

describe('7-Layer Design System typography, layout, motion, and async feedback primitives', () => {
  it('computes directional stage transitions from ordered keys while keeping initial mount still', async () => {
    const order = ['overview', 'retention', 'revenue'] as const
    const wrapper = mount(DkStageTransition, {
      props: { stageKey: 'overview', order },
      slots: { default: '<p>Stage body</p>' },
    })
    expect(wrapper.find('.dk-stage').attributes('data-dk-stage-dir')).toBe('initial')

    await wrapper.setProps({ stageKey: 'revenue' })
    expect(wrapper.find('.dk-stage').attributes('data-dk-stage-dir')).toBe('forward')

    await wrapper.setProps({ stageKey: 'retention' })
    expect(wrapper.find('.dk-stage').attributes('data-dk-stage-dir')).toBe('backward')

    await wrapper.setProps({ stageKey: 'unlisted' })
    expect(wrapper.find('.dk-stage').attributes('data-dk-stage-dir')).toBe('neutral')

    // pageTransitionStyle === 'none' disables CSS transition so mode="out-in" never stalls on 0ms transitionend
    const instantWrapper = mount(DkLocaleProvider, {
      props: { locale: 'en', pageTransitionStyle: 'none' },
      slots: {
        default: () =>
          h(
            DkStageTransition,
            { stageKey: 'overview', order },
            { default: () => h('p', 'Instant body') },
          ),
      },
    })
    const stageComp = instantWrapper.findComponent(DkStageTransition)
    expect(stageComp.find('.dk-stage').exists()).toBe(true)
    expect(stageComp.text()).toContain('Instant body')
  })

  it('suppresses route progress bar flashes for sub-threshold navigations and sweeps on slow routes', async () => {
    vi.useFakeTimers()
    try {
      document.documentElement.dataset.reducedMotion = 'false'
      const wrapper = mount(DkRouteProgress, { props: { active: false, delayMs: 90 } })
      expect(wrapper.find('.dk-route-progress').exists()).toBe(false)

      await wrapper.setProps({ active: true })
      vi.advanceTimersByTime(40)
      expect(wrapper.find('.dk-route-progress').exists()).toBe(false)
      await wrapper.setProps({ active: false })
      vi.advanceTimersByTime(200)
      expect(wrapper.find('.dk-route-progress').exists()).toBe(false)

      await wrapper.setProps({ active: true })
      vi.advanceTimersByTime(100)
      await wrapper.vm.$nextTick()
      expect(wrapper.find('.dk-route-progress').attributes('data-phase')).toBe('running')

      await wrapper.setProps({ active: false })
      expect(wrapper.find('.dk-route-progress').attributes('data-phase')).toBe('completing')
      vi.advanceTimersByTime(200)
      await wrapper.vm.$nextTick()
      expect(wrapper.find('.dk-route-progress').exists()).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })

  it('holds DkLinearProgress for minDwellMs and completes with smooth fade-out even on 15ms fast refreshes', async () => {
    vi.useFakeTimers()
    try {
      document.documentElement.dataset.reducedMotion = 'false'
      const wrapper = mount(DkLinearProgress, {
        props: { active: false, minDwellMs: 220, completeMs: 170 },
      })
      expect(wrapper.find('.dk-linear-progress').exists()).toBe(false)

      await wrapper.setProps({ active: true })
      expect(wrapper.find('.dk-linear-progress').attributes('data-phase')).toBe('running')

      // Request resolves after only 15ms: progress does NOT vanish abruptly on frame 1
      vi.advanceTimersByTime(15)
      await wrapper.setProps({ active: false })
      expect(wrapper.find('.dk-linear-progress').exists()).toBe(true)
      expect(wrapper.find('.dk-linear-progress').attributes('data-phase')).toBe('running')

      // Reaches minDwellMs -> enters completing sweep
      vi.advanceTimersByTime(210)
      await wrapper.vm.$nextTick()
      expect(wrapper.find('.dk-linear-progress').attributes('data-phase')).toBe('completing')

      // Completes fade-out -> unmounts cleanly
      vi.advanceTimersByTime(180)
      await wrapper.vm.$nextTick()
      expect(wrapper.find('.dk-linear-progress').exists()).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })

  it('never pops fake skeletons when refreshing an already-resolved empty table (total: 0)', async () => {
    vi.useFakeTimers()
    try {
      document.documentElement.dataset.reducedMotion = 'false'
      const columns = [
        { key: 'uid', label: 'UID', width: '96px' },
        { key: 'username', label: 'User' },
        { key: 'status', label: 'Status', align: 'right' as const },
      ]
      const wrapper = mount(DkDataTable, {
        props: {
          rows: [],
          columns,
          loading: true,
          stale: false,
          selectable: true,
          rowActionLabel: 'Inspect',
          emptyTitle: 'No wiki entries',
        },
      })

      // 1. True cold boot (never resolved yet): 6 column-aligned skeleton rows
      expect(wrapper.findAll('.dk-table__skeleton-row')).toHaveLength(6)
      expect(wrapper.findAll('.dk-table__skeleton-row')[0]!.findAll('.dk-table__td')).toHaveLength(5)
      expect(wrapper.find('.dk-linear-progress').exists()).toBe(false)

      // 2. Cold boot resolves to 0 records (total: 0) -> EmptyState shown
      await wrapper.setProps({
        rows: [],
        loading: false,
        pageMeta: { page: 1, pageSize: 20, total: 0, hasMore: false },
      })
      expect(wrapper.findAll('.dk-table__skeleton-row')).toHaveLength(0)
      expect(wrapper.text()).toContain('No wiki entries')

      // 3. Operator clicks Refresh on empty table -> EmptyState stays stable, ZERO skeletons pop over total: 0!
      await wrapper.setProps({ loading: true })
      expect(wrapper.findAll('.dk-table__skeleton-row')).toHaveLength(0)
      expect(wrapper.find('.dk-table__header').exists()).toBe(false)
      expect(wrapper.text()).toContain('No wiki entries')
      expect(wrapper.find('.dk-linear-progress').exists()).toBe(true)

      // 4. Warm page transition with retained rows: linear progress in sticky header + inert stale rowgroup
      await wrapper.setProps({
        rows: [{ id: '1', uid: 1, username: 'alice', status: 'ok' }],
        loading: true,
        stale: true,
        pageMeta: { page: 1, pageSize: 20, total: 1, hasMore: false },
      })
      expect(wrapper.find('.dk-table__skeleton-row').exists()).toBe(false)
      expect(wrapper.find('.dk-table__header .dk-linear-progress').exists()).toBe(true)
      const body = wrapper.find('.dk-table__body')
      expect(body.classes()).toContain('dk-table__body--stale')
      expect(body.attributes('inert')).toBeDefined()

      // 5. Settled state: rowgroup unlocks immediately and progress sweeps out cleanly
      await wrapper.setProps({ loading: false, stale: false })
      expect(wrapper.find('.dk-table__body').classes()).not.toContain('dk-table__body--stale')
      expect(wrapper.find('.dk-table__body').attributes('inert')).toBeUndefined()
      vi.advanceTimersByTime(420)
      await wrapper.vm.$nextTick()
      expect(wrapper.find('.dk-linear-progress').exists()).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })

  it('orchestrates DkAsyncBoundary across cold skeleton, empty warm refresh, and ready content', async () => {
    const wrapper = mount(DkAsyncBoundary, {
      props: {
        loading: true,
        empty: true,
        hasData: false,
        resolved: false,
        emptyTitle: 'Nothing queued',
      },
      slots: { default: '<p class="ready-payload">42 items</p>' },
    })
    expect(wrapper.find('.dk-skeleton-queue').exists()).toBe(true)

    await wrapper.setProps({ loading: false, resolved: true })
    expect(wrapper.find('.dk-skeleton-queue').exists()).toBe(false)
    expect(wrapper.text()).toContain('Nothing queued')

    // Warm refresh on resolved empty boundary keeps EmptyState instead of flashing skeleton
    await wrapper.setProps({ loading: true })
    expect(wrapper.find('.dk-skeleton-queue').exists()).toBe(false)
    expect(wrapper.text()).toContain('Nothing queued')

    await wrapper.setProps({ loading: false, empty: false, hasData: true })
    expect(wrapper.find('.ready-payload').text()).toBe('42 items')
  })

  it('renders L2 typography, L3 layout, L5 banner, and L6 optical button/avatar primitives cleanly', () => {
    expect(mount(DkSkeleton, { props: { variant: 'queue' } }).attributes('aria-hidden')).toBe('true')
    expect(mount(DkText, { props: { variant: 'card-title', tabular: true }, slots: { default: 'Title' } }).text()).toBe('Title')
    expect(mount(DkCellMeta, { props: { primary: 'Entry A', secondary: 'wiki-a', monoSecondary: true } }).text()).toContain('wiki-a')
    expect(mount(DkKeyValue, { props: { items: [{ key: 'rev', label: 'Revision', value: 'r12', mono: true }] } }).text()).toContain('r12')
    expect(mount(DkCodeBlock, { props: { code: 'diff --git' } }).text()).toContain('diff --git')
    expect(mount(DkKbd, { slots: { default: 'Ctrl K' } }).text()).toBe('Ctrl K')
    expect(mount(DkStack, { props: { gap: 'md' }, slots: { default: '<span>A</span>' } }).classes()).toContain('dk-stack--gap-md')
    expect(mount(DkGrid, { props: { cols: 2 }, slots: { default: '<span>1</span>' } }).classes()).toContain('dk-grid--cols-2')
    expect(mount(DkSection, { props: { title: 'Governance', busy: true } }).classes()).toContain('dk-section--veiled')
    expect(mount(DkSection, { props: { title: 'Governance', busy: true } }).find('.dk-linear-progress').exists()).toBe(false)
    expect(mount(DkSection, { props: { title: 'Governance', busy: true, showProgress: true } }).find('.dk-linear-progress').exists()).toBe(true)
    expect(mount(DkStatCard, { props: { label: 'DAU', value: 42, refreshing: true } }).find('.dk-linear-progress').exists()).toBe(false)
    expect(mount(DkBanner, { props: { tone: 'warning', title: 'Stale base' } }).text()).toContain('Stale base')
    expect(mount(DkAvatar, { props: { name: 'Sakura' } }).text()).toBe('S')
    expect(mount(DkCopyable, { props: { value: 'uid:1001' } }).text()).toContain('uid:1001')
    expect(mount(DkNavItem, { props: { href: '/overview', label: 'Overview', icon: 'layout-dashboard', current: true } }).find('a').classes()).toContain('ripple')
    expect(mount(DkVerticalTabs, { props: { modelValue: 'appearance', items: [{ id: 'appearance', label: 'Appearance' }] } }).find('[role="tab"]').classes()).toContain('ripple')
    expect(mount(DkQueueItem, { props: { title: 'Case #12', active: true } }).classes()).toContain('dk-queue-item--active')
    expect(mount(DkSegmentedControl, { props: { modelValue: 'veil', options: [{ value: 'veil', label: 'Soft veil' }] } }).text()).toContain('Soft veil')
    expect(mount(DkOptionCard, { props: { name: 'mode', value: 'veil', modelValue: 'veil', title: 'Soft veil' } }).classes()).toContain('dk-option-card--checked')
    expect(mount(DkStepper, { props: { currentStep: 0, steps: [{ key: 'db', label: 'Database' }] } }).text()).toContain('Database')
    expect(mount(DkBreadcrumbs, { props: { items: [{ label: 'System', to: '/' }, { label: 'Audit' }] } }).text()).toContain('Audit')
    expect(mount(DkPagination, { props: { page: 2, hasMore: true } }).text()).toContain('#2')
    expect(mount(DkSimpleTable, { props: { label: 'Matrix' }, slots: { default: '<tbody><tr><td>Cell</td></tr></tbody>' } }).text()).toContain('Cell')
    expect(mount(DkMeter, { props: { value: 40, max: 100, label: 'Articles' } }).text()).toContain('Articles')
    expect(mount(DkRefreshVeil, { props: { active: true }, slots: { default: '<span>Body</span>' } }).classes()).toContain('dk-refresh-veil--active')

    // Composable DIY skeleton blueprints
    expect(mount(DkSkeletonGroup, { props: { label: 'Loading report…' }, slots: { default: () => [h(DkSkeletonStatGrid, { count: 4 }), h(DkSkeletonChart), h(DkSkeletonTable, { columns: 4, rows: 3 })] } }).text()).toContain('Loading report…')
    expect(mount(DkSkeletonForm, { props: { fields: 3, columns: 2 } }).findAll('.dk-skeleton-form__field')).toHaveLength(3)
    expect(mount(DkSkeletonKeyValue, { props: { items: 4 } }).findAll('.dk-skeleton-kv__item')).toHaveLength(4)
    expect(mount(DkSkeletonSplitView, { props: { queueRows: 3, withMedia: true } }).findAll('.dk-skeleton-split__item')).toHaveLength(3)

    // Optical icon size parity: sm button keeps 14px in both normal and loading states
    const normalBtn = mount(DkButton, { props: { size: 'sm', icon: 'check', loading: false }, slots: { default: 'Save' } })
    const loadingBtn = mount(DkButton, { props: { size: 'sm', icon: 'check', loading: true }, slots: { default: 'Save' } })
    expect(normalBtn.find('svg').attributes('width')).toBe('14')
    expect(loadingBtn.find('svg').attributes('width')).toBe('14')
  })

  it('switches DkAsyncBoundary between soft veil and DIY skeleton redraw on warm refresh based on user loadingStyle preference', async () => {
    vi.useFakeTimers()
    try {
      const loading = ref(false)
      const skWrap = mount(DkLocaleProvider, {
        props: { locale: 'en', loadingStyle: 'skeleton' },
        slots: {
          default: () =>
            h(
              DkAsyncBoundary,
              { loading: loading.value, hasData: true, resolved: true },
              {
                skeleton: () => h('div', { class: 'custom-diy-skeleton' }, 'DIY'),
                default: () => h('div', { class: 'live-report' }, 'Report 42'),
              },
            ),
        },
      })

      expect(skWrap.find('.live-report').exists()).toBe(true)
      loading.value = true
      await skWrap.vm.$nextTick()
      expect(skWrap.find('.custom-diy-skeleton').exists()).toBe(true)
      loading.value = false
      await skWrap.vm.$nextTick()
      // Still holding skeleton across 50ms sub-dwell fast response
      vi.advanceTimersByTime(50)
      await skWrap.vm.$nextTick()
      expect(skWrap.find('.custom-diy-skeleton').exists()).toBe(true)
      vi.advanceTimersByTime(240)
      await skWrap.vm.$nextTick()
      expect(skWrap.find('.live-report').exists()).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })

  it('maintains zero lingering document scroll or pointer locks across 4-layer nested overlays in both default and reduced-motion modes', async () => {
    for (const reduced of ['false', 'true'] as const) {
      document.documentElement.dataset.reducedMotion = reduced
      document.body.style.overflow = ''
      document.body.style.pointerEvents = ''
      document.documentElement.style.overflow = ''

      const drawer = mount(DkDrawer, {
        attachTo: document.body,
        props: { open: true, title: 'Layer 1 Drawer' },
        slots: { default: '<p>Drawer body</p>' },
      })
      const dialog = mount(DkDialog, {
        attachTo: document.body,
        props: { open: true, title: 'Layer 2 Dialog' },
        slots: { default: '<p>Dialog body</p>' },
      })
      const danger = mount(DkConfirmDangerDialog, {
        attachTo: document.body,
        props: {
          open: true,
          title: 'Layer 3 Danger',
          impactSummary: 'Irreversible action',
          confirmKeyword: 'CONFIRM',
        },
      })
      const highSec = mount(DkDialog, {
        attachTo: document.body,
        props: { open: true, title: 'Layer 4 High-Sec', tier: 'security' },
        slots: { default: '<p>Step-up auth</p>' },
      })

      await drawer.vm.$nextTick()
      await highSec.vm.$nextTick()
      expect(document.body.style.overflow).toBe('hidden')

      // Unwind out-of-order: Layer 4 -> Layer 2 -> Layer 3 -> Layer 1
      await highSec.setProps({ open: false })
      await dialog.setProps({ open: false })
      await danger.setProps({ open: false })
      await drawer.setProps({ open: false })
      await drawer.vm.$nextTick()
      await drawer.vm.$nextTick()

      expect(document.body.style.overflow).toBe('')
      expect(document.body.style.pointerEvents).not.toBe('none')
      expect(document.documentElement.style.overflow).toBe('')

      highSec.unmount()
      danger.unmount()
      dialog.unmount()
      drawer.unmount()
    }
    delete document.documentElement.dataset.reducedMotion
  })
})
