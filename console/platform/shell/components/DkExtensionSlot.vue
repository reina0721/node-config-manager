<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import { DkBadge, DkSkeleton, DkTabs, type DkTabItem } from '~/ui'
import { computed, defineAsyncComponent, defineComponent, h, onErrorCaptured, ref, type Component } from 'vue'
import { useConsoleKernel, type RegisteredSlotContribution } from '../registry.ts'

const props = withDefaults(
  defineProps<{
    pointId: `${string}@${number}`
    context?: Record<string, unknown>
    layout?: 'grid' | 'row' | 'inline' | 'stack' | 'tabs'
  }>(),
  {
    context: () => ({}),
    layout: 'stack',
  },
)

const { resolveSlotContributions, reportSlotFault } = useConsoleKernel()
const { t, humanize } = useConsoleI18n()

const contributions = computed(() => resolveSlotContributions(props.pointId, props.context))
const selectedTabId = ref('')
const tabItems = computed<DkTabItem[]>(() =>
  contributions.value.map(item => ({
    id: item.id,
    label: item.titleKey ? t(item.titleKey) : humanize(item.id),
  })),
)
const activeTabContribution = computed<RegisteredSlotContribution | null>(() => {
  if (props.layout !== 'tabs' || contributions.value.length === 0) return null
  return contributions.value.find(item => item.id === selectedTabId.value) ?? contributions.value[0] ?? null
})
const effectiveTabId = computed(() => activeTabContribution.value?.id ?? '')

const asyncCache = new Map<string, Component>()
function resolveAsync(item: RegisteredSlotContribution): Component {
  const existing = asyncCache.get(item.id)
  if (existing) return existing
  const comp = defineAsyncComponent({
    loader: async () => {
      const mod = await item.component()
      return (mod?.default ?? mod) as Component
    },
    onError: (err, _retry, fail) => {
      reportSlotFault(item.pointId, item.id, item.owner, err)
      fail()
    },
  })
  asyncCache.set(item.id, comp)
  return comp
}

const SlotFaultBoundary = defineComponent({
  name: 'SlotFaultBoundary',
  props: {
    contribution: { type: Object as () => RegisteredSlotContribution, required: true },
    context: { type: Object as () => Record<string, unknown>, required: true },
  },
  setup(bProps) {
    const failed = ref<string | null>(null)
    const asyncComp = resolveAsync(bProps.contribution)
    onErrorCaptured((err) => {
      reportSlotFault(bProps.contribution.pointId, bProps.contribution.id, bProps.contribution.owner, err)
      failed.value = err instanceof Error ? err.message : String(err)
      return false
    })
    return () => {
      if (failed.value) {
        return h(DkBadge, { tone: 'warning', icon: 'alert-triangle' }, () => `${bProps.contribution.owner} degraded`)
      }
      return h(asyncComp, { slotContext: bProps.context, contributionId: bProps.contribution.id })
    }
  },
})
</script>

<template>
  <div v-if="contributions.length > 0" class="dk-extension-slot" :class="`dk-extension-slot--${layout}`">
    <template v-if="layout === 'tabs'">
      <DkTabs :model-value="effectiveTabId" :items="tabItems" @update:model-value="selectedTabId = $event" />
      <Suspense v-if="activeTabContribution">
        <SlotFaultBoundary :key="activeTabContribution.id" :contribution="activeTabContribution" :context="context" />
        <template #fallback><DkSkeleton variant="card" /></template>
      </Suspense>
    </template>
    <template v-else>
      <Suspense v-for="item in contributions" :key="item.id">
        <SlotFaultBoundary :contribution="item" :context="context" />
        <template #fallback><DkSkeleton :variant="layout === 'grid' ? 'stat' : 'card'" /></template>
      </Suspense>
    </template>
  </div>
  <slot v-else name="empty" />
</template>

<style scoped>
.dk-extension-slot--grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 16px;
}
.dk-extension-slot--row,
.dk-extension-slot--inline {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.dk-extension-slot--stack,
.dk-extension-slot--tabs {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
</style>
