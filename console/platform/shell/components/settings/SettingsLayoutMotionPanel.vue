<script setup lang="ts">
import type {
  FontScalePreset,
  InterfaceDensity,
  LoadingFeedbackStyle,
  MotionScalePreset,
  PageTransitionStyle,
  SkeletonAnimationStyle,
  UserVisualSettings,
  WorkbenchDevicePreferences,
} from '~/sdk'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBanner,
  DkButton,
  DkOptionCard,
  DkSegmentedControl,
  DkSettingGroup,
  DkSettingRow,
  DkSkeletonStatGrid,
  DkStatCard,
  DkSwitch,
  type DkSegmentOption,
} from '~/ui'
import { computed, onBeforeUnmount, ref } from 'vue'
import { useShellUiStore } from '../../stores/shellUi.ts'

const props = defineProps<{
  mode: 'layout' | 'motion'
  visualSettings: UserVisualSettings
  wbPrefs: WorkbenchDevicePreferences
  effectiveReducedMotion: boolean
  filterQuery?: string
}>()

const emit = defineEmits<{
  saveVisual: [patch: Partial<UserVisualSettings>]
  saveWorkbench: [patch: Partial<WorkbenchDevicePreferences>]
}>()

const { t } = useConsoleI18n()
const shellUi = useShellUiStore()

const densityCards = computed(() => [
  {
    value: 'compact' as const,
    icon: 'sliders',
    title: t('shell.appearance.densityCompact'),
    description: t('shell.settings.densityCompactDesc'),
  },
  {
    value: 'comfortable' as const,
    icon: 'layout-grid',
    title: t('shell.appearance.densityComfortable'),
    description: t('shell.settings.densityComfortableDesc'),
  },
  {
    value: 'spacious' as const,
    icon: 'layers',
    title: t('shell.settings.densitySpacious'),
    description: t('shell.settings.densitySpaciousDesc'),
  },
])

const fontScaleOptions = computed<DkSegmentOption[]>(() => [
  { value: '0.92', label: t('shell.settings.fontScale92') },
  { value: '1', label: t('shell.settings.fontScale100') },
  { value: '1.08', label: t('shell.settings.fontScale108') },
  { value: '1.15', label: t('shell.settings.fontScale115') },
])

const motionScaleOptions = computed<DkSegmentOption[]>(() => [
  { value: '0.75', label: t('shell.settings.motionFast') },
  { value: '1', label: t('shell.settings.motionStandard') },
  { value: '1.3', label: t('shell.settings.motionRelaxed') },
])

const pageTransitionOptions = computed<DkSegmentOption[]>(() => [
  { value: 'slide', label: t('shell.settings.transitionSlide') },
  { value: 'fade', label: t('shell.settings.transitionFade') },
  { value: 'scale', label: t('shell.settings.transitionScale') },
  { value: 'none', label: t('shell.settings.transitionNone') },
])

const skeletonAnimOptions = computed<DkSegmentOption[]>(() => [
  { value: 'shimmer', label: t('shell.appearance.animShimmer') },
  { value: 'pulse', label: t('shell.appearance.animPulse') },
  { value: 'static', label: t('shell.appearance.animStatic') },
])

const loadingCards = computed(() => [
  {
    value: 'veil' as const,
    icon: 'sparkles',
    title: t('shell.appearance.loadingVeilTitle'),
    badge: t('shell.appearance.loadingVeilBadge'),
    description: t('shell.appearance.loadingVeilDesc'),
  },
  {
    value: 'skeleton' as const,
    icon: 'layers',
    title: t('shell.appearance.loadingSkeletonTitle'),
    badge: undefined,
    description: t('shell.appearance.loadingSkeletonDesc'),
  },
  {
    value: 'minimal' as const,
    icon: 'sliders',
    title: t('shell.appearance.loadingMinimalTitle'),
    badge: undefined,
    description: t('shell.appearance.loadingMinimalDesc'),
  },
])

// Interactive Loading & Refresh Sandbox
const sandboxLoading = ref(false)
const sandboxHasData = ref(true)
const sandboxGen = ref(1)
let sandboxTimer: ReturnType<typeof setTimeout> | undefined

function triggerSandbox(cold: boolean) {
  if (sandboxTimer) clearTimeout(sandboxTimer)
  if (cold) sandboxHasData.value = false
  sandboxLoading.value = true
  sandboxTimer = setTimeout(() => {
    sandboxGen.value += 1
    sandboxHasData.value = true
    sandboxLoading.value = false
    sandboxTimer = undefined
  }, 640)
}

onBeforeUnmount(() => {
  if (sandboxTimer) clearTimeout(sandboxTimer)
})

function onSidebarCollapseToggle(collapsed: boolean) {
  shellUi.setSidebarCollapsed(collapsed)
  emit('saveWorkbench', { sidebarCollapsed: collapsed })
}

function matchesSearch(...terms: string[]): boolean {
  const q = (props.filterQuery ?? '').trim().toLowerCase()
  if (!q) return true
  return terms.some(term => term.toLowerCase().includes(q))
}

const showLayout = computed(() =>
  props.mode === 'layout'
  && matchesSearch(
    t('shell.settings.layoutGroupTitle'),
    t('shell.appearance.density'),
    t('shell.settings.fontScaleLabel'),
    t('shell.settings.sidebarCollapsedLabel'),
    'density',
    'font',
    'typography',
    'sidebar',
  ),
)

const showMotion = computed(() =>
  props.mode === 'motion'
  && matchesSearch(
    t('shell.settings.motionGroupTitle'),
    t('shell.appearance.reducedMotion'),
    t('shell.settings.motionScaleLabel'),
    t('shell.settings.pageTransitionLabel'),
    t('shell.settings.rippleLabel'),
    t('shell.appearance.loadingStyle'),
    t('shell.appearance.skeletonAnim'),
    'motion',
    'ripple',
    'skeleton',
    'loading',
    'transition',
  ),
)
</script>

<template>
  <div v-if="showLayout || showMotion" class="dk-settings-stack">
    <!-- Layout & Typography Section -->
    <DkSettingGroup
      v-if="showLayout"
      icon="layout-grid"
      :title="t('shell.settings.layoutGroupTitle')"
      :description="t('shell.settings.layoutGroupDesc')"
    >
      <DkSettingRow
        layout="stacked"
        :title="t('shell.appearance.density')"
      >
        <div
          class="dk-option-stack"
          role="radiogroup"
          :aria-label="t('shell.appearance.density')"
        >
          <DkOptionCard
            v-for="card in densityCards"
            :key="card.value"
            name="settings-density"
            :value="card.value"
            :icon="card.icon"
            :title="card.title"
            :description="card.description"
            :model-value="wbPrefs.density"
            @update:model-value="val => emit('saveWorkbench', { density: val as InterfaceDensity })"
          />
        </div>
      </DkSettingRow>

      <DkSettingRow
        layout="stacked"
        :title="t('shell.settings.fontScaleLabel')"
        :description="t('shell.settings.fontScaleDesc')"
      >
        <DkSegmentedControl
          name="settings-font-scale"
          hide-label
          :label="t('shell.settings.fontScaleLabel')"
          :options="fontScaleOptions"
          :model-value="String(wbPrefs.fontScale)"
          @update:model-value="val => emit('saveWorkbench', { fontScale: Number(val) as FontScalePreset })"
        />
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.settings.sidebarCollapsedLabel')"
        :description="t('shell.settings.sidebarCollapsedDesc')"
      >
        <DkSwitch
          :aria-label="t('shell.settings.sidebarCollapsedLabel')"
          :model-value="shellUi.sidebarCollapsed"
          @update:model-value="onSidebarCollapseToggle"
        />
      </DkSettingRow>
    </DkSettingGroup>

    <!-- Motion & Loading Section -->
    <template v-if="showMotion">
      <DkSettingGroup
        icon="sparkles"
        :title="t('shell.settings.motionGroupTitle')"
        :description="t('shell.settings.motionGroupDesc')"
      >
        <DkSettingRow
          :title="t('shell.appearance.reducedMotion')"
          :description="t('shell.settings.reducedMotionDesc')"
        >
          <DkSwitch
            :aria-label="t('shell.appearance.reducedMotion')"
            :model-value="visualSettings.reducedMotion"
            @update:model-value="val => emit('saveVisual', { reducedMotion: val })"
          />
        </DkSettingRow>

        <DkBanner
          v-if="effectiveReducedMotion"
          tone="info"
          :description="t('shell.appearance.motionMutedHint')"
        />

        <DkSettingRow
          layout="stacked"
          :title="t('shell.settings.motionScaleLabel')"
          :description="t('shell.settings.motionScaleDesc')"
          :disabled="effectiveReducedMotion"
        >
          <DkSegmentedControl
            name="settings-motion-scale"
            hide-label
            :label="t('shell.settings.motionScaleLabel')"
            :options="motionScaleOptions"
            :disabled="effectiveReducedMotion"
            :model-value="String(wbPrefs.motionScale)"
            @update:model-value="val => emit('saveWorkbench', { motionScale: Number(val) as MotionScalePreset })"
          />
        </DkSettingRow>

        <DkSettingRow
          layout="stacked"
          :title="t('shell.settings.pageTransitionLabel')"
          :description="t('shell.settings.pageTransitionDesc')"
          :disabled="effectiveReducedMotion"
        >
          <DkSegmentedControl
            name="settings-page-transition"
            hide-label
            :label="t('shell.settings.pageTransitionLabel')"
            :options="pageTransitionOptions"
            :disabled="effectiveReducedMotion"
            :model-value="wbPrefs.pageTransitionStyle"
            @update:model-value="val => emit('saveWorkbench', { pageTransitionStyle: val as PageTransitionStyle })"
          />
        </DkSettingRow>

        <DkSettingRow
          :title="t('shell.settings.rippleLabel')"
          :description="t('shell.settings.rippleDesc')"
          :disabled="effectiveReducedMotion"
        >
          <DkSwitch
            :aria-label="t('shell.settings.rippleLabel')"
            :disabled="effectiveReducedMotion"
            :model-value="wbPrefs.rippleEnabled"
            @update:model-value="val => emit('saveWorkbench', { rippleEnabled: val })"
          />
        </DkSettingRow>
      </DkSettingGroup>

      <DkSettingGroup
        icon="layers"
        :title="t('shell.appearance.loadingStyle')"
        :description="t('shell.settings.sandboxDesc')"
      >
        <div
          class="dk-option-stack"
          role="radiogroup"
          :aria-label="t('shell.appearance.loadingStyle')"
        >
          <DkOptionCard
            v-for="card in loadingCards"
            :key="card.value"
            name="appearance-loading-style"
            :value="card.value"
            :icon="card.icon"
            :title="card.title"
            :badge="card.badge"
            :description="card.description"
            :disabled="effectiveReducedMotion"
            :model-value="wbPrefs.loadingStyle"
            @update:model-value="val => emit('saveWorkbench', { loadingStyle: val as LoadingFeedbackStyle })"
          />
        </div>

        <DkSettingRow
          layout="stacked"
          :title="t('shell.appearance.skeletonAnim')"
          :disabled="effectiveReducedMotion || wbPrefs.loadingStyle === 'minimal'"
        >
          <DkSegmentedControl
            name="appearance-skeleton-anim"
            hide-label
            :label="t('shell.appearance.skeletonAnim')"
            :options="skeletonAnimOptions"
            :disabled="effectiveReducedMotion || wbPrefs.loadingStyle === 'minimal'"
            :model-value="wbPrefs.skeletonAnimation"
            @update:model-value="val => emit('saveWorkbench', { skeletonAnimation: val as SkeletonAnimationStyle })"
          />
        </DkSettingRow>

        <div class="dk-sandbox">
          <div class="dk-sandbox__head">
            <span class="dk-sandbox__title">{{ t('shell.settings.sandboxTitle') }}</span>
            <div class="dk-sandbox__btns">
              <DkButton
                size="sm"
                variant="tonal"
                icon="refresh"
                :loading="sandboxLoading && sandboxHasData"
                @click="triggerSandbox(false)"
              >
                {{ t('shell.settings.sandboxWarmBtn') }}
              </DkButton>
              <DkButton
                size="sm"
                variant="text"
                icon="layers"
                :loading="sandboxLoading && !sandboxHasData"
                @click="triggerSandbox(true)"
              >
                {{ t('shell.settings.sandboxColdBtn') }}
              </DkButton>
            </div>
          </div>

          <DkAsyncBoundary
            :loading="sandboxLoading"
            :has-data="sandboxHasData"
            :resolved="sandboxHasData"
          >
            <template #skeleton>
              <DkSkeletonStatGrid :count="2" :columns="2" />
            </template>
            <div class="dk-sandbox__cards">
              <DkStatCard
                icon="users"
                :label="t('shell.settings.sandboxMetricA')"
                :value="String(1240 + sandboxGen * 17)"
              />
              <DkStatCard
                icon="activity"
                :label="t('shell.settings.sandboxMetricB')"
                :value="`${98.2 + (sandboxGen % 5) * 0.2}%`"
              />
            </div>
          </DkAsyncBoundary>
        </div>
      </DkSettingGroup>
    </template>
  </div>
</template>

<style scoped>
.dk-settings-stack {
  display: flex;
  flex-direction: column;
  gap: var(--dk-layout-gap, 18px);
}

.dk-option-stack {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.dk-sandbox {
  margin-block-start: 10px;
  padding: 14px 16px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-subtle);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.dk-sandbox__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.dk-sandbox__title {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
}

.dk-sandbox__btns {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.dk-sandbox__cards {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 640px) {
  .dk-sandbox__cards {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
