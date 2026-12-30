<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import DkEmptyState from '../components/DkEmptyState.vue'
import DkQueryError from '../components/DkQueryError.vue'
import { useUiPreferences } from '../components/preference-context.ts'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'
import DkStateTransition from '../motion/DkStateTransition.vue'
import { useAsyncVisualState } from '../motion/useAsyncVisualState.ts'
import DkLinearProgress from './DkLinearProgress.vue'
import DkSkeleton from './DkSkeleton.vue'

const props = withDefaults(
  defineProps<{
    loading?: boolean
    failed?: boolean
    error?: unknown
    empty?: boolean
    hasData?: boolean
    resolved?: boolean
    scopeKey?: string | number
    skeletonVariant?: 'line' | 'heading' | 'pill' | 'rect' | 'circle' | 'card' | 'stat' | 'detail' | 'queue'
    skeletonLines?: number
    emptyIcon?: string
    emptyTitle?: string
    emptyDescription?: string
    emptyActionLabel?: string
    showProgress?: boolean
  }>(),
  {
    loading: false,
    failed: false,
    error: undefined,
    empty: false,
    hasData: false,
    resolved: false,
    scopeKey: undefined,
    skeletonVariant: 'queue',
    skeletonLines: undefined,
    emptyIcon: undefined,
    emptyTitle: '—',
    emptyDescription: undefined,
    emptyActionLabel: undefined,
    showProgress: false,
  },
)

defineEmits<{
  retry: []
  'empty-action': []
}>()

const prefs = useUiPreferences()

const isFailed = computed(() => props.failed || (props.error !== undefined && props.error !== null && props.error !== false))

const visual = useAsyncVisualState({
  loading: () => props.loading,
  failed: () => isFailed.value,
  hasData: () => props.hasData,
  resolvedHint: () => props.resolved,
  scopeKey: props.scopeKey !== undefined ? () => props.scopeKey : undefined,
})

const settling = ref(false)
let settleTimer: ReturnType<typeof setTimeout> | undefined

const quietMotion = computed(() => prefs.reducedMotion.value || isReducedMotionActive())

watch(visual.settleCount, () => {
  if (quietMotion.value || visual.effectiveStyle.value === 'minimal') return
  if (settleTimer) clearTimeout(settleTimer)
  settling.value = true
  settleTimer = setTimeout(() => {
    settling.value = false
    settleTimer = undefined
  }, 260)
})

onBeforeUnmount(() => {
  if (settleTimer) clearTimeout(settleTimer)
})
</script>

<template>
  <div class="dk-async-boundary" :aria-busy="loading || undefined">
    <DkLinearProgress
      v-if="showProgress"
      :active="visual.isWarmRefreshing.value && visual.effectiveStyle.value !== 'skeleton'"
      attached="top"
    />

    <DkStateTransition>
      <div v-if="visual.showSkeleton.value" key="skeleton" class="dk-async-boundary__stage">
        <slot name="skeleton">
          <DkSkeleton :variant="skeletonVariant" :lines="skeletonLines" />
        </slot>
      </div>

      <div v-else-if="isFailed && !hasData" key="error" class="dk-async-boundary__stage">
        <slot name="error" :error="error">
          <DkQueryError :error="error" @retry="$emit('retry')" />
        </slot>
      </div>

      <div
        v-else-if="empty"
        key="empty"
        class="dk-async-boundary__stage"
        :class="{
          'dk-async-boundary__stage--veiled': visual.isVeiled.value,
          'dk-async-boundary__stage--settled': settling,
        }"
      >
        <slot name="empty">
          <DkEmptyState
            :icon="emptyIcon"
            :title="emptyTitle"
            :description="emptyDescription"
            :action-label="emptyActionLabel"
            @action="$emit('empty-action')"
          />
        </slot>
      </div>

      <div
        v-else
        key="ready"
        class="dk-async-boundary__stage"
        :class="{
          'dk-async-boundary__stage--veiled': visual.isVeiled.value,
          'dk-async-boundary__stage--settled': settling,
        }"
      >
        <slot />
      </div>
    </DkStateTransition>
  </div>
</template>

<style scoped>
.dk-async-boundary {
  position: relative;
  overflow: visible;
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
}

.dk-async-boundary__stage {
  display: flex;
  flex-direction: column;
  gap: var(--dk-layout-gap, 18px);
  min-inline-size: 0;
  border-radius: var(--dk-radius-md);
  transition:
    opacity var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth),
    filter var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

.dk-async-boundary__stage--veiled {
  opacity: 0.56;
  filter: saturate(0.92);
}

.dk-async-boundary__stage--settled {
  animation: dk-refresh-crystallize 240ms var(--dk-ease-out-smooth);
}
</style>
