<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    active?: boolean
    value?: number
    attached?: 'top' | 'bottom' | 'inline'
    minDwellMs?: number
    completeMs?: number
  }>(),
  {
    active: true,
    value: undefined,
    attached: 'inline',
    minDwellMs: 220,
    completeMs: 170,
  },
)

const phase = ref<'idle' | 'running' | 'completing'>('idle')
let startedAt = 0
let dwellTimer: ReturnType<typeof setTimeout> | undefined
let completeTimer: ReturnType<typeof setTimeout> | undefined

function clearTimers() {
  if (dwellTimer) {
    clearTimeout(dwellTimer)
    dwellTimer = undefined
  }
  if (completeTimer) {
    clearTimeout(completeTimer)
    completeTimer = undefined
  }
}

function enterCompleting() {
  dwellTimer = undefined
  if (isReducedMotionActive() || props.completeMs <= 0) {
    phase.value = 'idle'
    return
  }
  phase.value = 'completing'
  completeTimer = setTimeout(() => {
    phase.value = 'idle'
    completeTimer = undefined
  }, props.completeMs)
}

watch(
  () => props.active,
  (isActive) => {
    clearTimers()
    if (isActive) {
      startedAt = Date.now()
      phase.value = 'running'
      return
    }
    if (phase.value === 'idle') return
    if (isReducedMotionActive()) {
      phase.value = 'idle'
      return
    }
    const elapsed = Date.now() - startedAt
    const remaining = Math.max(0, props.minDwellMs - elapsed)
    if (remaining > 0) {
      dwellTimer = setTimeout(enterCompleting, remaining)
    } else {
      enterCompleting()
    }
  },
  { immediate: true },
)

onBeforeUnmount(clearTimers)

const determinateScale = computed(() => {
  if (props.value === undefined || !Number.isFinite(props.value)) return undefined
  return Math.max(0, Math.min(1, props.value / 100))
})
</script>

<template>
  <div
    v-if="phase !== 'idle'"
    class="dk-linear-progress"
    :class="[
      `dk-linear-progress--${attached}`,
      {
        'dk-linear-progress--indeterminate': determinateScale === undefined && phase === 'running',
        'dk-linear-progress--completing': phase === 'completing',
      },
    ]"
    :data-phase="phase"
    aria-hidden="true"
  >
    <span
      class="dk-linear-progress__bar"
      :style="
        phase === 'completing'
          ? { transform: 'scaleX(1)' }
          : determinateScale !== undefined
            ? { transform: `scaleX(${determinateScale})` }
            : undefined
      "
    />
  </div>
</template>

<style scoped>
.dk-linear-progress {
  position: relative;
  width: 100%;
  height: 2px;
  overflow: hidden;
  pointer-events: none;
  background: color-mix(in srgb, var(--md-sys-color-primary) 14%, transparent);
  transition: opacity var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

.dk-linear-progress--completing {
  opacity: 0;
}

.dk-linear-progress--inline {
  border-radius: var(--dk-radius-pill);
}

.dk-linear-progress--top {
  position: absolute;
  inset: 0 0 auto;
  z-index: 3;
}

.dk-linear-progress--bottom {
  position: absolute;
  inset: auto 0 0;
  z-index: 3;
}

.dk-linear-progress__bar {
  display: block;
  width: 100%;
  height: 100%;
  transform-origin: left center;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-primary);
  transition: transform var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

.dk-linear-progress--indeterminate .dk-linear-progress__bar {
  width: 44%;
  animation: dk-linear-indeterminate 1.2s var(--dk-ease-in-out-smooth) infinite;
}

:root[data-reduced-motion='true'] .dk-linear-progress--indeterminate .dk-linear-progress__bar {
  width: 100%;
  transform: translateX(0) scaleX(1);
}

@media (prefers-reduced-motion: reduce) {
  .dk-linear-progress--indeterminate .dk-linear-progress__bar {
    width: 100%;
    transform: translateX(0) scaleX(1);
  }
}

@keyframes dk-linear-indeterminate {
  0% {
    transform: translateX(-100%) scaleX(0.45);
  }
  50% {
    transform: translateX(65%) scaleX(0.95);
  }
  100% {
    transform: translateX(240%) scaleX(0.5);
  }
}
</style>
