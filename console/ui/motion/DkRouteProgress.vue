<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    active: boolean
    delayMs?: number
  }>(),
  {
    delayMs: 90,
  },
)

const phase = ref<'idle' | 'running' | 'completing'>('idle')
let showTimer: ReturnType<typeof setTimeout> | undefined
let hideTimer: ReturnType<typeof setTimeout> | undefined

function clearTimers() {
  if (showTimer !== undefined) {
    clearTimeout(showTimer)
    showTimer = undefined
  }
  if (hideTimer !== undefined) {
    clearTimeout(hideTimer)
    hideTimer = undefined
  }
}

watch(
  () => props.active,
  (isActive) => {
    clearTimers()
    if (isActive) {
      if (phase.value === 'running') return
      if (props.delayMs <= 0 || isReducedMotionActive()) {
        phase.value = 'running'
        return
      }
      showTimer = setTimeout(() => {
        showTimer = undefined
        if (props.active) {
          phase.value = 'running'
        }
      }, props.delayMs)
      return
    }

    if (phase.value === 'idle') return
    if (isReducedMotionActive()) {
      phase.value = 'idle'
      return
    }
    phase.value = 'completing'
    hideTimer = setTimeout(() => {
      hideTimer = undefined
      phase.value = 'idle'
    }, 180)
  },
  { immediate: true },
)

onBeforeUnmount(clearTimers)
</script>

<template>
  <div
    v-if="phase !== 'idle'"
    class="dk-route-progress"
    :data-phase="phase"
    aria-hidden="true"
  >
    <span class="dk-route-progress__bar" />
  </div>
</template>

<style scoped>
.dk-route-progress {
  position: fixed;
  inset: 0 0 auto;
  z-index: var(--dk-z-route-progress, 1020);
  height: 2px;
  pointer-events: none;
  overflow: hidden;
}

.dk-route-progress__bar {
  display: block;
  width: 100%;
  height: 100%;
  transform-origin: left center;
  background: var(--md-sys-color-primary);
  box-shadow: 0 0 8px color-mix(in srgb, var(--md-sys-color-primary) 45%, transparent);
}

.dk-route-progress[data-phase='running'] .dk-route-progress__bar {
  animation: dk-route-crawl 1.8s var(--dk-ease-out-max) forwards;
}

.dk-route-progress[data-phase='completing'] {
  opacity: 0;
  transition: opacity 170ms var(--dk-ease-out-smooth);
}

.dk-route-progress[data-phase='completing'] .dk-route-progress__bar {
  transform: scaleX(1);
  transition: transform 120ms var(--dk-ease-out-max);
}

@keyframes dk-route-crawl {
  0% {
    transform: scaleX(0.08);
  }
  40% {
    transform: scaleX(0.54);
  }
  100% {
    transform: scaleX(0.84);
  }
}
</style>
