<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    active?: boolean
    minDwellMs?: number
    lockPointer?: boolean
  }>(),
  {
    active: false,
    minDwellMs: 180,
    lockPointer: false,
  },
)

const prefs = useUiPreferences()
const veiled = ref(false)
const crystallizing = ref(false)
let startedAt = 0
let dwellTimer: ReturnType<typeof setTimeout> | undefined
let crystalTimer: ReturnType<typeof setTimeout> | undefined

function clearTimers() {
  if (dwellTimer) {
    clearTimeout(dwellTimer)
    dwellTimer = undefined
  }
  if (crystalTimer) {
    clearTimeout(crystalTimer)
    crystalTimer = undefined
  }
}

const veilEnabled = computed(
  () =>
    !prefs.reducedMotion.value
    && !isReducedMotionActive()
    && prefs.loadingStyle.value === 'veil',
)

function finishVeil() {
  dwellTimer = undefined
  veiled.value = false
  if (!veilEnabled.value) return
  crystallizing.value = true
  crystalTimer = setTimeout(() => {
    crystallizing.value = false
    crystalTimer = undefined
  }, 240)
}

watch(
  () => props.active,
  (isActive) => {
    clearTimers()
    if (!veilEnabled.value) {
      veiled.value = false
      crystallizing.value = false
      return
    }
    if (isActive) {
      crystallizing.value = false
      startedAt = Date.now()
      veiled.value = true
      return
    }
    if (!veiled.value) return
    const rem = Math.max(0, props.minDwellMs - (Date.now() - startedAt))
    if (rem > 0) {
      dwellTimer = setTimeout(finishVeil, rem)
    } else {
      finishVeil()
    }
  },
  { immediate: true },
)

onBeforeUnmount(clearTimers)
</script>

<template>
  <div
    class="dk-refresh-veil"
    :class="{
      'dk-refresh-veil--active': veiled,
      'dk-refresh-veil--crystallize': crystallizing,
      'dk-refresh-veil--locked': veiled && lockPointer,
    }"
    :aria-busy="active || undefined"
  >
    <slot />
  </div>
</template>

<style scoped>
.dk-refresh-veil {
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
  transition:
    opacity var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth),
    filter var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

.dk-refresh-veil--active {
  opacity: 0.56;
  filter: saturate(0.92);
}

.dk-refresh-veil--locked {
  pointer-events: none;
}

.dk-refresh-veil--crystallize {
  animation: dk-refresh-crystallize 220ms var(--dk-ease-out-smooth);
}
</style>
