<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import DkIcon from '../components/DkIcon.vue'
import { pushToast } from '../components/toast.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'

const labels = useControlLabels()

const props = withDefaults(
  defineProps<{
    value: string
    displayText?: string
    label?: string
    copiedToast?: string
    mono?: boolean
    size?: 'xs' | 'sm'
    truncate?: boolean
  }>(),
  {
    displayText: undefined,
    label: undefined,
    copiedToast: undefined,
    mono: true,
    size: 'xs',
    truncate: true,
  },
)

const copied = ref(false)
let resetTimer: ReturnType<typeof setTimeout> | undefined

async function handleCopy(ev: MouseEvent) {
  ev.stopPropagation()
  if (!props.value || typeof navigator === 'undefined' || !navigator.clipboard) return
  try {
    await navigator.clipboard.writeText(props.value)
    copied.value = true
    if (props.copiedToast) {
      pushToast({ title: props.copiedToast, tone: 'info' })
    }
    if (resetTimer) clearTimeout(resetTimer)
    resetTimer = setTimeout(() => {
      copied.value = false
      resetTimer = undefined
    }, 1300)
  } catch {
    // Ignore clipboard permission blocks
  }
}

onBeforeUnmount(() => {
  if (resetTimer) clearTimeout(resetTimer)
})
</script>

<template>
  <span
    class="dk-copyable"
    :class="[
      `dk-copyable--${size}`,
      { 'dk-copyable--mono': mono, 'dk-copyable--truncate': truncate },
    ]"
  >
    <span class="dk-copyable__text" :title="value">
      <slot>{{ displayText ?? value }}</slot>
    </span>
    <button
      v-ripple
      type="button"
      class="dk-copyable__btn dk-press-actuator"
      :class="{ 'dk-copyable__btn--copied': copied }"
      :aria-label="`${label ?? labels.copy}: ${displayText ?? value}`"
      @click="handleCopy"
    >
      <DkIcon :name="copied ? 'check' : 'copy'" :size="12" />
    </button>
  </span>
</template>

<style scoped>
.dk-copyable {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  max-inline-size: 100%;
  min-inline-size: 0;
  vertical-align: middle;
}

.dk-copyable--xs {
  font-size: var(--dk-text-xs);
}

.dk-copyable--sm {
  font-size: var(--dk-text-body);
}

.dk-copyable--mono .dk-copyable__text {
  font-family: var(--dk-font-mono);
  font-variant-numeric: tabular-nums;
}

.dk-copyable--truncate .dk-copyable__text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-copyable__text {
  min-inline-size: 0;
  color: inherit;
}

.dk-copyable__btn {
  position: relative;
  display: inline-grid;
  place-items: center;
  flex-shrink: 0;
  inline-size: 22px;
  block-size: 22px;
  padding: 0;
  border: none;
  border-radius: var(--dk-radius-xs);
  background: var(--dk-surface-subtle);
  color: var(--md-sys-color-on-surface-variant);
  cursor: pointer;
}

@media (hover: hover) {
  .dk-copyable__btn:hover {
    background: var(--md-sys-color-surface-container-high);
    color: var(--md-sys-color-on-surface);
  }
}

.dk-copyable__btn--copied {
  color: var(--dk-color-success);
  background: var(--dk-color-success-container);
}
</style>
