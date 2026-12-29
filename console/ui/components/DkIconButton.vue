<script setup lang="ts">
import { computed, ref } from 'vue'
import { vRipple } from '../motion-ripple/directive.ts'
import DkIcon from './DkIcon.vue'
import DkTooltip from './DkTooltip.vue'

defineOptions({ inheritAttrs: false })
const host = ref<HTMLButtonElement>()
defineExpose({ focus: () => host.value?.focus() })

const props = withDefaults(
  defineProps<{
    icon: string
    label: string
    variant?: 'standard' | 'tonal'
    loading?: boolean
    disabled?: boolean
    targetSize?: string
    size?: number | 'xs' | 'sm' | 'md'
    tooltipSide?: 'top' | 'right' | 'bottom' | 'left'
  }>(),
  {
    disabled: false,
    variant: 'standard',
    size: 17,
  },
)

const resolvedIconSize = computed(() => {
  if (typeof props.size === 'number') return props.size
  if (props.size === 'xs') return 14
  if (props.size === 'sm') return 15
  return 17
})

const resolvedTargetSize = computed(() => {
  if (props.targetSize) return props.targetSize
  if (props.size === 'xs') return '28px'
  if (props.size === 'sm') return '30px'
  return undefined
})

const emit = defineEmits<{
  click: [event: MouseEvent]
}>()

function onClick(ev: MouseEvent) {
  if (props.disabled || props.loading) {
    ev.preventDefault()
    ev.stopPropagation()
    return
  }
  emit('click', ev)
}
</script>

<template>
  <DkTooltip :label="label" :side="tooltipSide">
    <button
      ref="host"
      v-bind="$attrs"
      v-ripple="!(disabled || loading)"
      type="button"
      :aria-label="props.label"
      :disabled="props.disabled || props.loading"
      :aria-busy="loading || undefined"
      :style="resolvedTargetSize ? { '--dk-icon-target': resolvedTargetSize } : undefined"
      class="dk-icon-btn dk-press-actuator"
      :class="`dk-icon-btn--${variant}`"
      @click="onClick"
    >
      <DkIcon :name="loading ? 'refresh' : props.icon" :size="resolvedIconSize" :class="{ 'dk-icon-btn__spin': loading }" />
    </button>
  </DkTooltip>
</template>

<style scoped>
.dk-icon-btn {
  display: inline-grid;
  place-items: center;
  inline-size: var(--dk-icon-target, var(--dk-compact-height, 34px));
  block-size: var(--dk-icon-target, var(--dk-compact-height, 34px));
  padding: 0;
  border: 0;
  border-radius: var(--dk-radius-pill);
  background-color: transparent;
  color: var(--md-sys-color-on-surface-variant);
  cursor: pointer;
  flex-shrink: 0;
  transition:
    background-color 150ms var(--dk-ease-out-smooth),
    color 150ms var(--dk-ease-out-smooth),
    scale 120ms var(--dk-ease-out-smooth);
}

.dk-icon-btn--tonal {
  border-radius: var(--dk-radius-md);
  background-color: var(--md-sys-color-surface-container);
}

@media (hover: hover) {
  .dk-icon-btn:not(:disabled):hover {
    background-color: color-mix(in srgb, currentColor 8%, transparent);
    color: var(--md-sys-color-on-surface);
  }
  .dk-icon-btn--tonal:not(:disabled):hover {
    background-color: color-mix(in srgb, currentColor 8%, var(--md-sys-color-surface-container));
  }
}

.dk-icon-btn:disabled {
  opacity: 0.45;
  cursor: default;
}

.dk-icon-btn__spin {
  animation: dk-icon-spin 0.9s linear infinite;
}

@keyframes dk-icon-spin {
  to {
    transform: rotate(360deg);
  }
}
</style>
