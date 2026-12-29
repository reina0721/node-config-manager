<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    value: number
    max?: number
    label?: string
    valueText?: string
    tone?: 'primary' | 'success' | 'warning' | 'danger'
  }>(),
  {
    max: 100,
    label: undefined,
    valueText: undefined,
    tone: 'primary',
  },
)

const percent = computed(() => {
  const denom = props.max > 0 ? props.max : 1
  return Math.max(0, Math.min(100, (props.value / denom) * 100))
})
</script>

<template>
  <div class="dk-meter" :class="`dk-meter--${tone}`">
    <div v-if="label !== undefined || valueText !== undefined" class="dk-meter__head">
      <span class="dk-meter__label">{{ label }}</span>
      <span class="dk-meter__val dk-tabular">{{ valueText ?? value }}</span>
    </div>
    <span class="dk-meter__track" aria-hidden="true">
      <i class="dk-meter__fill" :style="{ width: `${percent}%` }" />
    </span>
  </div>
</template>

<style scoped>
.dk-meter {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-inline-size: 0;
}

.dk-meter__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  font-size: var(--dk-text-body);
}

.dk-meter__label {
  min-inline-size: 0;
  overflow-wrap: anywhere;
  color: var(--md-sys-color-on-surface);
}

.dk-meter__val {
  flex-shrink: 0;
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-meter__track {
  display: block;
  width: 100%;
  height: 6px;
  overflow: hidden;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-surface-container-high);
}

.dk-meter__fill {
  display: block;
  height: 100%;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-primary);
  opacity: 0.82;
  transition: width var(--dk-duration-spatial, 230ms) var(--dk-ease-out-smooth);
}

.dk-meter--success .dk-meter__fill {
  background: var(--dk-color-success);
}

.dk-meter--warning .dk-meter__fill {
  background: var(--dk-color-warning);
}

.dk-meter--danger .dk-meter__fill {
  background: var(--md-sys-color-error);
}
</style>
