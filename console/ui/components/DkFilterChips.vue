<script setup lang="ts" generic="T extends string">
import { useId } from 'vue'
import { vRipple } from '../motion-ripple/directive.ts'
import DkIcon from './DkIcon.vue'

const props = defineProps<{
  label: string
  options: readonly T[]
  modelValue: readonly T[]
  disabled?: boolean
  disabledOptions?: readonly T[]
}>()
const emit = defineEmits<{ 'update:modelValue': [values: T[]] }>()
const labelId = useId()

function isOptionDisabled(option: T): boolean {
  return Boolean(props.disabled || props.disabledOptions?.includes(option))
}

function toggleOption(option: T) {
  if (isOptionDisabled(option)) return
  const values = props.modelValue.includes(option)
    ? props.modelValue.filter(value => value !== option)
    : [...props.modelValue, option]
  emit('update:modelValue', values)
}
</script>

<template>
  <div class="dk-filter-chips">
    <span :id="labelId" class="dk-filter-chips__label">{{ label }}</span>
    <div role="group" :aria-labelledby="labelId" class="dk-filter-chips__set">
      <button
        v-for="option in options"
        :key="option"
        v-ripple="!isOptionDisabled(option)"
        type="button"
        class="dk-filter-chip dk-press-actuator"
        :class="{ 'dk-filter-chip--selected': modelValue.includes(option) }"
        :aria-pressed="modelValue.includes(option)"
        :disabled="isOptionDisabled(option)"
        @click="toggleOption(option)"
      >
        <DkIcon
          v-if="modelValue.includes(option)"
          name="check"
          :size="13"
          :stroke-width="2.5"
          class="dk-filter-chip__icon"
        />
        <span>{{ option }}</span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.dk-filter-chips {
  display: grid;
  gap: 6px;
}

.dk-filter-chips__label {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-filter-chips__set {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

/* Balanced zero-CLS geometry:
   - Unselected: 18px + text + 18px = text + 36px (perfectly centered, zero decorative clutter)
   - Selected:   9px + 13px icon + 5px gap + text + 9px = text + 36px (0px width shift on toggle) */
.dk-filter-chip {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-block-size: 32px;
  padding: 0 18px;
  border: 0;
  border-radius: var(--dk-radius-sm);
  background-color: var(--dk-surface-inset);
  color: var(--md-sys-color-on-surface-variant);
  font-family: inherit;
  font-size: var(--dk-text-sm);
  font-weight: var(--dk-weight-medium);
  cursor: pointer;
  user-select: none;
  transition:
    background-color var(--dk-duration-fast) var(--dk-ease-out-smooth),
    color var(--dk-duration-fast) var(--dk-ease-out-smooth),
    scale var(--dk-duration-micro) var(--dk-ease-out-max);
}

.dk-filter-chip__icon {
  flex-shrink: 0;
}

.dk-filter-chip--selected {
  --ripple: color-mix(in srgb, var(--md-sys-color-primary) 18%, transparent);
  padding-inline: 9px;
  background-color: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
}

.dk-filter-chip--selected :deep(.dk-icon) {
  color: var(--md-sys-color-primary);
}

@media (hover: hover) {
  .dk-filter-chip:not(:disabled, .dk-filter-chip--selected):hover {
    background-color: color-mix(in srgb, var(--md-sys-color-on-surface) 6%, var(--dk-surface-inset));
    color: var(--md-sys-color-on-surface);
  }
  .dk-filter-chip--selected:not(:disabled):hover {
    background-color: color-mix(in srgb, var(--md-sys-color-primary) 10%, var(--md-sys-color-primary-container));
    color: var(--md-sys-color-on-primary-container);
  }
}

.dk-filter-chip:disabled {
  opacity: 0.48;
  cursor: default;
}

@media (forced-colors: active) {
  .dk-filter-chip {
    border: 1px solid CanvasText;
  }
  .dk-filter-chip--selected {
    outline: 2px solid Highlight;
    outline-offset: -2px;
  }
}
</style>
