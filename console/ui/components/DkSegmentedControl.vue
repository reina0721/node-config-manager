<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import { vRipple } from '../motion-ripple/directive.ts'
import { useSlidingIndicator } from '../motion/useSlidingIndicator.ts'
import { RadioGroupItem, RadioGroupRoot } from '../overlays-adapter/index.ts'
import DkCompactSelect from './DkCompactSelect.vue'
import DkIcon from './DkIcon.vue'

export interface DkSegmentOption {
  readonly value: string
  readonly label: string
  readonly icon?: string
  readonly disabled?: boolean
}

const props = withDefaults(
  defineProps<{
    modelValue: string
    options: readonly DkSegmentOption[]
    label?: string
    hideLabel?: boolean
    name?: string
    disabled?: boolean
  }>(),
  {
    label: undefined,
    hideLabel: false,
    name: undefined,
    disabled: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: string]
}>()

const groupId = useId()
const labelId = `${groupId}-label`

const shell = ref<HTMLElement>()
const track = ref<HTMLElement>()
const list = ref<{ $el?: HTMLElement } | HTMLElement>()
const indicator = ref<HTMLElement>()
const folded = ref(false)
const activeIndex = computed(() => props.options.findIndex(opt => opt.value === props.modelValue))
const current = computed(() => props.options[activeIndex.value] ?? props.options[0])
const compactOptions = computed(() =>
  props.options.map(opt => ({
    value: opt.value,
    label: opt.label,
    disabled: opt.disabled,
  })),
)

useSlidingIndicator({
  shellRef: shell,
  trackRef: track,
  listRef: list,
  indicatorRef: indicator,
  itemSelector: '[role="radio"]',
  activeIndex: () => activeIndex.value,
  activeKey: () => props.modelValue,
  watchDeps: () => props.options,
  folded,
})

function onValueChange(val: unknown) {
  if (typeof val === 'string' && val !== props.modelValue) {
    emit('update:modelValue', val)
  }
}
</script>

<template>
  <div ref="shell" class="dk-segmented" :class="{ 'dk-segmented--disabled': disabled }">
    <span v-if="label && !hideLabel" :id="labelId" class="dk-segmented__label">{{ label }}</span>
    <div
      class="dk-segmented__viewport"
      :class="{ 'dk-segmented__viewport--folded': folded }"
      :inert="folded || undefined"
    >
      <div ref="track" class="dk-segmented__track">
        <span ref="indicator" class="dk-segmented__indicator" aria-hidden="true" />
        <RadioGroupRoot
          ref="list"
          class="dk-segmented__list"
          orientation="horizontal"
          :model-value="modelValue"
          :disabled="disabled || undefined"
          :aria-labelledby="label && !hideLabel ? labelId : undefined"
          :aria-label="label && hideLabel ? label : undefined"
          @update:model-value="onValueChange"
        >
          <RadioGroupItem
            v-for="opt in options"
            :key="opt.value"
            :value="opt.value"
            :disabled="(disabled || opt.disabled) || undefined"
            as-child
          >
            <button
              v-ripple="!(disabled || opt.disabled)"
              type="button"
              class="dk-segmented__item dk-press-row"
              :class="{ 'dk-segmented__item--checked': modelValue === opt.value }"
            >
              <DkIcon v-if="opt.icon" :name="opt.icon" :size="14" class="dk-segmented__icon" />
              <span class="dk-segmented__text" :data-label="opt.label">
                <span>{{ opt.label }}</span>
              </span>
            </button>
          </RadioGroupItem>
        </RadioGroupRoot>
      </div>
    </div>

    <DkCompactSelect
      v-if="folded && current"
      show-label
      :disabled="disabled"
      :model-value="modelValue"
      :selected-label="current.label"
      :label="label"
      :options="compactOptions"
      :icon="current.icon || 'sliders'"
      @update:model-value="onValueChange"
    />
  </div>
</template>

<style scoped>
.dk-segmented {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-inline-size: 0;
  max-inline-size: 100%;
}

.dk-segmented--disabled {
  opacity: 0.56;
}

.dk-segmented__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-segmented__viewport {
  overflow: clip;
  min-inline-size: 0;
}

.dk-segmented__viewport--folded {
  block-size: 0;
  visibility: hidden;
}

.dk-segmented__track {
  position: relative;
  isolation: isolate;
  overflow: clip;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-inset);
  min-inline-size: 0;
}

.dk-segmented__indicator {
  position: absolute;
  top: 0;
  left: 0;
  z-index: 0;
  pointer-events: none;
  visibility: hidden;
  border-radius: calc(var(--dk-radius-md) - 2px);
  background: var(--dk-tab-indicator-bg);
  box-shadow: var(--dk-tab-indicator-shadow);
}

.dk-segmented__indicator[data-moving] {
  transition:
    transform 180ms var(--dk-ease-out-smooth),
    width 180ms var(--dk-ease-out-smooth);
}

:root[data-reduced-motion='true'] .dk-segmented__indicator {
  transition: none;
}

@media (prefers-reduced-motion: reduce) {
  .dk-segmented__indicator[data-moving] {
    transition: none;
  }
}

.dk-segmented__list {
  position: relative;
  z-index: 1;
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  min-inline-size: max-content;
}

.dk-segmented__item {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 1 0 auto;
  gap: 5px;
  min-block-size: 30px;
  padding: 5px 8px;
  border: 0;
  border-radius: calc(var(--dk-radius-md) - 2px);
  background: transparent;
  color: var(--md-sys-color-on-surface-variant);
  font: inherit;
  font-size: var(--dk-text-sm);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-tight);
  text-align: center;
  white-space: nowrap;
  cursor: pointer;
  user-select: none;
  transition: color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

.dk-segmented__item:disabled {
  opacity: 0.48;
  cursor: default;
}

.dk-segmented__item--checked {
  --ripple: color-mix(in srgb, var(--md-sys-color-primary) 20%, transparent);
  color: var(--dk-color-primary-strong, var(--md-sys-color-primary));
  font-weight: 640;
}

.dk-segmented__item--checked .dk-segmented__icon {
  color: var(--md-sys-color-primary);
}

@media (hover: hover) {
  .dk-segmented__item:not(:disabled, .dk-segmented__item--checked):hover {
    color: var(--md-sys-color-on-surface);
  }
}

.dk-segmented__text {
  display: inline-grid;
}

.dk-segmented__text > span,
.dk-segmented__text::before {
  grid-area: 1 / 1;
  white-space: nowrap;
}

.dk-segmented__text::before {
  content: attr(data-label);
  visibility: hidden;
  font-weight: 640;
}

@media (forced-colors: active) {
  .dk-segmented__item--checked {
    outline: 2px solid Highlight;
    outline-offset: -2px;
  }
  .dk-segmented__indicator {
    border: 1px solid Highlight;
  }
}
</style>
