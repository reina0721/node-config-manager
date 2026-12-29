<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import {
  markOverlayFocusRestorationWindow,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectItemText,
  SelectPortal,
  SelectRoot,
  SelectTrigger,
  SelectViewport,
} from '../overlays-adapter/index.ts'
import { overlayPortalTarget } from '../overlays-adapter/portal-target.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import DkCompactSelect from './DkCompactSelect.vue'
import DkIcon from './DkIcon.vue'
import type { SelectOption } from './select-option.ts'
import { useInlineToolbar } from './toolbar-context.ts'

export type { SelectOption } from './select-option.ts'

const EMPTY_OPTION_SENTINEL = '__dk_select_empty__'

function encodeOptionValue(raw: string): string {
  return raw === '' ? EMPTY_OPTION_SENTINEL : raw
}

function decodeOptionValue(encoded: string): string {
  return encoded === EMPTY_OPTION_SENTINEL ? '' : encoded
}

const props = withDefaults(
  defineProps<{
    appearance?: 'compact'
    icon?: string
    modelValue?: string
    label?: string
    ariaLabel?: string
    options: readonly SelectOption[]
    placeholder?: string
    disabled?: boolean
    inline?: boolean
  }>(),
  {
    modelValue: '',
    disabled: false,
    inline: false,
  },
)

const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const inToolbar = useInlineToolbar()
const inlineLayout = computed(() => props.inline || inToolbar)
const controlId = useId()

const normalizedOptions = computed<readonly SelectOption[]>(() => {
  if (props.placeholder && !props.options.some(option => option.value === '')) {
    return [{ value: '', label: props.placeholder }, ...props.options]
  }
  return props.options
})

const selectedOption = computed(() =>
  normalizedOptions.value.find(option => option.value === props.modelValue),
)
const selectedLabel = computed(() => selectedOption.value?.label ?? props.placeholder ?? '')
const encodedModel = computed(() => encodeOptionValue(props.modelValue))
const showTopLabel = computed(() => Boolean(props.label && !inlineLayout.value))

const trigger = ref<{ $el?: HTMLElement } | HTMLElement | null>(null)
const portal = ref<HTMLElement | string>('body')
const menuOpen = ref(false)

function resolveTriggerEl(): HTMLElement | null {
  const raw = trigger.value
  if (raw instanceof HTMLElement) return raw
  return raw?.$el instanceof HTMLElement ? raw.$el : null
}

function onOpenChange(next: boolean) {
  menuOpen.value = next
  if (next) {
    portal.value = overlayPortalTarget(resolveTriggerEl())
  } else {
    markOverlayFocusRestorationWindow()
  }
}

function onValueChange(encoded: unknown) {
  if (typeof encoded !== 'string') return
  const decoded = decodeOptionValue(encoded)
  if (decoded !== props.modelValue) {
    emit('update:modelValue', decoded)
  }
}
</script>

<template>
  <DkCompactSelect
    v-if="appearance === 'compact'"
    :model-value="modelValue"
    :options="normalizedOptions"
    :label="label"
    :icon="icon"
    :selected-label="selectedLabel"
    :disabled="disabled"
    @update:model-value="emit('update:modelValue', $event)"
  />

  <div
    v-else
    class="dk-select"
    :class="{
      'dk-select--inline': inlineLayout,
      'dk-select--labeled': showTopLabel,
      'dk-select--disabled': disabled,
    }"
    :data-value="modelValue"
    :data-display-text="selectedLabel"
  >
    <label v-if="showTopLabel" :id="`${controlId}-label`" :for="controlId" class="dk-select__label">
      {{ label }}
    </label>

    <SelectRoot
      :open="menuOpen"
      :model-value="encodedModel"
      :disabled="disabled || undefined"
      @update:open="onOpenChange"
      @update:model-value="onValueChange"
    >
      <SelectTrigger
        :id="controlId"
        as-child
        :aria-label="ariaLabel || (showTopLabel ? undefined : (label || placeholder || selectedLabel || undefined))"
        :aria-labelledby="showTopLabel && !ariaLabel ? `${controlId}-label` : undefined"
      >
        <button
          ref="trigger"
          v-ripple="!disabled"
          type="button"
          class="dk-select__trigger dk-press-row"
        >
          <span class="dk-select__content">
            <span v-if="inlineLayout && label" class="dk-select__prefix">{{ label }}:</span>
            <span
              v-if="selectedOption?.swatch"
              class="dk-select__swatch"
              :style="{ backgroundColor: selectedOption.swatch }"
              aria-hidden="true"
            />
            <span class="dk-select__value">{{ selectedLabel }}</span>
          </span>
          <DkIcon name="chevron-down" :size="14" class="dk-select__chevron" />
          <span class="dk-select__indicator" aria-hidden="true" />
        </button>
      </SelectTrigger>

      <SelectPortal :to="portal">
        <SelectContent
          class="dk-select-menu"
          position="popper"
          :body-lock="false"
          :side-offset="6"
          :collision-padding="8"
          :aria-label="ariaLabel || label || placeholder || undefined"
          @close-auto-focus="markOverlayFocusRestorationWindow()"
        >
          <SelectViewport class="dk-select-viewport">
            <SelectItem
              v-for="opt in normalizedOptions"
              :key="encodeOptionValue(opt.value)"
              as-child
              :value="encodeOptionValue(opt.value)"
              :data-value="opt.value"
              :disabled="opt.disabled || undefined"
              :text-value="opt.label"
            >
              <div v-ripple="!opt.disabled" class="dk-select-menu__option dk-press-row">
                <span class="dk-select__option-main">
                  <span
                    v-if="opt.swatch"
                    class="dk-select__swatch"
                    :style="{ backgroundColor: opt.swatch }"
                    aria-hidden="true"
                  />
                  <SelectItemText>{{ opt.label }}</SelectItemText>
                </span>
                <SelectItemIndicator>
                  <DkIcon name="check" :size="15" />
                </SelectItemIndicator>
              </div>
            </SelectItem>
          </SelectViewport>
        </SelectContent>
      </SelectPortal>
    </SelectRoot>
  </div>
</template>

<style scoped>
.dk-select {
  display: flex;
  flex-direction: column;
  min-width: 132px;
  max-width: 100%;
  gap: 5px;
}

.dk-select--inline {
  display: inline-flex;
  flex-direction: row;
  width: auto;
  min-width: 118px;
}

.dk-select__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface-variant);
  user-select: none;
}

.dk-select__trigger {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  min-width: 0;
  block-size: var(--dk-control-height);
  min-block-size: var(--dk-control-height);
  padding: 0 10px 0 12px;
  border: 0;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-field);
  color: var(--md-sys-color-on-surface);
  font: inherit;
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-regular);
  line-height: var(--dk-leading-snug);
  text-align: start;
  cursor: pointer;
}

@media (hover: hover) {
  .dk-select__trigger:not(:disabled):hover {
    background: color-mix(in srgb, var(--md-sys-color-on-surface) 4%, var(--dk-surface-field));
  }
}

.dk-select__trigger:disabled {
  opacity: 0.56;
  cursor: default;
}

.dk-select__trigger:focus-visible {
  outline: none;
}

.dk-select__content {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex: 1 1 auto;
}

.dk-select__prefix {
  color: var(--md-sys-color-on-surface-variant);
  font-weight: 500;
  white-space: nowrap;
  flex-shrink: 0;
}

.dk-select__value {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-select__option-main {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.dk-select__swatch {
  width: 12px;
  height: 12px;
  border-radius: 999px;
  flex-shrink: 0;
  box-shadow: inset 0 0 0 1px rgba(0, 0, 0, 0.14);
}

.dk-select__chevron {
  flex-shrink: 0;
  color: var(--md-sys-color-on-surface-variant);
  transition: rotate 150ms var(--dk-ease-out-smooth);
}

.dk-select__trigger[data-state='open'] .dk-select__chevron {
  rotate: 180deg;
}

.dk-select__indicator {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  overflow: clip;
  pointer-events: none;
}

.dk-select__indicator::after {
  content: '';
  position: absolute;
  inset-inline: 0;
  bottom: 0;
  border-bottom: 2px solid var(--md-sys-color-primary);
  transform: scaleX(0);
  transform-origin: center;
  transition: transform 200ms cubic-bezier(0.19, 1, 0.22, 1);
}

.dk-select__trigger:is(:focus-visible:not([data-dk-pointer-restored], [data-dk-pointer-focus]), [data-state='open']) .dk-select__indicator::after {
  transform: scaleX(1);
}

@media (forced-colors: active) {
  .dk-select__trigger {
    border: 1px solid CanvasText;
  }
}
</style>
