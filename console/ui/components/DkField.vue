<script setup lang="ts">
import { computed, getCurrentInstance, nextTick, ref, useId } from 'vue'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import DkDateField from './DkDateField.vue'
import DkFieldAction from './DkFieldAction.vue'
import { useInlineToolbar } from './toolbar-context.ts'

const props = withDefaults(
  defineProps<{
    modelValue?: string | number | null
    clearLabel?: string
    label?: string
    ariaLabel?: string
    id?: string
    name?: string
    placeholder?: string
    type?: 'text' | 'password' | 'email' | 'number' | 'search' | 'url' | 'textarea' | 'date' | 'datetime-local'
    rows?: number
    disabled?: boolean
    readonly?: boolean
    required?: boolean
    error?: string
    supportingText?: string
    maxlength?: number
    min?: string | number
    max?: string | number
    step?: string | number
    autocomplete?: string
    variant?: 'filled' | 'outlined'
    appearance?: 'search'
    inline?: boolean
  }>(),
  {
    modelValue: '',
    type: 'text',
    rows: 3,
    disabled: false,
    readonly: false,
    required: false,
    variant: 'filled',
    inline: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: string]
  enter: []
}>()

const inToolbar = useInlineToolbar()
const isCommandSearch = computed(() => props.appearance === 'search' && props.variant === 'filled')
const inlineLayout = computed(() => !isCommandSearch.value && (props.inline || inToolbar))
const dateType = computed(() => (props.type === 'date' || props.type === 'datetime-local' ? props.type : undefined))

const dateField = ref<InstanceType<typeof DkDateField> | null>(null)
const control = ref<HTMLInputElement | HTMLTextAreaElement | null>(null)
const focused = ref(false)
const labels = useControlLabels()
const generatedId = useId()
const controlId = computed(() => props.id ?? generatedId)
const stringValue = computed(() => String(props.modelValue ?? ''))
const populated = computed(() => stringValue.value.length > 0)
const canClear = computed(() => props.type === 'search' && populated.value && !props.disabled && !props.readonly)
const showTopLabel = computed(() => Boolean(props.label && !inlineLayout.value && !isCommandSearch.value))
const effectivePlaceholder = computed(() => {
  if (isCommandSearch.value) {
    return focused.value || !props.label ? props.placeholder : undefined
  }
  if (inlineLayout.value) {
    return props.placeholder || props.label
  }
  return props.placeholder
})
const resolvedAriaLabel = computed(() => {
  if (props.ariaLabel) return props.ariaLabel
  if (showTopLabel.value || isCommandSearch.value) return props.label ? undefined : props.placeholder
  return props.label || props.placeholder || undefined
})
const hintText = computed(() => props.error || props.supportingText)

async function focus() {
  if (dateType.value) {
    dateField.value?.focus()
    return
  }
  await nextTick()
  control.value?.focus()
}

defineExpose({ focus })

function onInput(ev: Event) {
  const target = ev.target as HTMLInputElement | HTMLTextAreaElement
  emit('update:modelValue', target.value ?? '')
}

function clearSearch() {
  if (!canClear.value) return
  emit('update:modelValue', '')
  void focus()
}

function onSurfaceMouseDown(ev: MouseEvent) {
  if (props.disabled) return
  if (ev.target === ev.currentTarget) {
    ev.preventDefault()
    control.value?.focus()
  }
}

const instance = getCurrentInstance()
let composing = false
let compositionEndedAt = -Infinity

function onCompositionStart() {
  composing = true
}

function onCompositionEnd() {
  composing = false
  compositionEndedAt = performance.now()
}

function onKeyDown(ev: KeyboardEvent) {
  if (ev.key !== 'Enter' || props.type === 'textarea') return
  if (ev.isComposing || ev.keyCode === 229) return
  if (composing || performance.now() - compositionEndedAt < 24) {
    ev.preventDefault()
    return
  }
  if (ev.target instanceof HTMLInputElement || ev.composedPath().some(node => node instanceof HTMLInputElement)) {
    const listeners = instance?.vnode.props
    if (listeners?.onEnter || listeners?.onEnterOnce) ev.preventDefault()
    emit('enter')
  }
}
</script>

<template>
  <div
    class="dk-field"
    :class="[
      `dk-field--${variant}`,
      {
        'dk-field--search-bar': isCommandSearch,
        'dk-field--inline': inlineLayout,
        'dk-field--invalid': Boolean(error),
        'dk-field--disabled': disabled,
      },
    ]"
    :data-dk-search="type === 'search' ? '' : undefined"
  >
    <DkDateField
      v-if="dateType"
      :id="controlId"
      :key="dateType"
      ref="dateField"
      :type="dateType"
      :variant="variant"
      :model-value="modelValue"
      :name="name"
      :label="inlineLayout ? undefined : label"
      :aria-label="ariaLabel || (inlineLayout ? label : undefined)"
      :disabled="disabled"
      :readonly="readonly"
      :required="required"
      :error="error"
      :supporting-text="supportingText"
      :min="min"
      :max="max"
      :step="step"
      @update:model-value="emit('update:modelValue', $event)"
      @enter="emit('enter')"
    />

    <template v-else>
      <label v-if="showTopLabel" :id="`${controlId}-label`" :for="controlId" class="dk-field__label">
        {{ label }}
      </label>

      <div
        class="dk-field__surface"
        :class="{
          'dk-field__surface--focused': focused,
          'dk-field__surface--populated': populated,
          'dk-field__surface--textarea': type === 'textarea',
        }"
        :data-populated="populated ? '' : undefined"
        :data-focused="focused ? '' : undefined"
        @mousedown="onSurfaceMouseDown"
      >
        <label
          v-if="isCommandSearch && label"
          :id="`${controlId}-label`"
          :for="controlId"
          class="dk-field__search-label"
          :class="{ 'dk-field__search-label--floated': focused || populated }"
        >
          {{ label }}
        </label>

        <textarea
          v-if="type === 'textarea'"
          :id="controlId"
          ref="control"
          class="dk-field__control dk-field__control--textarea"
          :name="name"
          :rows="rows"
          :value="stringValue"
          :placeholder="effectivePlaceholder"
          :aria-label="resolvedAriaLabel"
          :aria-labelledby="showTopLabel ? `${controlId}-label` : undefined"
          :aria-invalid="error ? 'true' : undefined"
          :aria-describedby="hintText ? `${controlId}-hint` : undefined"
          :disabled="disabled || undefined"
          :readonly="readonly || undefined"
          :required="required || undefined"
          :maxlength="maxlength"
          :autocomplete="autocomplete"
          @focus="focused = true"
          @blur="focused = false"
          @compositionstart="onCompositionStart"
          @compositionend="onCompositionEnd"
          @input="onInput"
          @keydown="onKeyDown"
        />

        <input
          v-else
          :id="controlId"
          ref="control"
          class="dk-field__control"
          :class="{ 'dk-field__control--no-spin': type === 'number' }"
          :type="type"
          :name="name"
          :value="stringValue"
          :placeholder="effectivePlaceholder"
          :aria-label="resolvedAriaLabel"
          :aria-labelledby="(showTopLabel || (isCommandSearch && label)) && !ariaLabel ? `${controlId}-label` : undefined"
          :aria-invalid="error ? 'true' : undefined"
          :aria-describedby="hintText ? `${controlId}-hint` : undefined"
          :disabled="disabled || undefined"
          :readonly="readonly || undefined"
          :required="required || undefined"
          :maxlength="maxlength"
          :min="min"
          :max="max"
          :step="step"
          :autocomplete="autocomplete"
          @focus="focused = true"
          @blur="focused = false"
          @compositionstart="onCompositionStart"
          @compositionend="onCompositionEnd"
          @input="onInput"
          @keydown="onKeyDown"
        />

        <span v-if="canClear || $slots.trailing" class="dk-field__trailing">
          <DkFieldAction
            v-if="canClear"
            class="dk-field__clear"
            icon="x"
            :label="clearLabel || [labels.clear, ariaLabel || label || placeholder].filter(Boolean).join(' · ')"
            @click="clearSearch"
          />
          <slot name="trailing" />
        </span>

        <span class="dk-field__indicator" aria-hidden="true" />
      </div>

      <p v-if="hintText" :id="`${controlId}-hint`" class="dk-field__hint">
        {{ hintText }}
      </p>
    </template>
  </div>
</template>

<style scoped>
.dk-field {
  display: flex;
  flex-direction: column;
  width: 100%;
  min-width: 0;
  gap: 5px;
}

.dk-field--inline {
  width: auto;
  flex: 1 1 160px;
}

.dk-field__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface-variant);
  user-select: none;
}

.dk-field__surface {
  position: relative;
  display: flex;
  align-items: center;
  min-width: 0;
  min-block-size: var(--dk-control-height);
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-field);
  color: var(--md-sys-color-on-surface);
  transition:
    background-color 140ms var(--dk-ease-out-smooth),
    box-shadow 140ms var(--dk-ease-out-smooth);
}

.dk-field--outlined .dk-field__surface {
  background: transparent;
  box-shadow: inset 0 0 0 1px var(--md-sys-color-outline);
}

@media (hover: hover) {
  .dk-field:not(.dk-field--disabled, .dk-field--search-bar) .dk-field__surface:not(.dk-field__surface--focused):hover {
    background: color-mix(in srgb, var(--md-sys-color-on-surface) 4%, var(--dk-surface-field));
  }
  .dk-field--outlined:not(.dk-field--disabled) .dk-field__surface:not(.dk-field__surface--focused):hover {
    background: transparent;
    box-shadow: inset 0 0 0 1px var(--md-sys-color-on-surface);
  }
}

.dk-field--outlined .dk-field__surface--focused {
  box-shadow: inset 0 0 0 2px var(--md-sys-color-primary);
}

.dk-field--invalid .dk-field__surface {
  box-shadow: inset 0 0 0 1px var(--md-sys-color-error);
}

.dk-field--disabled .dk-field__surface {
  opacity: 0.56;
}

.dk-field__control {
  flex: 1 1 auto;
  min-width: 0;
  width: 100%;
  block-size: var(--dk-control-height);
  padding: 0 12px;
  border: 0;
  outline: none;
  background: transparent;
  color: inherit;
  font: inherit;
  font-size: var(--dk-text-body);
  line-height: 20px;
}

.dk-field__control::placeholder {
  color: color-mix(in srgb, var(--md-sys-color-on-surface-variant) 78%, transparent);
}

.dk-field__control:disabled {
  cursor: default;
}

.dk-field__control::-webkit-search-cancel-button,
.dk-field__control::-webkit-search-decoration {
  display: none;
  -webkit-appearance: none;
  appearance: none;
}

.dk-field__control--no-spin {
  -moz-appearance: textfield;
  appearance: textfield;
}

.dk-field__control--no-spin::-webkit-outer-spin-button,
.dk-field__control--no-spin::-webkit-inner-spin-button {
  -webkit-appearance: none;
  margin: 0;
}

.dk-field__surface--textarea {
  align-items: stretch;
  min-block-size: auto;
}

.dk-field__control--textarea {
  block-size: auto;
  min-block-size: calc(var(--dk-control-height) * 1.9);
  padding: 9px 12px;
  resize: vertical;
  line-height: 1.5;
}

.dk-field__trailing {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

/* Clipped bottom focus indicator matching rounded lower corners without touching helper text */
.dk-field__indicator {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  overflow: clip;
  pointer-events: none;
}

.dk-field--outlined .dk-field__indicator {
  display: none;
}

.dk-field__indicator::before,
.dk-field__indicator::after {
  content: '';
  position: absolute;
  inset-inline: 0;
  bottom: 0;
  border-bottom: 0 solid transparent;
}

.dk-field__indicator::after {
  border-bottom: 2px solid var(--md-sys-color-primary);
  transform: scaleX(0);
  transform-origin: center;
  transition: transform 220ms cubic-bezier(0.19, 1, 0.22, 1);
}

.dk-field--invalid .dk-field__indicator::after {
  border-bottom-color: var(--md-sys-color-error);
  transform: scaleX(1);
}

.dk-field__surface--focused .dk-field__indicator::after {
  transform: scaleX(1);
}

.dk-field__hint {
  margin: 0;
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-field--invalid .dk-field__hint {
  color: var(--md-sys-color-error);
}

/* Command palette full-bleed 44px KIRAKIRA search bar */
.dk-field--search-bar {
  gap: 0;
  --dk-field-action-size: 44px;
}

.dk-field--search-bar .dk-field__surface {
  block-size: 44px;
  min-block-size: 44px;
  border-radius: var(--dk-search-field-radius, calc(6px * var(--dk-radius-scale)));
  background: light-dark(rgb(0 0 0 / 2%), rgb(255 255 255 / 5%));
  box-shadow: inset 0 4px 4px rgb(0 0 0 / 4%);
  cursor: text;
}

.dk-field--search-bar .dk-field__indicator::before {
  border-bottom: 2px solid color-mix(in srgb, var(--md-sys-color-on-surface-variant) 36%, transparent);
}

.dk-field--search-bar .dk-field__control {
  block-size: 20px;
  margin: 19px 8px 5px 12px;
  padding: 0;
  font-size: var(--dk-text-subhead);
  line-height: 20px;
}

.dk-field__search-label {
  position: absolute;
  inset-inline-start: 12px;
  top: 12px;
  font-size: var(--dk-text-subhead);
  line-height: 20px;
  color: var(--md-sys-color-on-surface-variant);
  pointer-events: none;
  transform-origin: left top;
  transition:
    top var(--dk-duration-fast) var(--dk-ease-out-smooth),
    font-size var(--dk-duration-fast) var(--dk-ease-out-smooth),
    line-height var(--dk-duration-fast) var(--dk-ease-out-smooth),
    color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

.dk-field__search-label--floated {
  top: 5px;
  font-size: var(--dk-text-3xs);
  line-height: 14px;
  color: var(--md-sys-color-primary);
}

@media (forced-colors: active) {
  .dk-field__surface {
    border: 1px solid CanvasText;
  }
}
</style>
