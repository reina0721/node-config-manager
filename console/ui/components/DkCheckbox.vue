<script setup lang="ts">
import { nextTick, ref, watchPostEffect } from 'vue'
import DkIcon from './DkIcon.vue'

const props = withDefaults(
  defineProps<{
    modelValue: boolean
    indeterminate?: boolean
    label?: string
    ariaLabel?: string
    disabled?: boolean
  }>(),
  {
    indeterminate: false,
    disabled: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: boolean]
}>()

const inputEl = ref<HTMLInputElement | null>(null)

watchPostEffect(() => {
  const el = inputEl.value
  if (!el) return
  el.checked = props.modelValue
  el.indeterminate = props.indeterminate && !props.modelValue
})

async function onChange(event: Event) {
  const target = event.currentTarget as HTMLInputElement
  emit('update:modelValue', target.checked)
  await nextTick()
  target.checked = props.modelValue
  target.indeterminate = props.indeterminate && !props.modelValue
}
</script>

<template>
  <label class="dk-checkbox" :class="{ 'dk-checkbox--disabled': disabled }" @click.stop>
    <span class="dk-checkbox__box">
      <input
        ref="inputEl"
        type="checkbox"
        class="dk-checkbox__input"
        :aria-label="ariaLabel ?? label"
        :checked="modelValue"
        :disabled="disabled || undefined"
        @change="onChange"
      />
      <span class="dk-checkbox__visual" :data-state="indeterminate && !modelValue ? 'indeterminate' : modelValue ? 'checked' : 'unchecked'" aria-hidden="true">
        <span v-if="indeterminate && !modelValue" class="dk-checkbox__dash" />
        <DkIcon v-else-if="modelValue" name="check" :size="13" :stroke-width="2.6" />
      </span>
    </span>
    <span v-if="label" class="dk-checkbox__label">{{ label }}</span>
  </label>
</template>

<style scoped>
.dk-checkbox {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  user-select: none;
}

.dk-checkbox--disabled {
  opacity: 0.48;
  cursor: default;
}

.dk-checkbox__box {
  position: relative;
  display: inline-grid;
  place-items: center;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
}

.dk-checkbox__input {
  position: absolute;
  inset: -4px;
  margin: 0;
  opacity: 0;
  cursor: inherit;
}

.dk-checkbox__visual {
  display: inline-grid;
  place-items: center;
  width: 18px;
  height: 18px;
  border-radius: calc(5px * var(--dk-radius-scale));
  background: var(--dk-surface-field);
  box-shadow: inset 0 0 0 1.5px var(--md-sys-color-outline);
  color: var(--md-sys-color-on-primary);
  pointer-events: none;
  transition:
    background-color 140ms var(--dk-ease-out-smooth),
    box-shadow 140ms var(--dk-ease-out-smooth),
    scale 110ms var(--dk-ease-out-smooth);
}

.dk-checkbox__visual[data-state='checked'],
.dk-checkbox__visual[data-state='indeterminate'] {
  background: var(--md-sys-color-primary);
  box-shadow: inset 0 0 0 1.5px var(--md-sys-color-primary);
}

.dk-checkbox__dash {
  width: 9px;
  height: 2px;
  border-radius: 1px;
  background: currentColor;
}

@media (hover: hover) {
  .dk-checkbox:not(.dk-checkbox--disabled):hover .dk-checkbox__visual[data-state='unchecked'] {
    box-shadow: inset 0 0 0 1.5px var(--md-sys-color-primary);
    background: color-mix(in srgb, var(--md-sys-color-primary) 7%, var(--dk-surface-field));
  }
}

.dk-checkbox__input:focus-visible:not([data-dk-pointer-focus]) + .dk-checkbox__visual {
  outline: 2px solid var(--md-sys-color-primary);
  outline-offset: 2px;
}

.dk-checkbox__input:active:not(:disabled) + .dk-checkbox__visual {
  scale: 0.92;
}

.dk-checkbox__label {
  font-size: var(--dk-text-body);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface);
}

@media (forced-colors: active) {
  .dk-checkbox__visual {
    border: 1px solid CanvasText;
  }
}
</style>
