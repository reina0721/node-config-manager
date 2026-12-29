<script setup lang="ts">
import { nextTick, ref, useId, watchPostEffect } from 'vue'
import { vRipple } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    name: string
    value: string
    modelValue: string
    label?: string
    disabled?: boolean
  }>(),
  {
    label: undefined,
    disabled: false,
  },
)

const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const labelId = useId()
const inputEl = ref<HTMLInputElement | null>(null)

watchPostEffect(() => {
  if (inputEl.value) {
    inputEl.value.checked = props.modelValue === props.value
  }
})

async function onChange() {
  if (props.disabled) return
  emit('update:modelValue', props.value)
  await nextTick()
  if (inputEl.value) {
    inputEl.value.checked = props.modelValue === props.value
  }
}
</script>

<template>
  <label
    v-ripple="!disabled"
    class="dk-radio dk-press-row"
    :class="{
      'dk-radio--checked': modelValue === value,
      'dk-radio--disabled': disabled,
    }"
  >
    <span class="dk-radio__box">
      <input
        ref="inputEl"
        type="radio"
        class="dk-radio__input"
        data-dk-primary-input
        :name="name"
        :value="value"
        :checked="modelValue === value"
        :disabled="disabled || undefined"
        :aria-labelledby="labelId"
        @change="onChange"
      />
      <span class="dk-radio__visual" :data-checked="modelValue === value ? 'true' : undefined" aria-hidden="true">
        <span class="dk-radio__dot" />
      </span>
    </span>
    <span :id="labelId" class="dk-radio__label"><slot>{{ label }}</slot></span>
  </label>
</template>

<style scoped>
.dk-radio {
  --ripple: color-mix(in srgb, var(--md-sys-color-primary) 16%, transparent);
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 10px;
  min-height: 34px;
  padding-inline: 8px;
  border-radius: var(--dk-radius-md);
  cursor: pointer;
  user-select: none;
}

.dk-radio--disabled {
  opacity: 0.48;
  cursor: default;
}

.dk-radio__box {
  position: relative;
  display: inline-grid;
  place-items: center;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
}

.dk-radio__input {
  position: absolute;
  inset: -4px;
  margin: 0;
  opacity: 0;
  cursor: inherit;
}

/* Radio circularity is an inherent control identifier preserved even in sharp mode. */
.dk-radio__visual {
  display: inline-grid;
  place-items: center;
  width: 18px;
  height: 18px;
  border-radius: 999px;
  background: var(--dk-surface-field);
  box-shadow: inset 0 0 0 1.5px var(--md-sys-color-outline);
  pointer-events: none;
  transition:
    box-shadow 140ms var(--dk-ease-out-smooth),
    background-color 140ms var(--dk-ease-out-smooth),
    scale 110ms var(--dk-ease-out-smooth);
}

.dk-radio__visual[data-checked='true'] {
  background: color-mix(in srgb, var(--md-sys-color-primary) 10%, var(--dk-surface-card));
  box-shadow: inset 0 0 0 1.75px var(--md-sys-color-primary);
}

.dk-radio:not(.dk-radio--disabled):active .dk-radio__visual,
.dk-radio[data-dk-pressed]:not(.dk-radio--disabled) .dk-radio__visual {
  scale: 0.92;
}

.dk-radio__dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  background: var(--md-sys-color-primary);
  scale: 0;
  transition: scale 140ms var(--dk-ease-out-back);
}

.dk-radio__visual[data-checked='true'] .dk-radio__dot {
  scale: 1;
}

@media (hover: hover) {
  .dk-radio:not(.dk-radio--disabled):hover {
    background: var(--dk-surface-subtle);
  }
  .dk-radio:not(.dk-radio--disabled):hover .dk-radio__visual:not([data-checked='true']) {
    box-shadow: inset 0 0 0 1.5px var(--md-sys-color-primary);
  }
}

.dk-radio__input:focus-visible:not([data-dk-pointer-focus]) + .dk-radio__visual {
  outline: 2px solid var(--md-sys-color-primary);
  outline-offset: 2px;
}

.dk-radio__label {
  display: contents;
}

@media (forced-colors: active) {
  .dk-radio__visual {
    border: 1px solid CanvasText;
  }
  .dk-radio__dot {
    background: Highlight;
  }
}
</style>
