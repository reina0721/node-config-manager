<script setup lang="ts">
import { useId } from 'vue'
import { SwitchRoot, SwitchThumb } from '../overlays-adapter/index.ts'

withDefaults(
  defineProps<{
    modelValue: boolean
    label?: string
    description?: string
    ariaLabel?: string
    disabled?: boolean
    justify?: 'start' | 'between'
  }>(),
  {
    disabled: false,
    justify: 'start',
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: boolean]
}>()

const switchId = useId()
</script>

<template>
  <div
    class="dk-switch"
    :class="[
      `dk-switch--${justify}`,
      { 'dk-switch--disabled': disabled },
    ]"
  >
    <div v-if="justify === 'between' && (label || description)" class="dk-switch__copy">
      <label v-if="label" :for="switchId" class="dk-switch__label">{{ label }}</label>
      <span v-if="description" class="dk-switch__desc">{{ description }}</span>
    </div>

    <SwitchRoot
      :id="switchId"
      class="dk-switch__track"
      :model-value="modelValue"
      :disabled="disabled || undefined"
      :aria-label="ariaLabel ?? label"
      @update:model-value="val => emit('update:modelValue', Boolean(val))"
    >
      <SwitchThumb class="dk-switch__thumb" />
    </SwitchRoot>

    <label v-if="justify === 'start' && label" :for="switchId" class="dk-switch__label">
      {{ label }}
    </label>
  </div>
</template>

<style scoped>
.dk-switch {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  min-height: 32px;
  user-select: none;
}

.dk-switch--between {
  display: flex;
  width: 100%;
  justify-content: space-between;
  gap: 14px;
  padding: 6px 0;
}

.dk-switch--disabled {
  opacity: 0.48;
}

.dk-switch__copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.dk-switch__track {
  position: relative;
  display: inline-flex;
  align-items: center;
  width: 36px;
  height: 20px;
  padding: 2px;
  flex-shrink: 0;
  border: 0;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-surface-container-highest);
  box-shadow: inset 0 0 0 1px var(--md-sys-color-outline-variant);
  cursor: pointer;
  transition:
    background-color 150ms var(--dk-ease-out-smooth),
    box-shadow 150ms var(--dk-ease-out-smooth);
}

.dk-switch__track[data-state='checked'] {
  background: var(--md-sys-color-primary);
  box-shadow: inset 0 0 0 1px var(--md-sys-color-primary);
}

.dk-switch__track:disabled {
  cursor: default;
}

@media (hover: hover) {
  .dk-switch__track:not(:disabled):hover[data-state='unchecked'] {
    box-shadow: inset 0 0 0 1.25px var(--md-sys-color-outline);
  }
  .dk-switch__track:not(:disabled):hover[data-state='checked'] {
    background: var(--dk-color-primary-hover, var(--md-sys-color-primary));
  }
}

.dk-switch__track:focus-visible:not([data-dk-pointer-restored]) {
  outline: 2px solid var(--md-sys-color-primary);
  outline-offset: 2px;
}

.dk-switch__thumb {
  display: block;
  width: 16px;
  height: 16px;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-on-primary);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.22);
  pointer-events: none;
  transition:
    transform 160ms var(--dk-ease-out-smooth),
    width 130ms var(--dk-ease-out-expo),
    background-color 150ms var(--dk-ease-out-smooth);
}

:root[data-theme='dark'] .dk-switch__track[data-state='unchecked'] .dk-switch__thumb {
  background: var(--md-sys-color-on-surface-variant);
}

.dk-switch__track[data-state='checked'] .dk-switch__thumb {
  transform: translateX(16px);
  background: var(--md-sys-color-on-primary);
}

.dk-switch__track:not(:disabled):active .dk-switch__thumb {
  width: 19px;
}

.dk-switch__track[data-state='checked']:not(:disabled):active .dk-switch__thumb {
  transform: translateX(13px);
}

.dk-switch__label {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface);
  cursor: pointer;
}

.dk-switch--disabled .dk-switch__label {
  cursor: default;
}

.dk-switch__desc {
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-normal);
  color: var(--md-sys-color-on-surface-variant);
}

@media (forced-colors: active) {
  .dk-switch__track {
    border: 1px solid CanvasText;
  }
  .dk-switch__thumb {
    background: CanvasText;
  }
}
</style>
