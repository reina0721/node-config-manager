<script setup lang="ts">
import { vRipple } from '../motion-ripple/directive.ts'
import DkIcon from './DkIcon.vue'

withDefaults(defineProps<{ icon: string; label: string; disabled?: boolean; primary?: boolean }>(), { disabled: false })
</script>

<template>
  <button
    v-ripple class="dk-field-action dk-press-actuator" :class="{ 'dk-field-action--primary': primary }"
    type="button" :aria-label="label" :disabled="disabled"
  >
    <DkIcon :name="icon" :size="primary ? 20 : 16" />
  </button>
</template>

<style scoped>
.dk-field-action {
  display: inline-grid;
  place-items: center;
  flex: none;
  inline-size: var(--dk-field-action-size, var(--dk-control-height));
  block-size: var(--dk-field-action-size, var(--dk-control-height));
  padding: 0;
  border: 0;
  border-radius: 0;
  background: transparent;
  color: var(--md-sys-color-on-surface-variant);
  cursor: pointer;
  transition: background-color 120ms var(--dk-ease-out-smooth), color 120ms var(--dk-ease-out-smooth);
}
.dk-field-action--primary {
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-primary);
}
.dk-field-action:not(:disabled):hover { background: var(--md-sys-color-surface-container-high); }
.dk-field-action--primary:not(:disabled):hover {
  background: color-mix(in srgb, var(--md-sys-color-primary) 16%, var(--md-sys-color-primary-container));
}
.dk-field-action:focus-visible { outline: 2px solid var(--md-sys-color-primary); outline-offset: -3px; }
.dk-field-action:disabled { opacity: .5; cursor: default; }
</style>
