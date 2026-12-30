<script setup lang="ts">
import DkIcon from './DkIcon.vue'

withDefaults(
  defineProps<{
    tone?: 'neutral' | 'primary' | 'success' | 'warning' | 'danger' | 'info'
    icon?: string
    size?: 'sm' | 'md'
  }>(),
  {
    tone: 'neutral',
    size: 'md',
  },
)
</script>

<template>
  <span class="dk-badge" :class="[`dk-badge--${tone}`, `dk-badge--${size}`]">
    <DkIcon v-if="icon" :name="icon" :size="size === 'sm' ? 12 : 13" />
    <slot />
  </span>
</template>

<style scoped>
.dk-badge {
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
  gap: 5px;
  border-radius: var(--dk-radius-pill);
  font-weight: var(--dk-weight-semibold);
  font-variant-numeric: tabular-nums;
  vertical-align: middle;
  white-space: nowrap;
  border: none;
  transition:
    background-color var(--dk-duration-fast) var(--dk-ease-out-smooth),
    color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

.dk-badge--sm {
  padding: 2px 8px;
  font-size: var(--dk-text-2xs);
  line-height: 1.4;
}

.dk-badge--md {
  padding: 3px 9px;
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-snug);
}

.dk-badge--neutral {
  background: var(--md-sys-color-surface-container-high);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-badge--primary {
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
}

.dk-badge--success {
  background: var(--dk-color-success-container);
  color: var(--dk-color-success);
}

.dk-badge--warning {
  background: var(--dk-color-warning-container);
  color: var(--dk-color-warning);
}

.dk-badge--danger {
  background: var(--md-sys-color-error-container);
  color: var(--md-sys-color-on-error-container);
}

.dk-badge--info {
  background: var(--dk-color-info-container);
  color: var(--dk-color-info);
}
</style>
