<script setup lang="ts">
import DkSpinner from '../feedback/DkSpinner.vue'

withDefaults(
  defineProps<{
    label?: string
    showLabel?: boolean
    direction?: 'column' | 'row'
    gap?: 'xs' | 'sm' | 'md' | 'lg'
  }>(),
  {
    label: undefined,
    showLabel: false,
    direction: 'column',
    gap: 'md',
  },
)
</script>

<template>
  <div
    class="dk-skeleton-group"
    :class="[`dk-skeleton-group--${direction}`, `dk-skeleton-group--gap-${gap}`]"
    :role="label ? 'status' : undefined"
    :aria-busy="label ? 'true' : undefined"
    :aria-hidden="label ? undefined : 'true'"
  >
    <div v-if="label && showLabel" class="dk-skeleton-group__caption">
      <DkSpinner :size="13" />
      <span>{{ label }}</span>
    </div>
    <span v-else-if="label" class="dk-skeleton-group__sr">{{ label }}</span>
    <slot />
  </div>
</template>

<style scoped>
.dk-skeleton-group {
  position: relative;
  display: flex;
  min-inline-size: 0;
}

.dk-skeleton-group--column {
  flex-direction: column;
}

.dk-skeleton-group--row {
  flex-direction: row;
  align-items: center;
}

.dk-skeleton-group--gap-xs { gap: var(--dk-space-1, 4px); }
.dk-skeleton-group--gap-sm { gap: var(--dk-space-2, 8px); }
.dk-skeleton-group--gap-md { gap: var(--dk-section-gap, 14px); }
.dk-skeleton-group--gap-lg { gap: var(--dk-layout-gap, 18px); }

.dk-skeleton-group__caption {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-skeleton-group__sr {
  position: absolute;
  inline-size: 1px;
  block-size: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
  border: 0;
}
</style>
