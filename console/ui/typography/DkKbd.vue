<script setup lang="ts">
withDefaults(
  defineProps<{
    size?: 'xs' | 'sm'
  }>(),
  {
    size: 'sm',
  },
)
</script>

<template>
  <kbd class="dk-kbd" :class="`dk-kbd--${size}`">
    <slot />
  </kbd>
</template>

<style scoped>
.dk-kbd {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--dk-radius-xs, var(--dk-radius-sm));
  background: var(--md-sys-color-surface-container-high);
  color: var(--md-sys-color-on-surface-variant);
  font-family: var(--dk-font-mono);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  white-space: nowrap;
  user-select: none;
}

.dk-kbd--xs {
  padding: 1px 5px;
  font-size: var(--dk-text-3xs);
}

.dk-kbd--sm {
  padding: 2px 7px;
  font-size: var(--dk-text-2xs);
}

@media (forced-colors: active) {
  .dk-kbd {
    border: 1px solid CanvasText;
  }
}
</style>
