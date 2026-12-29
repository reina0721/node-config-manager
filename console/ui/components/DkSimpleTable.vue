<script setup lang="ts">
withDefaults(
  defineProps<{
    label?: string
    maxHeight?: string
    stickyHeader?: boolean
    stickyFirstColumn?: boolean
    striped?: boolean
    numeric?: boolean
  }>(),
  {
    label: undefined,
    maxHeight: '27rem',
    stickyHeader: true,
    stickyFirstColumn: false,
    striped: true,
    numeric: true,
  },
)
</script>

<template>
  <div
    class="dk-simple-table-wrap"
    :class="{
      'dk-simple-table-wrap--sticky-head': stickyHeader,
      'dk-simple-table-wrap--sticky-first': stickyFirstColumn,
      'dk-simple-table-wrap--striped': striped,
      'dk-simple-table-wrap--numeric': numeric,
    }"
    :style="maxHeight ? { maxBlockSize: maxHeight } : undefined"
    role="region"
    tabindex="0"
    :aria-label="label"
  >
    <table class="dk-simple-table">
      <slot />
    </table>
  </div>
</template>

<style scoped>
.dk-simple-table-wrap {
  overflow: auto;
  min-inline-size: 0;
  border-radius: var(--dk-radius-md);
  scrollbar-width: thin;
}

.dk-simple-table-wrap:focus {
  outline: none;
}

.dk-simple-table-wrap:focus-visible {
  outline: 2px solid var(--md-sys-color-primary);
  outline-offset: -2px;
}

.dk-simple-table {
  width: 100%;
  border-spacing: 0;
  border-collapse: separate;
  font-size: var(--dk-text-body);
  color: var(--md-sys-color-on-surface);
}

.dk-simple-table-wrap--numeric .dk-simple-table {
  font-variant-numeric: tabular-nums;
}

.dk-simple-table :deep(:where(th, td)) {
  padding: 10px 12px;
  text-align: start;
  vertical-align: middle;
  overflow-wrap: normal;
}

.dk-simple-table :deep(thead th) {
  background: var(--dk-surface-table-head, var(--md-sys-color-surface-container));
  color: var(--md-sys-color-on-surface-variant);
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
}

.dk-simple-table-wrap--sticky-head :deep(thead th) {
  position: sticky;
  inset-block-start: 0;
  z-index: 2;
}

.dk-simple-table-wrap--sticky-first :deep(:where(th:first-child, td:first-child)) {
  position: sticky;
  inset-inline-start: 0;
  z-index: 1;
  background: var(--dk-surface-card);
}

.dk-simple-table-wrap--sticky-head.dk-simple-table-wrap--sticky-first :deep(thead th:first-child) {
  z-index: 3;
  background: var(--dk-surface-table-head, var(--md-sys-color-surface-container));
}

.dk-simple-table-wrap--striped :deep(tbody tr:nth-child(even)) {
  background: var(--dk-surface-subtle);
}

.dk-simple-table-wrap--striped.dk-simple-table-wrap--sticky-first :deep(tbody tr:nth-child(even) > :first-child) {
  background: var(--dk-surface-subtle);
}

.dk-simple-table :deep(.dk-cell-num) {
  text-align: end;
}
</style>
