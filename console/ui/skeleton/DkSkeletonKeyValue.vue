<script setup lang="ts">
import DkSkeletonBone from './DkSkeletonBone.vue'

withDefaults(
  defineProps<{
    items?: number
    columns?: 1 | 2 | 3
  }>(),
  {
    items: 6,
    columns: 2,
  },
)
</script>

<template>
  <div class="dk-skeleton-kv" :class="`dk-skeleton-kv--cols-${columns}`" aria-hidden="true">
    <div v-for="idx in items" :key="idx" class="dk-skeleton-kv__item">
      <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '34%' : '46%'" height="10px" />
      <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '72%' : '58%'" height="14px" />
    </div>
  </div>
</template>

<style scoped>
.dk-skeleton-kv {
  display: grid;
  gap: var(--dk-space-2, 8px);
  min-inline-size: 0;
}

.dk-skeleton-kv--cols-1 { grid-template-columns: minmax(0, 1fr); }
.dk-skeleton-kv--cols-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.dk-skeleton-kv--cols-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }

.dk-skeleton-kv__item {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}

@media (max-width: 680px) {
  .dk-skeleton-kv--cols-2,
  .dk-skeleton-kv--cols-3 {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
