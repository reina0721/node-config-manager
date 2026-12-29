<script setup lang="ts">
import DkSkeletonBone from './DkSkeletonBone.vue'

withDefaults(
  defineProps<{
    count?: number
    columns?: 2 | 3 | 4 | 6
  }>(),
  {
    count: 4,
    columns: 4,
  },
)
</script>

<template>
  <div
    class="dk-skeleton-stat-grid"
    :style="{ '--dk-sk-stat-cols': String(columns) }"
    aria-hidden="true"
  >
    <div v-for="idx in count" :key="idx" class="dk-skeleton-stat-card">
      <div class="dk-skeleton-stat-card__top">
        <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '48%' : '58%'" height="13px" />
        <DkSkeletonBone shape="rect" radius="md" width="30px" height="30px" />
      </div>
      <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '42%' : '54%'" height="26px" />
      <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '64%' : '74%'" height="11px" />
    </div>
  </div>
</template>

<style scoped>
.dk-skeleton-stat-grid {
  display: grid;
  grid-template-columns: repeat(var(--dk-sk-stat-cols, 4), minmax(0, 1fr));
  gap: clamp(10px, 1.2vw, 16px);
  min-inline-size: 0;
}

.dk-skeleton-stat-card {
  display: grid;
  align-content: start;
  row-gap: 8px;
  min-height: 108px;
  padding: var(--dk-card-pad-md, 16px 18px);
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
  min-inline-size: 0;
}

.dk-skeleton-stat-card__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

@container (max-width: 46rem) {
  .dk-skeleton-stat-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .dk-skeleton-stat-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
