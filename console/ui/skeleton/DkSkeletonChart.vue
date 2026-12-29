<script setup lang="ts">
import DkSkeletonBone from './DkSkeletonBone.vue'

withDefaults(
  defineProps<{
    card?: boolean
    height?: string
  }>(),
  {
    card: true,
    height: '116px',
  },
)
</script>

<template>
  <div class="dk-skeleton-chart" :class="{ 'dk-skeleton-chart--card': card }" aria-hidden="true">
    <div class="dk-skeleton-chart__head">
      <DkSkeletonBone shape="line" width="132px" height="16px" />
      <div class="dk-skeleton-chart__meta">
        <DkSkeletonBone shape="line" width="96px" height="12px" />
        <DkSkeletonBone shape="pill" width="138px" height="20px" />
      </div>
    </div>

    <div class="dk-skeleton-chart__canvas">
      <div class="dk-skeleton-chart__body" :style="{ minBlockSize: height }">
        <div class="dk-skeleton-chart__yaxis">
          <DkSkeletonBone shape="line" width="26px" height="10px" />
          <DkSkeletonBone shape="line" width="22px" height="10px" />
          <DkSkeletonBone shape="line" width="14px" height="10px" />
        </div>
        <div class="dk-skeleton-chart__plot">
          <span class="dk-skeleton-chart__gridline" />
          <span class="dk-skeleton-chart__gridline" />
          <span class="dk-skeleton-chart__gridline" />
          <DkSkeletonBone shape="rect" radius="md" width="100%" height="64%" class="dk-skeleton-chart__wave" />
        </div>
      </div>
      <div class="dk-skeleton-chart__xaxis">
        <DkSkeletonBone shape="line" width="68px" height="10px" />
        <DkSkeletonBone shape="line" width="68px" height="10px" />
      </div>
    </div>
  </div>
</template>

<style scoped>
.dk-skeleton-chart {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-inline-size: 0;
}

.dk-skeleton-chart--card {
  padding: var(--dk-card-pad-lg, 20px 22px);
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
}

.dk-skeleton-chart__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
}

.dk-skeleton-chart__meta {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.dk-skeleton-chart__canvas {
  padding: 12px 14px 10px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}

.dk-skeleton-chart__body {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 10px;
}

.dk-skeleton-chart__yaxis {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  align-items: flex-end;
  padding-block: 2px;
}

.dk-skeleton-chart__plot {
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-inline-size: 0;
}

.dk-skeleton-chart__gridline {
  display: block;
  width: 100%;
  border-top: 1px dashed color-mix(in srgb, var(--md-sys-color-outline-variant) 65%, transparent);
}

.dk-skeleton-chart__wave {
  position: absolute;
  inset: auto 0 6px;
  opacity: 0.65;
  clip-path: polygon(0% 72%, 18% 58%, 36% 64%, 54% 40%, 74% 46%, 90% 24%, 100% 30%, 100% 100%, 0% 100%);
}

.dk-skeleton-chart__xaxis {
  display: flex;
  justify-content: space-between;
  margin-block-start: 8px;
  padding-inline-start: 36px;
}
</style>
