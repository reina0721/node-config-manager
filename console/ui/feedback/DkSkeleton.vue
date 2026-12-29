<script setup lang="ts">
import { computed } from 'vue'
import DkSkeletonBone from '../skeleton/DkSkeletonBone.vue'
import DkSkeletonControl from '../skeleton/DkSkeletonControl.vue'
import DkSkeletonText from '../skeleton/DkSkeletonText.vue'

const props = withDefaults(
  defineProps<{
    variant?: 'line' | 'heading' | 'pill' | 'rect' | 'circle' | 'card' | 'stat' | 'detail' | 'queue'
    lines?: number
    width?: string
    height?: string
  }>(),
  {
    variant: 'line',
    lines: undefined,
    width: undefined,
    height: undefined,
  },
)

const resolvedCount = computed(() => {
  if (props.lines !== undefined && props.lines > 0) return props.lines
  if (props.variant === 'detail') return 3
  if (props.variant === 'queue') return 4
  return 1
})

const atomicShape = computed<'line' | 'pill' | 'rect' | 'circle'>(() => {
  if (props.variant === 'pill') return 'pill'
  if (props.variant === 'rect') return 'rect'
  if (props.variant === 'circle') return 'circle'
  return 'line'
})
</script>

<template>
  <div v-if="variant === 'queue'" class="dk-skeleton-queue" aria-hidden="true">
    <div v-for="n in resolvedCount" :key="n" class="dk-skeleton-queue__item">
      <div class="dk-skeleton-queue__badges">
        <DkSkeletonControl kind="badge" width="54px" />
        <DkSkeletonControl kind="badge" width="38px" />
      </div>
      <DkSkeletonBone shape="line" :width="n % 2 === 0 ? '78%' : '90%'" height="14px" />
      <DkSkeletonBone shape="line" width="52%" height="11px" />
    </div>
  </div>

  <div v-else-if="variant === 'detail'" class="dk-skeleton-detail" aria-hidden="true">
    <div class="dk-skeleton-detail__head">
      <DkSkeletonBone shape="line" width="44%" height="20px" />
      <DkSkeletonControl kind="badge" width="72px" />
    </div>
    <DkSkeletonText :lines="resolvedCount" line-height="14px" gap="sm" />
  </div>

  <div v-else-if="variant === 'stat'" class="dk-skeleton-stat" aria-hidden="true">
    <div class="dk-skeleton-stat__top">
      <DkSkeletonBone shape="line" width="48%" height="13px" />
      <DkSkeletonBone shape="rect" radius="md" width="30px" height="30px" />
    </div>
    <DkSkeletonBone shape="line" width="58%" height="26px" />
    <DkSkeletonBone shape="line" width="72%" height="11px" />
  </div>

  <div v-else-if="variant === 'card'" class="dk-skeleton-card" :style="{ width, minHeight: height }" aria-hidden="true">
    <DkSkeletonText heading heading-width="38%" :lines="2" line-height="13px" gap="sm" />
  </div>

  <DkSkeletonText
    v-else-if="resolvedCount > 1"
    :lines="resolvedCount"
    :line-height="height ?? (variant === 'heading' ? '22px' : '13px')"
  />

  <DkSkeletonBone
    v-else
    :shape="atomicShape"
    :width="width ?? (variant === 'heading' ? '56%' : undefined)"
    :height="height ?? (variant === 'heading' ? '22px' : undefined)"
  />
</template>

<style scoped>
.dk-skeleton-card,
.dk-skeleton-detail {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: var(--dk-card-pad-md, 16px 18px);
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
  min-inline-size: 0;
}

.dk-skeleton-detail__head,
.dk-skeleton-stat__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.dk-skeleton-stat {
  display: grid;
  align-content: start;
  row-gap: 8px;
  min-height: 108px;
  padding: var(--dk-card-pad-md, 16px 18px);
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
}

.dk-skeleton-queue {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 6px 2px;
}

.dk-skeleton-queue__item {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 11px 13px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}

.dk-skeleton-queue__badges {
  display: flex;
  align-items: center;
  gap: 6px;
}
</style>
