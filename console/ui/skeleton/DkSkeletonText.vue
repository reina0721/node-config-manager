<script setup lang="ts">
import DkSkeletonBone from './DkSkeletonBone.vue'

const DEFAULT_WIDTHS = ['90%', '72%', '84%', '62%', '78%'] as const

const props = withDefaults(
  defineProps<{
    lines?: number
    heading?: boolean
    headingWidth?: string
    lineHeight?: string
    widths?: readonly string[]
    gap?: 'xs' | 'sm'
  }>(),
  {
    lines: 2,
    heading: false,
    headingWidth: '42%',
    lineHeight: '13px',
    widths: undefined,
    gap: 'xs',
  },
)

function resolveWidth(idx: number): string {
  if (props.widths && props.widths[idx]) return props.widths[idx]!
  if (props.lines === 1 && !props.heading) return '78%'
  return DEFAULT_WIDTHS[idx % DEFAULT_WIDTHS.length]!
}
</script>

<template>
  <div class="dk-skeleton-text" :class="`dk-skeleton-text--gap-${gap}`" aria-hidden="true">
    <DkSkeletonBone v-if="heading" shape="line" :width="headingWidth" height="19px" />
    <DkSkeletonBone
      v-for="idx in lines"
      :key="idx"
      shape="line"
      :width="resolveWidth(idx - 1)"
      :height="lineHeight"
    />
  </div>
</template>

<style scoped>
.dk-skeleton-text {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-inline-size: 0;
}

.dk-skeleton-text--gap-xs {
  gap: 6px;
}

.dk-skeleton-text--gap-sm {
  gap: 9px;
}
</style>
