<script setup lang="ts">
import { computed } from 'vue'
import DkSkeletonBone from './DkSkeletonBone.vue'

const props = withDefaults(
  defineProps<{
    kind?: 'button' | 'button-sm' | 'input' | 'badge' | 'switch' | 'tabs'
    width?: string
  }>(),
  {
    kind: 'input',
    width: undefined,
  },
)

const geometry = computed(() => {
  switch (props.kind) {
    case 'button':
      return { shape: 'rect' as const, radius: 'md' as const, width: props.width ?? '92px', height: 'var(--dk-control-height, 36px)' }
    case 'button-sm':
      return { shape: 'rect' as const, radius: 'md' as const, width: props.width ?? '72px', height: 'var(--dk-compact-height, 34px)' }
    case 'badge':
      return { shape: 'pill' as const, radius: 'pill' as const, width: props.width ?? '58px', height: '20px' }
    case 'switch':
      return { shape: 'pill' as const, radius: 'pill' as const, width: props.width ?? '38px', height: '22px' }
    case 'tabs':
      return { shape: 'pill' as const, radius: 'pill' as const, width: props.width ?? '260px', height: 'var(--dk-control-height, 36px)' }
    default:
      return { shape: 'rect' as const, radius: 'md' as const, width: props.width ?? '100%', height: 'var(--dk-control-height, 36px)' }
  }
})
</script>

<template>
  <DkSkeletonBone
    :shape="geometry.shape"
    :radius="geometry.radius"
    :width="geometry.width"
    :height="geometry.height"
  />
</template>
