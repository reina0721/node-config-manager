<script setup lang="ts">
import { computed } from 'vue'
import DkSkeletonBone from './DkSkeletonBone.vue'

const props = withDefaults(
  defineProps<{
    size?: 'xs' | 'sm' | 'md' | 'lg'
    shape?: 'circle' | 'rounded'
  }>(),
  {
    size: 'sm',
    shape: 'circle',
  },
)

const px = computed(() => {
  switch (props.size) {
    case 'xs': return '24px'
    case 'md': return '36px'
    case 'lg': return '44px'
    default: return '30px'
  }
})
</script>

<template>
  <DkSkeletonBone
    :shape="shape === 'circle' ? 'circle' : 'rect'"
    :radius="shape === 'circle' ? 'circle' : 'md'"
    :width="px"
    :height="px"
  />
</template>
