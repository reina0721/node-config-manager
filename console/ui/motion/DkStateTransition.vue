<script setup lang="ts">
import { computed } from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

withDefaults(
  defineProps<{
    appear?: boolean
  }>(),
  {
    appear: false,
  },
)

const prefs = useUiPreferences()
const quiet = computed(
  () =>
    prefs.reducedMotion.value
    || prefs.pageTransitionStyle.value === 'none'
    || isReducedMotionActive(),
)
</script>

<template>
  <Transition
    :name="quiet ? '' : 'dk-state-fade'"
    :appear="appear && !quiet"
    :css="!quiet"
    :duration="quiet ? 0 : { enter: 160, leave: 80 }"
    mode="out-in"
  >
    <slot />
  </Transition>
</template>
