<script setup lang="ts">
import { onMounted } from 'vue'
import { injectTooltipProviderContext, installFocusModalityTracker, TooltipProvider } from '../overlays-adapter/index.ts'

const inherited = injectTooltipProviderContext(null)

onMounted(() => {
  installFocusModalityTracker()
})
</script>

<template>
  <slot v-if="inherited" />
  <TooltipProvider
    v-else
    :delay-duration="220"
    :skip-delay-duration="250"
    :disable-hoverable-content="true"
    :ignore-non-keyboard-focus="true"
  >
    <slot />
  </TooltipProvider>
</template>
