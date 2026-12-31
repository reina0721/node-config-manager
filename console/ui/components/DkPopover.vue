<script setup lang="ts">
import { ref } from 'vue'
import {
  PopoverContent,
  PopoverPortal,
  PopoverRoot,
  PopoverTrigger,
  markOverlayFocusRestorationWindow,
} from '../overlays-adapter/index.ts'
import { overlayPortalTarget } from '../overlays-adapter/portal-target.ts'

withDefaults(
  defineProps<{
    side?: 'top' | 'right' | 'bottom' | 'left'
    align?: 'start' | 'center' | 'end'
    sideOffset?: number
  }>(),
  {
    side: 'bottom',
    align: 'start',
    sideOffset: 6,
  },
)

const open = ref(false)
const triggerEl = ref<HTMLElement | null>(null)

function onOpenChange(next: boolean) {
  open.value = next
  if (!next) markOverlayFocusRestorationWindow()
}
</script>

<template>
  <PopoverRoot :open="open" :modal="false" @update:open="onOpenChange">
    <PopoverTrigger as-child>
      <span ref="triggerEl" class="dk-popover-anchor">
        <slot name="trigger" :open="open" />
      </span>
    </PopoverTrigger>
    <PopoverPortal :to="overlayPortalTarget(triggerEl)">
      <PopoverContent
        class="dk-popover-content"
        :side="side"
        :align="align"
        :side-offset="sideOffset"
        :collision-padding="10"
        @close-auto-focus="markOverlayFocusRestorationWindow()"
      >
        <slot :close="() => { open = false }" />
      </PopoverContent>
    </PopoverPortal>
  </PopoverRoot>
</template>

<style>
.dk-popover-anchor {
  display: inline-flex;
  align-items: center;
}
.dk-popover-content {
  z-index: 960;
  min-inline-size: 180px;
  max-inline-size: min(320px, calc(100vw - 24px));
  max-block-size: min(320px, calc(100dvh - 24px));
  overflow-y: auto;
  padding: 10px 12px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-overlay);
  color: var(--md-sys-color-on-surface);
  border: 1px solid var(--md-sys-color-outline-variant);
  box-shadow: var(--dk-shadow-overlay);
}
</style>
