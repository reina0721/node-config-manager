<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import {
  isFocusRestorationActive,
  TooltipContent,
  TooltipPortal,
  TooltipRoot,
  TooltipTrigger,
} from '../overlays-adapter/index.ts'
import { overlayPortalTarget } from '../overlays-adapter/portal-target.ts'
import DkTooltipProvider from './DkTooltipProvider.vue'

withDefaults(
  defineProps<{
    label?: string
    side?: 'top' | 'right' | 'bottom' | 'left'
    disabled?: boolean
  }>(),
  {
    label: '',
    disabled: false,
  },
)

const open = ref(false)
const trigger = ref<{ $el: HTMLElement }>()
const portal = ref<HTMLElement | string>('body')
let enterFallbackTimer: ReturnType<typeof setTimeout> | undefined

function clearFallbackTimer() {
  if (enterFallbackTimer !== undefined) {
    clearTimeout(enterFallbackTimer)
    enterFallbackTimer = undefined
  }
}

onBeforeUnmount(clearFallbackTimer)

function resolveTriggerEl(): HTMLElement | null {
  const raw = trigger.value?.$el
  return raw instanceof HTMLElement ? raw : null
}

function onUpdateOpen(next: boolean) {
  clearFallbackTimer()
  if (next) {
    const el = resolveTriggerEl()
    if (isFocusRestorationActive(el)) {
      open.value = false
      return
    }
    portal.value = overlayPortalTarget(el)
  }
  open.value = next
}

function onPointerEnter(event: PointerEvent) {
  if (event.pointerType === 'touch' || open.value) return
  const el = resolveTriggerEl()
  if (!el || el.matches(':disabled, [disabled], [aria-disabled="true"]')) return
  clearFallbackTimer()
  // Ensure entering the outer rim of a button container starts hover timing even if the pointer stops moving immediately.
  enterFallbackTimer = setTimeout(() => {
    enterFallbackTimer = undefined
    if (!open.value && el.isConnected && el.matches(':hover')) {
      portal.value = overlayPortalTarget(el)
      open.value = true
    }
  }, 220)
}

function onPointerLeave(event: PointerEvent) {
  if (event.pointerType === 'touch') return
  clearFallbackTimer()
  if (open.value) open.value = false
}

function onPointerDown() {
  clearFallbackTimer()
  if (open.value) open.value = false
}
</script>

<template>
  <slot v-if="disabled || !label" />
  <DkTooltipProvider v-else>
    <TooltipRoot :open="open" @update:open="onUpdateOpen">
      <TooltipTrigger
        ref="trigger"
        as-child
        @pointerenter="onPointerEnter"
        @pointerleave="onPointerLeave"
        @pointerdown="onPointerDown"
      >
        <slot />
      </TooltipTrigger>
      <TooltipPortal :to="portal">
        <TooltipContent
          class="dk-tooltip"
          :side="side"
          :side-offset="6"
          :collision-padding="8"
        >
          {{ label }}
        </TooltipContent>
      </TooltipPortal>
    </TooltipRoot>
  </DkTooltipProvider>
</template>
