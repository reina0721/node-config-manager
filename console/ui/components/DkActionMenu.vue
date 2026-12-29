<script setup lang="ts">
import { ref } from 'vue'
import {
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuPortal,
  DropdownMenuRoot,
  DropdownMenuTrigger,
  markOverlayFocusRestorationWindow,
  restoreOverlayFocus,
} from '../overlays-adapter/index.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import DkIcon from './DkIcon.vue'
import DkTooltip from './DkTooltip.vue'

defineOptions({ inheritAttrs: false })
defineProps<{ label: string; items: readonly { id: string; label: string; icon: string }[] }>()
const emit = defineEmits<{ select: [id: string] }>()
const trigger = ref<HTMLButtonElement | null>(null)
const menuOpen = ref(false)
let selected: string | undefined

function onOpenChange(next: boolean) {
  menuOpen.value = next
  if (!next) markOverlayFocusRestorationWindow()
}

function finishSelection(event: Event) {
  markOverlayFocusRestorationWindow()
  if (selected === undefined) return
  event.preventDefault()
  const id = selected
  selected = undefined
  restoreOverlayFocus(trigger.value)
  emit('select', id)
}
</script>

<template>
  <DropdownMenuRoot :open="menuOpen" :modal="false" @update:open="onOpenChange">
    <DkTooltip :label="label" :disabled="menuOpen">
      <DropdownMenuTrigger as-child>
        <button ref="trigger" v-bind="$attrs" v-ripple type="button" class="dk-action-menu-trigger dk-press-actuator" :aria-label="label">
          <DkIcon name="more" :size="18" />
        </button>
      </DropdownMenuTrigger>
    </DkTooltip>
    <DropdownMenuPortal>
      <DropdownMenuContent class="dk-action-menu" align="end" :side-offset="6" :collision-padding="8" :aria-label="label" @close-auto-focus="finishSelection">
        <DropdownMenuItem
          v-for="item in items" :key="item.id" v-ripple class="dk-action-menu-item dk-press-row"
          :text-value="item.label" @select="selected = item.id"
        >
          <DkIcon :name="item.icon" :size="16" />{{ item.label }}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>

<style scoped>
.dk-action-menu-trigger {
  display: inline-grid;
  place-items: center;
  inline-size: var(--dk-icon-target, 34px);
  block-size: var(--dk-icon-target, 34px);
  border: 0;
  background: transparent;
  color: var(--md-sys-color-on-surface-variant);
  border-radius: var(--dk-radius-pill);
  cursor: pointer;
}
.dk-action-menu-trigger:is(:hover, [data-state='open']) {
  background: color-mix(in srgb, currentColor 8%, transparent);
  color: var(--md-sys-color-on-surface);
}
</style>
