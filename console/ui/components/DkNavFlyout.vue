<script setup lang="ts">
import { ref, useId, watch } from 'vue'
import {
  markOverlayFocusRestorationWindow,
  PopoverContent,
  PopoverPortal,
  PopoverRoot,
  PopoverTrigger,
} from '../overlays-adapter/index.ts'
import { overlayPortalTarget } from '../overlays-adapter/portal-target.ts'

const props = defineProps<{ open: boolean; label: string }>()
const emit = defineEmits<{ 'update:open': [value: boolean] }>()

watch(() => props.open, (isOpen, wasOpen) => {
  if (!isOpen && wasOpen) markOverlayFocusRestorationWindow()
})
const trigger = ref<{ $el: HTMLElement } | null>(null)
const links = ref<HTMLElement | null>(null)
const headingId = useId()

function revealFocusedLink(nav: HTMLElement) {
  const link = nav.ownerDocument.activeElement
  if (!link || !nav.contains(link)) return
  const bounds = nav.getBoundingClientRect()
  const target = link.getBoundingClientRect()
  const scale = bounds.height / nav.offsetHeight
  if (!(scale > 0)) return
  if (target.bottom > bounds.bottom) nav.scrollTop += Math.ceil((target.bottom - bounds.bottom) / scale)
  else if (target.top < bounds.top) nav.scrollTop += Math.floor((target.top - bounds.top) / scale)
}

watch(links, (nav, _, cleanup) => {
  if (!nav) return
  let rafId: number | undefined
  // Collision handling can shorten the list after initial focus.
  const observer = new ResizeObserver(() => {
    if (typeof requestAnimationFrame === 'undefined') {
      revealFocusedLink(nav)
      return
    }
    if (rafId !== undefined) cancelAnimationFrame(rafId)
    rafId = requestAnimationFrame(() => {
      rafId = undefined
      revealFocusedLink(nav)
    })
  })
  observer.observe(nav)
  cleanup(() => {
    if (rafId !== undefined && typeof cancelAnimationFrame !== 'undefined') {
      cancelAnimationFrame(rafId)
    }
    observer.disconnect()
  })
})

function focusDestination(event: Event) {
  const nav = links.value
  const link = nav?.querySelector<HTMLElement>('a[href][aria-current]:not([aria-current="false"])')
    ?? nav?.querySelector<HTMLElement>('a[href]')
  if (!nav || !link) return
  event.preventDefault()
  link.focus({ preventScroll: true })
  revealFocusedLink(nav)
}

function onLinkClick(event: MouseEvent) {
  if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
  const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href]') : null
  if (link && (!link.target || link.target === '_self')) emit('update:open', false)
}
</script>

<template>
  <PopoverRoot :open="open" :modal="false" @update:open="emit('update:open', $event)">
    <PopoverTrigger ref="trigger" as-child :aria-label="label"><slot name="trigger" /></PopoverTrigger>
    <PopoverPortal :to="overlayPortalTarget(trigger?.$el)">
      <PopoverContent
        as-child side="right" align="start" :side-offset="8" :collision-padding="8"
        @open-auto-focus="focusDestination"
        @close-auto-focus="markOverlayFocusRestorationWindow()"
      >
        <section class="dk-nav-flyout" :aria-labelledby="headingId">
          <div :id="headingId" class="dk-nav-flyout__heading">{{ label }}</div>
          <nav ref="links" class="dk-nav-flyout__links" :aria-labelledby="headingId" @click="onLinkClick">
            <slot />
          </nav>
        </section>
      </PopoverContent>
    </PopoverPortal>
  </PopoverRoot>
</template>

<style>
.dk-nav-flyout {
  --dk-sidebar-muted: var(--md-sys-color-on-surface);
  --dk-sidebar-on-surface: var(--md-sys-color-on-surface);
  --dk-sidebar-hover: var(--dk-surface-field);
  --dk-sidebar-selected: var(--md-sys-color-primary-container);
  --dk-sidebar-on-selected: var(--md-sys-color-on-primary-container);
  --dk-sidebar-selected-icon: var(--md-sys-color-primary);
  z-index: 970;
  display: flex;
  flex-direction: column;
  box-sizing: border-box;
  inline-size: min(18rem, var(--reka-popover-content-available-width), calc(100vw - 16px));
  max-block-size: min(var(--reka-popover-content-available-height), calc(100dvh - 16px));
  padding: 6px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-overlay);
  color: var(--md-sys-color-on-surface);
  box-shadow: var(--dk-shadow-overlay);
  transform-origin: var(--reka-popover-content-transform-origin);
}
.dk-nav-flyout__heading {
  padding: 8px 10px 6px;
  color: var(--md-sys-color-on-surface-variant);
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  overflow-wrap: anywhere;
}
.dk-nav-flyout__links {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-block-size: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
}
.dk-nav-flyout__links > a {
  border-radius: var(--dk-radius-md);
  min-block-size: 38px;
}
.dk-nav-flyout[data-state='open'] { animation: dk-nav-flyout-in 140ms var(--dk-ease-out-smooth); }
.dk-nav-flyout[data-state='closed'] { pointer-events: none; animation: dk-nav-flyout-out 90ms var(--dk-ease-exit); }
@keyframes dk-nav-flyout-in { from { opacity: 0; transform: scale(.98); } }
@keyframes dk-nav-flyout-out { to { opacity: 0; transform: scale(.98); } }
:root[data-reduced-motion='true'] .dk-nav-flyout { animation: none; }
@media (prefers-reduced-motion: reduce) { .dk-nav-flyout[data-state] { animation: none; } }
</style>
