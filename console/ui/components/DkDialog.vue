<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import {
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  markOverlayFocusRestorationWindow,
  restoreOverlayFocus,
} from '../overlays-adapter/index.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import { notifyOverlayPortalChanged } from '../overlays-adapter/portal-target.ts'
import DkIconButton from './DkIconButton.vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title: string
    description?: string
    size?: 'sm' | 'md' | 'lg' | 'xl'
    tier?: 'default' | 'confirm' | 'security'
    dismissible?: boolean
    alert?: boolean
  }>(),
  { size: 'md', tier: 'default', dismissible: true, alert: false },
)

const emit = defineEmits<{
  'update:open': [value: boolean]
  close: []
}>()

const labels = useControlLabels()
const panel = ref<{ $el?: HTMLElement } | HTMLElement | null>(null)
let opener: HTMLElement | null = null

function resolvePanelEl(): HTMLElement | null {
  const raw = panel.value
  if (raw instanceof HTMLElement) return raw
  return raw?.$el instanceof HTMLElement ? raw.$el : null
}

function flushFocusRestore() {
  const target = opener
  opener = null
  if (target) {
    restoreOverlayFocus(target)
  } else {
    markOverlayFocusRestorationWindow()
  }
}

watch(
  () => props.open,
  (isOpen, wasOpen) => {
    notifyOverlayPortalChanged()
    if (typeof document === 'undefined') return
    if (isOpen && !wasOpen) {
      let active = document.activeElement instanceof HTMLElement ? document.activeElement : null
      while (active?.shadowRoot?.activeElement instanceof HTMLElement) {
        active = active.shadowRoot.activeElement
      }
      opener = active
    } else if (!isOpen && wasOpen) {
      markOverlayFocusRestorationWindow()
    }
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  notifyOverlayPortalChanged()
  if (opener) {
    const target = opener
    opener = null
    void nextTick(() => restoreOverlayFocus(target))
  }
})

function onOpenAutoFocus(event: Event) {
  const host = resolvePanelEl()
  if (!host) return
  const target =
    host.querySelector<HTMLElement>('[autofocus]')
    ?? host.querySelector<HTMLElement>('.dk-dialog__title')
  if (target) {
    event.preventDefault()
    target.focus({ preventScroll: true })
  }
}

function onCloseAutoFocus(event: Event) {
  event.preventDefault()
  flushFocusRestore()
}

function onUpdateOpen(next: boolean) {
  if (!next && !props.dismissible) return
  if (!next) {
    markOverlayFocusRestorationWindow()
    emit('update:open', false)
    emit('close')
    return
  }
  emit('update:open', true)
}

function requestClose() {
  if (!props.open || !props.dismissible) return
  markOverlayFocusRestorationWindow()
  emit('update:open', false)
  emit('close')
}

function blockWhenLocked(event: Event) {
  if (!props.dismissible) {
    event.preventDefault()
  }
}
</script>

<template>
  <DialogRoot :open="open" :modal="true" @update:open="onUpdateOpen">
    <DialogPortal>
      <DialogOverlay class="dk-dialog__overlay" :class="`dk-dialog__overlay--${tier}`" />
      <DialogContent
        ref="panel"
        class="dk-dialog"
        :class="[`dk-dialog--${size}`, `dk-dialog--${tier}`]"
        data-dk-modal-surface="dialog"
        :data-dk-modal-tier="tier"
        :role="alert ? 'alertdialog' : 'dialog'"
        :aria-label="title"
        v-bind="description ? {} : { 'aria-describedby': undefined }"
        :data-alert="alert ? 'true' : undefined"
        @open-auto-focus="onOpenAutoFocus"
        @close-auto-focus="onCloseAutoFocus"
        @escape-key-down="blockWhenLocked"
        @pointer-down-outside="blockWhenLocked"
        @interact-outside="blockWhenLocked"
      >
        <header class="dk-dialog__heading">
          <DialogTitle class="dk-dialog__title" tabindex="-1">{{ title }}</DialogTitle>
          <DkIconButton v-if="dismissible" icon="x" :label="labels.close" @click="requestClose" />
        </header>

        <div class="dk-dialog__body">
          <DialogDescription v-if="description" class="dk-dialog__description">
            {{ description }}
          </DialogDescription>
          <slot />
        </div>

        <footer v-if="$slots.footer" class="dk-dialog__actions">
          <slot name="footer" />
        </footer>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>

<style scoped>
.dk-dialog__overlay {
  position: fixed;
  inset: 0;
  z-index: var(--dk-z-dialog-backdrop, 900);
  background: color-mix(in srgb, var(--md-sys-color-scrim, #000000) 36%, transparent);
  backdrop-filter: blur(2px);
  animation: dk-dialog-scrim-in var(--dk-duration-fast, 150ms) var(--dk-ease-out-smooth);
}

.dk-dialog__overlay--confirm {
  z-index: var(--dk-z-confirm-backdrop, 920);
}

.dk-dialog__overlay--security {
  z-index: var(--dk-z-security-backdrop, 960);
}

.dk-dialog__overlay[data-state='closed'] {
  pointer-events: none;
  animation: dk-dialog-scrim-out var(--dk-duration-micro, 110ms) var(--dk-ease-exit) forwards;
}

.dk-dialog {
  position: fixed;
  inset: 0;
  z-index: var(--dk-z-dialog, 910);
  margin: auto;
  display: flex;
  flex-direction: column;
  width: calc(100vw - 32px);
  height: fit-content;
  max-height: calc(100dvh - 48px);
  min-width: min(280px, calc(100vw - 32px));
  border-radius: var(--dk-radius-xl);
  background: var(--dk-surface-overlay);
  color: var(--md-sys-color-on-surface);
  box-shadow: var(--dk-shadow-overlay);
  animation: dk-dialog-panel-in var(--dk-duration-base, 185ms) var(--dk-ease-out-smooth);
}

.dk-dialog[data-state='closed'] {
  pointer-events: none;
  animation: dk-dialog-panel-out var(--dk-duration-micro, 110ms) var(--dk-ease-exit) forwards;
}

.dk-dialog--confirm {
  z-index: var(--dk-z-confirm, 930);
}

.dk-dialog--security {
  z-index: var(--dk-z-security, 965);
}

.dk-dialog--sm { max-width: 420px; }
.dk-dialog--md { max-width: 560px; }
.dk-dialog--lg { max-width: 740px; }
.dk-dialog--xl { max-width: 960px; }

.dk-dialog__heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 18px 18px 10px 22px;
  flex-shrink: 0;
  border-start-start-radius: inherit;
  border-start-end-radius: inherit;
}

.dk-dialog__title {
  margin: 0;
  min-inline-size: 0;
  font-size: var(--dk-text-lg);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
  letter-spacing: -0.01em;
  overflow-wrap: anywhere;
}

.dk-dialog__title:focus {
  outline: none;
}

.dk-dialog__heading :deep(.dk-icon-btn) {
  flex: none;
}

.dk-dialog__body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding: 6px 22px 20px;
}

.dk-dialog__description {
  margin: 0 0 14px;
  font-size: var(--dk-text-body);
  line-height: var(--dk-leading-normal);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-dialog__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 22px 16px;
  background: var(--dk-surface-subtle);
  flex-shrink: 0;
  border-end-start-radius: inherit;
  border-end-end-radius: inherit;
}

@keyframes dk-dialog-scrim-in {
  from { opacity: 0; }
  to { opacity: 1; }
}

@keyframes dk-dialog-scrim-out {
  from { opacity: 1; }
  to { opacity: 0; }
}

@keyframes dk-dialog-panel-in {
  from {
    opacity: 0;
    transform: translate3d(0, var(--dk-motion-shift-sm, 6px), 0) scale(var(--dk-motion-scale-overlay, 0.976));
  }
  to {
    opacity: 1;
    transform: none;
  }
}

@keyframes dk-dialog-panel-out {
  from {
    opacity: 1;
    transform: none;
  }
  to {
    opacity: 0;
    transform: translate3d(0, var(--dk-motion-shift-sm, 6px), 0) scale(var(--dk-motion-scale-overlay, 0.976));
  }
}

@media (forced-colors: active) {
  .dk-dialog {
    border: 1px solid CanvasText;
  }
}
</style>
