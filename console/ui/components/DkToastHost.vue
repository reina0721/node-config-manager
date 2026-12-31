<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, shallowRef, watch } from 'vue'
import { overlayPortalTarget, subscribeOverlayPortalChanged } from '../overlays-adapter/portal-target.ts'
import DkButton from './DkButton.vue'
import DkIcon from './DkIcon.vue'
import { ToastProvider, ToastRoot, ToastViewport, ToastTitle, ToastDescription, ToastClose } from '../overlays-adapter/index.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import { dismissToast, useToast } from './toast.ts'

const labels = useControlLabels()

const toast = useToast()
const viewportTarget = shallowRef<HTMLElement | 'body'>('body')

function clearStaleModalHide() {
  if (typeof document === 'undefined') return
  const activeModal = viewportTarget.value !== 'body' ? viewportTarget.value : null
  for (const viewportEl of document.querySelectorAll<HTMLElement>('.dk-toast-host')) {
    let cur: HTMLElement | null = viewportEl
    while (cur && cur !== document.body && cur !== activeModal) {
      if (cur.hasAttribute('aria-hidden')) cur.removeAttribute('aria-hidden')
      if (cur.hasAttribute('data-aria-hidden')) cur.removeAttribute('data-aria-hidden')
      cur = cur.parentElement
    }
  }
}

function locate() {
  if (typeof document === 'undefined') return
  const openModal = document.querySelector<HTMLElement>(
    'dialog[open], :is([role="dialog"], [role="alertdialog"])[data-state="open"]',
  )
  const fromActive = overlayPortalTarget(document.activeElement)
  const current = fromActive !== 'body' ? fromActive : (openModal ?? 'body')
  if (
    current !== 'body'
    || viewportTarget.value === 'body'
    || !viewportTarget.value.isConnected
    || overlayPortalTarget(viewportTarget.value) === 'body'
  ) {
    viewportTarget.value = current
  }
  if (viewportTarget.value !== 'body') {
    clearStaleModalHide()
    void nextTick(clearStaleModalHide)
  }
}

let unsubscribeOverlay: (() => void) | undefined
let listenersAttached = false
let mounted = false

function attachListeners() {
  if (!mounted || typeof document === 'undefined' || listenersAttached) return
  listenersAttached = true
  locate()
  unsubscribeOverlay = subscribeOverlayPortalChanged(() => {
    locate()
    void nextTick(locate)
  })
  document.addEventListener('focusin', locate)
  document.addEventListener('toggle', locate, true)
}

function detachListeners() {
  if (unsubscribeOverlay) {
    unsubscribeOverlay()
    unsubscribeOverlay = undefined
  }
  if (listenersAttached && typeof document !== 'undefined') {
    document.removeEventListener('focusin', locate)
    document.removeEventListener('toggle', locate, true)
  }
  listenersAttached = false
  viewportTarget.value = 'body'
}

onMounted(() => {
  mounted = true
  if (toast.items.length > 0) {
    attachListeners()
  }
})

onBeforeUnmount(() => {
  mounted = false
  detachListeners()
})

watch(
  () => toast.items.length,
  (count) => {
    if (count > 0) {
      attachListeners()
      locate()
      void nextTick(locate)
    } else {
      detachListeners()
    }
  },
  { flush: 'sync' },
)

watch(
  [() => toast.items.length, viewportTarget],
  ([count]) => {
    if (count > 0) {
      locate()
      clearStaleModalHide()
    }
  },
  { flush: 'post' },
)

function iconFor(tone: string): string {
  switch (tone) {
    case 'success':
      return 'check-circle'
    case 'warning':
      return 'alert-triangle'
    case 'error':
      return 'shield-alert'
    default:
      return 'info'
  }
}

async function copyRequestId(requestId: string) {
  try {
    await navigator.clipboard?.writeText(requestId)
  } catch {
    // Ignore clipboard rejection in restricted contexts
  }
}
</script>

<template>
  <ToastProvider :label="labels.notifications">
    <Teleport :to="viewportTarget">
      <ToastViewport class="dk-toast-host" :label="labels.notifications + ' · {hotkey}'" />
    </Teleport>
    <ToastRoot
      v-for="item in toast.items"
      :key="item.id"
      class="dk-toast"
      :class="`dk-toast--${item.tone}`"
      :duration="item.durationMs"
      :type="item.tone === 'error' ? 'foreground' : 'background'"
    >
      <DkIcon :name="iconFor(item.tone)" :size="18" class="dk-toast__icon" />
      <div class="dk-toast__content">
        <ToastTitle class="dk-toast__title" @vue:unmounted="dismissToast(item.id)">{{ item.title }}</ToastTitle>
        <ToastDescription v-if="item.detail" class="dk-toast__detail">{{ item.detail }}</ToastDescription>
        <DkButton
          v-if="item.requestId"
          variant="text"
          size="sm"
          icon="copy"
          class="dk-toast__req"
          @click="copyRequestId(item.requestId)"
        >
          <span class="dk-tabular">requestId: {{ item.requestId }}</span>
        </DkButton>
      </div>
      <ToastClose as-child>
        <button v-ripple type="button" class="dk-toast__close dk-press-actuator" :aria-label="labels.close">
          <DkIcon name="x" :size="16" />
        </button>
      </ToastClose>
    </ToastRoot>
  </ToastProvider>
</template>

<style>
.dk-toast-host {
  position: fixed;
  top: 66px;
  right: 20px;
  z-index: var(--dk-z-toast, 980);
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: min(390px, calc(100vw - 32px));
  pointer-events: none;
  margin: 0; padding: 0; list-style: none;
}

.dk-toast {
  pointer-events: auto;
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-overlay);
  color: var(--md-sys-color-on-surface);
  box-shadow: var(--dk-shadow-overlay);
}

.dk-toast--success .dk-toast__icon { color: var(--dk-color-success); }
.dk-toast--warning .dk-toast__icon { color: var(--dk-color-warning); }
.dk-toast--error .dk-toast__icon { color: var(--md-sys-color-error); }
.dk-toast--info .dk-toast__icon { color: var(--dk-color-info); }

.dk-toast__icon {
  margin-top: 2px;
  flex-shrink: 0;
}

.dk-toast__content {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.dk-toast__title {
  font-size: var(--dk-text-base);
  font-weight: var(--dk-weight-semibold);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.dk-toast__detail {
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.dk-toast__req {
  align-self: flex-start;
  max-width: 100%;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.dk-toast__close {
  flex: none; display: inline-grid; place-items: center; width: 30px; height: 30px; padding: 0; border: 0;
  border-radius: var(--dk-radius-pill); background: transparent; color: var(--md-sys-color-on-surface-variant); cursor: pointer;
}
.dk-toast__close:hover { background: var(--dk-surface-field); }
.dk-toast[data-state='open'] { animation: dk-toast-in 180ms var(--dk-ease-out-smooth); }
.dk-toast[data-state='closed'] { animation: dk-toast-out 120ms var(--dk-ease-exit); }
.dk-toast[data-swipe='move'] { transform: translateX(var(--reka-toast-swipe-move-x)); }
@keyframes dk-toast-in { from { opacity: 0; transform: translateY(-6px); } }
@keyframes dk-toast-out { to { opacity: 0; transform: translateX(12px); } }
</style>
