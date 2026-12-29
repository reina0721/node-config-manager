import type { App, DirectiveBinding, ObjectDirective } from 'vue'
import ripplePlugin, { type VRipplePluginOptions } from 'vue-directive-ripple'
import { installFocusModalityTracker } from '../overlays-adapter/focus-modality.ts'
import { observePreference } from './motion-preference.ts'
import { isNestedAction, trackPress } from './press.ts'

/**
 * Motion easing tokens synchronized 1:1 with KIRAKIRA-Cerasus (`assets/styles/theme/_eases.scss`).
 */
export const DK_EASINGS = {
  outMax: 'cubic-bezier(0, 0, 0, 1)',
  outSmooth: 'cubic-bezier(0.1, 0.9, 0.2, 1)',
  outBack: 'cubic-bezier(0.175, 0.885, 0.32, 1.275)',
  inOutSmooth: 'cubic-bezier(0.4, 0, 0.2, 1)',
  viewTransition: 'cubic-bezier(0.75, 0, 0, 1)',
  exit: 'cubic-bezier(0.3, 0, 1, 1)',
} as const

export interface RippleOptions {
  disabled?: boolean
  color?: string
  overlay?: boolean
}

export type RippleDirectiveBindingValue = boolean | RippleOptions | undefined

/**
 * KIRAKIRA-Cerasus (`plugins/vue/ripple.ts`) official upstream configuration:
 * sharp MD2 multi-wave water circles, 1000ms spread + 500ms fade on `ease-out-max`,
 * no playback acceleration on pointer release so waves glide naturally beneath foreground content.
 */
const KIRAKIRA_RIPPLE_CONFIG: VRipplePluginOptions = {
  accelerateOnRelease: false,
  materialDesignVersion: 2,
}

let upstreamDirective: ObjectDirective<HTMLElement, boolean | undefined> | undefined
ripplePlugin.install(
  {
    directive(_name: string, dir: ObjectDirective<HTMLElement, boolean | undefined>) {
      upstreamDirective = dir
    },
  } as unknown as App,
  KIRAKIRA_RIPPLE_CONFIG,
)

export function isReducedMotionActive(doc: Document | undefined = typeof document !== 'undefined' ? document : undefined): boolean {
  if (!doc) return false
  return (
    doc.documentElement.dataset.reducedMotion === 'true'
    || Boolean(doc.defaultView?.matchMedia?.('(prefers-reduced-motion: reduce)').matches)
  )
}

export function isRippleMuted(doc: Document | undefined = typeof document !== 'undefined' ? document : undefined): boolean {
  if (!doc) return false
  return isReducedMotionActive(doc) || doc.documentElement.dataset.ripple === 'false'
}

function isBindingEnabled(value: RippleDirectiveBindingValue): boolean {
  return value !== false && !(typeof value === 'object' && value?.disabled)
}

function applyCustomColor(el: HTMLElement, value: RippleDirectiveBindingValue): void {
  const color = typeof value === 'object' ? value?.color : undefined
  if (color) {
    el.style.setProperty('--ripple', color)
  } else {
    el.style.removeProperty('--ripple')
  }
}

function ownedCircles(el: HTMLElement): HTMLElement[] {
  const out: HTMLElement[] = []
  for (const child of el.children) {
    if (!(child instanceof HTMLElement)) continue
    if (child.classList.contains('ripple-circle')) {
      out.push(child)
    } else if (child.classList.contains('ripple-wrapper')) {
      for (const inner of child.children) {
        if (inner instanceof HTMLElement && inner.classList.contains('ripple-circle')) {
          out.push(inner)
        }
      }
    }
  }
  return out
}

function fadeActiveCircles(el: HTMLElement): void {
  for (const circle of ownedCircles(el)) {
    if (circle.classList.contains('ripple-is-fading')) continue
    circle.classList.add('ripple-is-fading')
    if (typeof circle.animate === 'function') {
      const anim = circle.animate(
        { opacity: [1, 0] },
        { duration: 500, easing: DK_EASINGS.outMax },
      )
      if (anim?.finished) {
        anim.finished.then(() => circle.remove(), () => {})
      } else {
        circle.remove()
      }
    } else {
      circle.remove()
    }
  }
}

function settleAndClearCircles(el: HTMLElement): void {
  for (const circle of ownedCircles(el)) {
    if (typeof circle.getAnimations === 'function') {
      for (const anim of circle.getAnimations()) {
        try {
          anim.finish()
        } catch {
          // Ignore animations that cannot finish synchronously on detached nodes
        }
      }
    }
    circle.remove()
  }
  for (const wrapper of el.querySelectorAll(':scope > .ripple-wrapper')) {
    wrapper.remove()
  }
}

interface HostState {
  binding: DirectiveBinding<RippleDirectiveBindingValue>
  enabled: boolean
  reduced: boolean
  mountedUpstream: boolean
  dispose: () => void
  sync: () => void
}

const hosts = new WeakMap<HTMLElement, HostState>()

function isOverlayBinding(binding: DirectiveBinding<RippleDirectiveBindingValue>): boolean {
  return Boolean(
    binding.modifiers?.overlay
    || (typeof binding.value === 'object' && binding.value?.overlay),
  )
}

function toUpstreamBinding(
  binding: DirectiveBinding<RippleDirectiveBindingValue>,
  active: boolean,
): DirectiveBinding<boolean | undefined> {
  const overlay = isOverlayBinding(binding)
  return {
    ...binding,
    modifiers: overlay ? { ...binding.modifiers, overlay: true } : binding.modifiers,
    value: active,
    oldValue: undefined,
    dir: (upstreamDirective ?? binding.dir) as ObjectDirective<any, boolean | undefined>,
  }
}

function syncUpstreamBinding(state: HostState, el: HTMLElement, active: boolean): void {
  const syntheticBinding = toUpstreamBinding(state.binding, active)
  if (!state.mountedUpstream) {
    if (!active && !state.enabled) return
    state.mountedUpstream = true
    upstreamDirective?.mounted?.(el, syntheticBinding, null as never, null)
  } else {
    upstreamDirective?.updated?.(el, syntheticBinding, null as never, null as never)
  }
}

function mountOrUpdate(el: HTMLElement, binding: DirectiveBinding<RippleDirectiveBindingValue>): void {
  installFocusModalityTracker(el.ownerDocument)
  const enabled = isBindingEnabled(binding.value)
  applyCustomColor(el, binding.value)

  const state = hosts.get(el)
  if (!state) {
    if (!enabled) return
    const abort = new AbortController()
    const cleanups: (() => void)[] = [() => abort.abort()]

    const created: HostState = {
      binding,
      enabled,
      reduced: isRippleMuted(el.ownerDocument),
      mountedUpstream: false,
      sync() {
        if (created.enabled) {
          el.setAttribute('data-dk-ripple-host', '')
          syncUpstreamBinding(created, el, !created.reduced)
          if (isOverlayBinding(created.binding)) {
            el.setAttribute('data-dk-ripple-plane', 'overlay')
            el.classList.remove('ripple-button-cut')
          } else {
            el.removeAttribute('data-dk-ripple-plane')
          }
        } else {
          el.removeAttribute('data-dk-ripple-host')
          el.removeAttribute('data-dk-ripple-plane')
          el.removeAttribute('data-dk-pressed')
          syncUpstreamBinding(created, el, false)
        }
      },
      dispose() {
        for (const fn of cleanups) fn()
        settleAndClearCircles(el)
        el.removeAttribute('data-dk-ripple-host')
        el.removeAttribute('data-dk-ripple-plane')
        el.removeAttribute('data-dk-pressed')
        if (created.mountedUpstream) {
          upstreamDirective?.unmounted?.(el, toUpstreamBinding(created.binding, false), null as never, null as never)
        }
      },
    }

    hosts.set(el, created)

    // Guard upstream bubble-phase pointerdown against right-clicks, disabled hosts,
    // and nested interactive child controls inside compound rows/cards without blocking child events.
    // Restore after el's own bubble phase (never via queueMicrotask, which V8 drains between capture and bubble!).
    el.addEventListener(
      'pointerdown',
      event => {
        if (!created.mountedUpstream) return
        const blocked =
          event.button !== 0
          || !created.enabled
          || created.reduced
          || el.matches(':disabled, [disabled], [aria-disabled="true"]')
          || isNestedAction(event, el)
        if (!blocked) {
          if (el.ownerDocument.defaultView?.getComputedStyle(el).position === 'static') {
            el.style.position = 'relative'
          }
          return
        }
        syncUpstreamBinding(created, el, false)
        let restored = false
        const restore = () => {
          if (restored) return
          restored = true
          el.removeEventListener('pointerdown', restore)
          if (hosts.get(el) === created) created.sync()
        }
        el.addEventListener('pointerdown', restore, { once: true })
        setTimeout(restore, 0)
      },
      { capture: true, signal: abort.signal },
    )

    cleanups.push(
      observePreference(el.ownerDocument, reduced => {
        created.reduced = reduced
        if (reduced) settleAndClearCircles(el)
        created.sync()
      }),
      trackPress(el, {
        disabled: () => !created.enabled,
        end: () => fadeActiveCircles(el),
      }),
    )

    created.sync()
    return
  }

  state.binding = binding
  state.enabled = enabled
  state.sync()
}

export const vRipple: ObjectDirective<HTMLElement, RippleDirectiveBindingValue> = {
  mounted(el, binding) {
    mountOrUpdate(el, binding)
  },
  updated(el, binding) {
    mountOrUpdate(el, binding)
  },
  beforeUnmount(el) {
    hosts.get(el)?.dispose()
    hosts.delete(el)
  },
  getSSRProps() {
    return upstreamDirective?.getSSRProps?.({} as never, null as never) ?? {}
  },
}
