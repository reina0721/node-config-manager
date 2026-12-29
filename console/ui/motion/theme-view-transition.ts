import { DK_EASINGS } from '../motion-ripple/directive.ts'

export type EffectiveThemeScheme = 'light' | 'dark'

export interface ThemeTransitionOrigin {
  x: number
  y: number
  endRadius: number
}

interface ViewTransitionHandle {
  ready: Promise<void>
  finished: Promise<void>
  skipTransition?: () => void
}

type StartViewTransitionFn = (updateCallback: () => void | Promise<void>) => ViewTransitionHandle

type RecordedInteraction =
  | { kind: 'point'; x: number; y: number; at: number }
  | { kind: 'element'; target: Element; at: number }

interface OriginTrackerState {
  lastPointer: { x: number; y: number; at: number } | null
  lastInteraction: RecordedInteraction | null
  lastKeyboardAt: number
  dispose: () => void
}

interface InFlightThemeTransition {
  id: number
  targetTheme: EffectiveThemeScheme
  hasAppliedUpdate: boolean
  applyLatestDom: () => void
  abort: (flushLatestDom: boolean) => void
}

const ORIGIN_FRESHNESS_MS = 400
const BASE_VIEW_TRANSITION_DURATION_MS = 300

const ACTIVATION_KEYS = new Set([
  'Enter',
  ' ',
  'Spacebar',
  'ArrowLeft',
  'ArrowRight',
  'ArrowUp',
  'ArrowDown',
  'Home',
  'End',
])

const STOP_TRANSITION_CSS = `
*,
*::before,
*::after,
::-webkit-progress-value {
  -webkit-transition: none !important;
  -moz-transition: none !important;
  transition: none !important;
}
::-moz-progress-bar {
  -moz-transition: none !important;
  transition: none !important;
}
::view-transition-old(root),
::view-transition-new(root) {
  mix-blend-mode: normal;
  transition: none !important;
  animation: none !important;
}
::view-transition-old(*),
::view-transition-new(*),
::view-transition-old(::before),
::view-transition-new(::before),
::view-transition-old(::after),
::view-transition-new(::after) {
  transition: none !important;
}
`

const originTrackers = new WeakMap<Document, OriginTrackerState>()
const inFlightTransitions = new WeakMap<Document, InFlightThemeTransition>()
let nextTransitionId = 0

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now()
}

function getElementCenter(el: Element | null | undefined): { x: number; y: number } | null {
  if (!el || typeof el.getBoundingClientRect !== 'function') return null
  const rect = el.getBoundingClientRect()
  if (rect.width <= 0 && rect.height <= 0) return null
  return {
    x: rect.left + rect.width / 2,
    y: rect.top + rect.height / 2,
  }
}

/**
 * Installs a capture-phase interaction tracker on `doc` (idempotent & SSR-safe) so day/night
 * circular View Transitions originate from the exact pointer coordinates or keyboard-activated
 * control center, while expiring stale interactions so ambient OS scheme changes radiate from center.
 */
export function installThemeTransitionOriginTracker(
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): () => void {
  if (!doc) return () => {}
  const existing = originTrackers.get(doc)
  if (existing) return existing.dispose

  const abort = new AbortController()
  const state: OriginTrackerState = {
    lastPointer: null,
    lastInteraction: null,
    lastKeyboardAt: -Infinity,
    dispose() {
      abort.abort()
      originTrackers.delete(doc)
    },
  }

  doc.addEventListener(
    'pointerdown',
    (ev: PointerEvent) => {
      if (ev.isPrimary === false || (ev.pointerType === 'mouse' && ev.button !== 0)) return
      state.lastPointer = { x: ev.clientX, y: ev.clientY, at: nowMs() }
    },
    { capture: true, passive: true, signal: abort.signal },
  )

  doc.addEventListener(
    'keydown',
    (ev: KeyboardEvent) => {
      if (ACTIVATION_KEYS.has(ev.key)) {
        state.lastKeyboardAt = nowMs()
      }
    },
    { capture: true, passive: true, signal: abort.signal },
  )

  doc.addEventListener(
    'click',
    (ev: MouseEvent) => {
      const timestamp = nowMs()
      const hasCoordinates = ev.clientX !== 0 || ev.clientY !== 0
      if (ev.detail > 0 || hasCoordinates) {
        state.lastInteraction = {
          kind: 'point',
          x: ev.clientX,
          y: ev.clientY,
          at: timestamp,
        }
        return
      }
      if (ev.target instanceof Element) {
        state.lastInteraction = {
          kind: 'element',
          target: ev.target,
          at: timestamp,
        }
      }
    },
    { capture: true, passive: true, signal: abort.signal },
  )

  originTrackers.set(doc, state)
  return state.dispose
}

export function resolveThemeTransitionOrigin(doc: Document): ThemeTransitionOrigin {
  const win = doc.defaultView
  const root = doc.documentElement
  const vw = Math.max(win?.innerWidth ?? 0, root?.clientWidth ?? 0, win?.visualViewport?.width ?? 0, 1)
  const vh = Math.max(win?.innerHeight ?? 0, root?.clientHeight ?? 0, win?.visualViewport?.height ?? 0, 1)

  let x = vw / 2
  let y = vh / 2
  const state = originTrackers.get(doc)
  const currentNow = nowMs()

  if (state) {
    const interaction = state.lastInteraction
    if (interaction && currentNow - interaction.at <= ORIGIN_FRESHNESS_MS) {
      if (interaction.kind === 'point') {
        x = interaction.x
        y = interaction.y
      } else {
        const center = getElementCenter(interaction.target)
        if (center) {
          x = center.x
          y = center.y
        }
      }
    } else if (state.lastPointer && currentNow - state.lastPointer.at <= ORIGIN_FRESHNESS_MS) {
      x = state.lastPointer.x
      y = state.lastPointer.y
    } else if (
      currentNow - state.lastKeyboardAt <= ORIGIN_FRESHNESS_MS
      && doc.activeElement
      && doc.activeElement !== doc.body
      && doc.activeElement !== root
    ) {
      const center = getElementCenter(doc.activeElement)
      if (center) {
        x = center.x
        y = center.y
      }
    }
  }

  const endRadius = Math.hypot(Math.max(x, vw - x), Math.max(y, vh - y))
  return { x, y, endRadius }
}

/**
 * Freezes all element and pseudo-element CSS transitions during View Transition snapshot capture
 * and clip-path reveal (ported from KIRAKIRA-Cerasus `stopTransition`), ensuring both snapshots
 * reflect pure crisp target colors without intermediate CSS interpolation muddying the circle.
 */
export function suppressCssTransitions(doc: Document): () => void {
  const SheetCtor = doc.defaultView?.CSSStyleSheet ?? globalThis.CSSStyleSheet
  if (typeof SheetCtor === 'function' && 'adoptedStyleSheets' in doc && Array.isArray(doc.adoptedStyleSheets)) {
    try {
      const sheet = new SheetCtor()
      sheet.replaceSync(STOP_TRANSITION_CSS)
      doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet]
      let cleaned = false
      return () => {
        if (cleaned) return
        cleaned = true
        try {
          doc.adoptedStyleSheets = doc.adoptedStyleSheets.filter(item => item !== sheet)
        } catch {
          // Ignore teardown on detached documents
        }
      }
    } catch {
      // Fall through to <style> injection when constructable stylesheets are restricted
    }
  }

  const styleEl = doc.createElement('style')
  styleEl.dataset.dkStopTransition = 'true'
  styleEl.textContent = STOP_TRANSITION_CSS
  ;(doc.head ?? doc.documentElement)?.appendChild(styleEl)
  let cleaned = false
  return () => {
    if (cleaned) return
    cleaned = true
    styleEl.remove()
  }
}

function getStartViewTransition(doc: Document): StartViewTransitionFn | null {
  const candidate = (doc as Document & { startViewTransition?: unknown }).startViewTransition
  if (typeof candidate !== 'function') return null
  return (candidate as StartViewTransitionFn).bind(doc)
}

function resolveScaledDurationMs(doc: Document): number {
  const root = doc.documentElement
  const inlineVal = root.style.getPropertyValue('--dk-motion-scale').trim()
  const raw = inlineVal || doc.defaultView?.getComputedStyle(root).getPropertyValue('--dk-motion-scale').trim() || '1'
  const parsed = Number.parseFloat(raw)
  const scale = Number.isFinite(parsed) && parsed >= 0 ? parsed : 1
  return Math.round(BASE_VIEW_TRANSITION_DURATION_MS * scale)
}

export function getScheduledThemeMode(doc: Document): EffectiveThemeScheme | undefined {
  return inFlightTransitions.get(doc)?.targetTheme
}

export function coalesceSameThemeDomUpdate(
  doc: Document,
  targetTheme: EffectiveThemeScheme,
  applyDomChanges: () => void,
): boolean {
  const current = inFlightTransitions.get(doc)
  if (!current || current.targetTheme !== targetTheme) return false
  if (!current.hasAppliedUpdate) {
    current.applyLatestDom = applyDomChanges
  } else {
    applyDomChanges()
  }
  return true
}

export function cancelActiveThemeViewTransition(doc: Document, flushLatestDom = false): void {
  inFlightTransitions.get(doc)?.abort(flushLatestDom)
}

export function canRunThemeCircleViewTransition(doc: Document): boolean {
  if (doc.visibilityState === 'hidden') return false
  return getStartViewTransition(doc) !== null
}

/**
 * Executes KIRAKIRA-Cerasus's asymmetric circular day/night View Transition:
 * - Night -> Day (`targetTheme === 'light'`, `spread`): new Light view sits on top and expands `0 -> endRadius`.
 * - Day -> Night (`targetTheme === 'dark'`, `contract`): old Light view sits on top and contracts `endRadius -> 0`.
 */
export function runThemeCircleViewTransition(options: {
  doc: Document
  targetTheme: EffectiveThemeScheme
  applyDomChanges: () => void
}): void {
  const { doc, targetTheme, applyDomChanges } = options
  const startVt = getStartViewTransition(doc)
  if (!startVt || doc.visibilityState === 'hidden') {
    cancelActiveThemeViewTransition(doc, false)
    applyDomChanges()
    return
  }

  const root = doc.documentElement
  const { x, y, endRadius } = resolveThemeTransitionOrigin(doc)

  const existing = inFlightTransitions.get(doc)
  if (existing) {
    const wasApplied = existing.hasAppliedUpdate
    existing.abort(false)
    // If the previous transition had not mutated the DOM yet and the live DOM already matches targetTheme,
    // apply the latest tokens synchronously without launching a redundant flash transition.
    if (!wasApplied && root.dataset.theme === targetTheme) {
      applyDomChanges()
      return
    }
  }

  const duration = resolveScaledDurationMs(doc)
  if (duration <= 0) {
    applyDomChanges()
    return
  }

  const isSpread = targetTheme === 'light'
  const direction = isSpread ? 'spread' : 'contract'
  const id = ++nextTransitionId
  const restoreTransitions = suppressCssTransitions(doc)
  root.style.setProperty('--dk-vt-x', `${x}px`)
  root.style.setProperty('--dk-vt-y', `${y}px`)
  root.dataset.dkThemeVt = direction

  let aborted = false
  let activeAnimation: Animation | undefined
  let transition: ViewTransitionHandle | undefined

  const cleanup = () => {
    const anim = activeAnimation
    activeAnimation = undefined
    try {
      anim?.cancel()
    } catch {
      // Ignore cancel errors on already-detached animations
    }
    restoreTransitions()
    if (inFlightTransitions.get(doc)?.id === id) {
      inFlightTransitions.delete(doc)
      delete root.dataset.dkThemeVt
      root.style.removeProperty('--dk-vt-x')
      root.style.removeProperty('--dk-vt-y')
    }
  }

  const entry: InFlightThemeTransition = {
    id,
    targetTheme,
    hasAppliedUpdate: false,
    applyLatestDom: applyDomChanges,
    abort(flushLatestDom: boolean) {
      if (aborted) return
      aborted = true
      if (flushLatestDom && !entry.hasAppliedUpdate) {
        entry.hasAppliedUpdate = true
        entry.applyLatestDom()
      }
      try {
        activeAnimation?.cancel()
      } catch {
        // Ignore animation cancel errors
      }
      try {
        transition?.skipTransition?.()
      } catch {
        // Ignore skip errors on already-finished transitions
      }
      cleanup()
    },
  }

  inFlightTransitions.set(doc, entry)

  try {
    transition = startVt(() => {
      if (aborted) return
      entry.hasAppliedUpdate = true
      entry.applyLatestDom()
    })
  } catch {
    aborted = true
    if (!entry.hasAppliedUpdate) {
      entry.hasAppliedUpdate = true
      entry.applyLatestDom()
    }
    cleanup()
    return
  }

  // Always attach rejection handlers immediately so skipped transitions never trigger unhandledrejection.
  transition.ready.catch(() => {})
  transition.finished.catch(() => {})

  const activeTransition = transition
  void (async () => {
    try {
      await activeTransition.ready
      if (aborted) return

      const expandFrames = [
        `circle(0px at ${x}px ${y}px)`,
        `circle(${endRadius}px at ${x}px ${y}px)`,
      ]
      const clipPath = isSpread ? expandFrames : [expandFrames[1]!, expandFrames[0]!]
      const pseudoElement = isSpread
        ? '::view-transition-new(root)'
        : '::view-transition-old(root)'

      if (typeof root.animate === 'function') {
        activeAnimation = root.animate(
          { clipPath },
          {
            duration,
            easing: DK_EASINGS.viewTransition,
            fill: 'both',
            pseudoElement,
          },
        )
        await activeAnimation.finished?.catch(() => {})
      }
      await activeTransition.finished.catch(() => {})
    } catch {
      // Aborted or unsupported pseudo-element animation
    } finally {
      cleanup()
    }
  })()
}
