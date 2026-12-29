import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DK_EASINGS } from '../motion-ripple/directive.ts'
import { applyVisualSettingsToDocument } from '../tokens/palette.ts'
import {
  cancelActiveThemeViewTransition,
  installThemeTransitionOriginTracker,
  resolveThemeTransitionOrigin,
} from './theme-view-transition.ts'

function deferred<T = void>() {
  let resolve!: (val: T | PromiseLike<T>) => void
  let reject!: (reason?: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

describe('KIRAKIRA circular day/night View Transition engine', () => {
  let disposeTracker: (() => void) | undefined
  let storageValues: Map<string, string>

  beforeEach(() => {
    storageValues = new Map<string, string>()
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => storageValues.get(k) ?? null,
      setItem: (k: string, v: string) => storageValues.set(k, v),
      removeItem: (k: string) => storageValues.delete(k),
    })
    Object.defineProperty(window, 'innerWidth', { value: 1440, configurable: true, writable: true })
    Object.defineProperty(window, 'innerHeight', { value: 900, configurable: true, writable: true })
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true })

    const root = document.documentElement
    root.removeAttribute('style')
    root.removeAttribute('data-theme')
    root.removeAttribute('data-booting')
    root.removeAttribute('data-reduced-motion')
    root.removeAttribute('data-dk-theme-vt')
    root.removeAttribute('data-theme-transitioning')
    root.removeAttribute('data-colored-sidebar')
    disposeTracker = installThemeTransitionOriginTracker(document)
  })

  afterEach(() => {
    cancelActiveThemeViewTransition(document, false)
    disposeTracker?.()
    Reflect.deleteProperty(document, 'startViewTransition')
    Reflect.deleteProperty(document.documentElement, 'animate')
    for (const el of document.querySelectorAll('style[data-dk-stop-transition]')) {
      el.remove()
    }
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('resolves origin across pointer click, keyboard control center, and expired ambient OS fallback', () => {
    let clock = 1000
    vi.spyOn(performance, 'now').mockImplementation(() => clock)

    // 1. Real pointer click -> exact (clientX, clientY)
    document.dispatchEvent(new MouseEvent('click', { bubbles: true, clientX: 360, clientY: 200, detail: 1 }))
    const pointerOrigin = resolveThemeTransitionOrigin(document)
    expect(pointerOrigin).toEqual({
      x: 360,
      y: 200,
      endRadius: Math.hypot(1440 - 360, 900 - 200),
    })

    // 2. Keyboard synthetic click (detail === 0, clientX === 0, clientY === 0) -> control geometric center
    clock += 500
    const cardBtn = document.createElement('button')
    cardBtn.getBoundingClientRect = () =>
      ({ left: 520, top: 300, width: 200, height: 110, right: 720, bottom: 410, x: 520, y: 300, toJSON: () => ({}) }) as DOMRect
    document.body.appendChild(cardBtn)
    try {
      cardBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, clientX: 0, clientY: 0, detail: 0 }))
      const keyboardOrigin = resolveThemeTransitionOrigin(document)
      expect(keyboardOrigin.x).toBe(620)
      expect(keyboardOrigin.y).toBe(355)
    } finally {
      cardBtn.remove()
    }

    // 3. Stale interaction (> 400ms later, e.g. OS prefers-color-scheme sunset flip) -> viewport center (720, 450)
    clock += 1200
    const ambientOrigin = resolveThemeTransitionOrigin(document)
    expect(ambientOrigin.x).toBe(720)
    expect(ambientOrigin.y).toBe(450)
  })

  it('contracts ::view-transition-old(root) on light -> dark, cancels finished pseudo animations on cleanup, and spreads ::view-transition-new(root) on dark -> light with motionScale', async () => {
    const animateCalls: Array<{ keyframes: Keyframe[] | PropertyIndexedKeyframes | null; options: KeyframeAnimationOptions }> = []
    const cancelSpies: Array<ReturnType<typeof vi.fn>> = []
    let animDone = deferred()
    let vtReady = deferred()
    let vtFinished = deferred()
    let pendingUpdate: (() => void | Promise<void>) | undefined

    ;(document.documentElement as unknown as Record<string, unknown>).animate = vi.fn(
      (keyframes: Keyframe[] | PropertyIndexedKeyframes | null, options: KeyframeAnimationOptions) => {
        animateCalls.push({ keyframes, options })
        const cancel = vi.fn()
        cancelSpies.push(cancel)
        return {
          finished: animDone.promise,
          cancel,
        }
      },
    )
    ;(document as unknown as Record<string, unknown>).startViewTransition = vi.fn(
      (cb: () => void | Promise<void>) => {
        pendingUpdate = cb
        return {
          ready: vtReady.promise,
          finished: vtFinished.promise,
          skipTransition: vi.fn(),
        }
      },
    )

    // Seed initial light mode
    applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: false })
    expect(document.documentElement.dataset.theme).toBe('light')

    // Apply 1.3x relaxed motion scale (300ms * 1.3 = 390ms)
    document.documentElement.style.setProperty('--dk-motion-scale', '1.3')

    // Click at (400, 250) to switch Light -> Dark (Day -> Night: old Light layer contracts inward)
    document.dispatchEvent(new MouseEvent('click', { bubbles: true, clientX: 400, clientY: 250, detail: 1 }))
    applyVisualSettingsToDocument({ themeType: 'dark', reducedMotion: false })

    // Before View Transition captures old snapshot, live DOM still holds 'light' while CSS transitions are frozen
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(document.documentElement.dataset.dkThemeVt).toBe('contract')
    expect(document.documentElement.style.getPropertyValue('--dk-vt-x')).toBe('400px')
    expect(document.documentElement.style.getPropertyValue('--dk-vt-y')).toBe('250px')
    expect(document.documentElement.dataset.themeTransitioning).toBeUndefined()

    // Simulate browser capturing old snapshot -> running update callback -> ready
    await pendingUpdate?.()
    expect(document.documentElement.dataset.theme).toBe('dark')
    vtReady.resolve()
    await Promise.resolve()
    await Promise.resolve()

    const expectedRadius = Math.hypot(1440 - 400, 900 - 250)
    expect(animateCalls).toHaveLength(1)
    expect(animateCalls[0]?.keyframes).toEqual({
      clipPath: [
        `circle(${expectedRadius}px at 400px 250px)`,
        'circle(0px at 400px 250px)',
      ],
    })
    expect(animateCalls[0]?.options).toMatchObject({
      duration: 390,
      easing: DK_EASINGS.viewTransition,
      fill: 'both',
      pseudoElement: '::view-transition-old(root)',
    })

    // Keep fill: 'both' alive while ::view-transition is still tearing down so no 1-frame flash occurs,
    // then cancel the WAAPI animation once transition.finished resolves so no zombie clip-path remains.
    animDone.resolve()
    await Promise.resolve()
    expect(cancelSpies[0]).not.toHaveBeenCalled()

    vtFinished.resolve()
    await new Promise(resolve => setTimeout(resolve, 0))
    expect(cancelSpies[0]).toHaveBeenCalledTimes(1)
    expect(document.documentElement.dataset.dkThemeVt).toBeUndefined()
    expect(document.documentElement.style.getPropertyValue('--dk-vt-x')).toBe('')
    expect(document.documentElement.style.getPropertyValue('--dk-vt-y')).toBe('')
    expect(document.querySelectorAll('style[data-dk-stop-transition]')).toHaveLength(0)

    // Now click at (900, 120) to switch Dark -> Light (Night -> Day: new Light layer spreads outward)
    animDone = deferred()
    vtReady = deferred()
    vtFinished = deferred()
    document.documentElement.style.setProperty('--dk-motion-scale', '0.75')
    document.dispatchEvent(new MouseEvent('click', { bubbles: true, clientX: 900, clientY: 120, detail: 1 }))
    applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: false })

    expect(document.documentElement.dataset.dkThemeVt).toBe('spread')
    expect(document.documentElement.style.getPropertyValue('--dk-vt-x')).toBe('900px')
    expect(document.documentElement.style.getPropertyValue('--dk-vt-y')).toBe('120px')
    await pendingUpdate?.()
    expect(document.documentElement.dataset.theme).toBe('light')
    vtReady.resolve()
    await Promise.resolve()
    await Promise.resolve()

    const spreadRadius = Math.hypot(900, 900 - 120)
    expect(animateCalls).toHaveLength(2)
    expect(animateCalls[1]?.keyframes).toEqual({
      clipPath: [
        'circle(0px at 900px 120px)',
        `circle(${spreadRadius}px at 900px 120px)`,
      ],
    })
    expect(animateCalls[1]?.options).toMatchObject({
      duration: 225,
      easing: DK_EASINGS.viewTransition,
      fill: 'both',
      pseudoElement: '::view-transition-new(root)',
    })

    animDone.resolve()
    vtFinished.resolve()
    await new Promise(resolve => setTimeout(resolve, 0))
    expect(cancelSpies[1]).toHaveBeenCalledTimes(1)
    expect(document.documentElement.dataset.dkThemeVt).toBeUndefined()
    expect(document.documentElement.style.getPropertyValue('--dk-vt-x')).toBe('')
    expect(document.documentElement.style.getPropertyValue('--dk-vt-y')).toBe('')
  })

  it('coalesces rapid same-theme follow-up patches and cleanly cancels superseded transitions with zero unhandled rejections', async () => {
    const callbacks: Array<() => void | Promise<void>> = []
    const skipped: number[] = []
    let callIndex = 0

    ;(document.documentElement as unknown as Record<string, unknown>).animate = vi.fn(() => ({
      finished: Promise.resolve(),
      cancel: vi.fn(),
    }))
    ;(document as unknown as Record<string, unknown>).startViewTransition = vi.fn(
      (cb: () => void | Promise<void>) => {
        const idx = ++callIndex
        callbacks.push(cb)
        const ready = deferred()
        const finished = deferred()
        return {
          ready: ready.promise,
          finished: finished.promise,
          skipTransition: () => {
            skipped.push(idx)
            // Per W3C View Transitions spec, skipTransition rejects ready with AbortError
            // while still invoking updateCallback asynchronously.
            ready.reject(new DOMException('Transition skipped', 'AbortError'))
            finished.resolve()
            queueMicrotask(() => {
              void cb()
            })
          },
        }
      },
    )

    applyVisualSettingsToDocument({ themeType: 'light', coloredSidebar: false, reducedMotion: false })

    // 1. Trigger light -> dark, then immediately add coloredSidebar: true BEFORE Frame 1 updateCallback runs
    applyVisualSettingsToDocument({ themeType: 'dark', coloredSidebar: false, reducedMotion: false })
    applyVisualSettingsToDocument({ themeType: 'dark', coloredSidebar: true, reducedMotion: false })

    // Coalesced into the single View Transition without starting a second one
    expect(callbacks).toHaveLength(1)
    await callbacks[0]?.()
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(document.documentElement.dataset.coloredSidebar).toBe('true')

    // 2. Start dark -> light, then immediately reverse back to dark BEFORE Frame 1 updateCallback runs:
    //    The unapplied 'light' transition is skipped and its queued W3C updateCallback must NOT overwrite 'dark'!
    applyVisualSettingsToDocument({ themeType: 'light', coloredSidebar: true, reducedMotion: false })
    expect(callbacks).toHaveLength(2)
    applyVisualSettingsToDocument({ themeType: 'dark', coloredSidebar: false, reducedMotion: false })
    expect(skipped).toContain(2)

    await new Promise(resolve => setTimeout(resolve, 0))
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(document.documentElement.dataset.coloredSidebar).toBe('false')
    expect(document.documentElement.dataset.dkThemeVt).toBeUndefined()
  })

  it('bypasses circular View Transitions immediately when reducedMotion or data-booting is active', () => {
    const startVt = vi.fn()
    ;(document as Document & { startViewTransition: unknown }).startViewTransition = startVt

    applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: false })
    applyVisualSettingsToDocument({ themeType: 'dark', reducedMotion: true })
    expect(startVt).not.toHaveBeenCalled()
    expect(document.documentElement.dataset.theme).toBe('dark')

    document.documentElement.dataset.booting = 'true'
    applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: false })
    expect(startVt).not.toHaveBeenCalled()
    expect(document.documentElement.dataset.theme).toBe('light')
  })
})
