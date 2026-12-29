import { onBeforeUnmount, onMounted } from 'vue'
import { useRouter } from 'vue-router'

const OPEN_MODAL_SELECTOR = [
  '[data-dk-modal-surface][data-state="open"]',
  '[role="dialog"][data-state="open"]',
  '[role="alertdialog"][data-state="open"]',
].join(', ')

const CLOSING_MODAL_SELECTOR = [
  '[data-dk-modal-surface][data-state="closed"]',
  '[role="dialog"][data-state="closed"]',
  '[role="alertdialog"][data-state="closed"]',
].join(', ')

/**
 * Deterministically scrubs orphaned body/html scroll & pointer-event locks when
 * zero modal overlays remain open in the document.
 *
 * Returns true if an orphaned lock was found and cleared.
 */
export function reconcileOrphanedOverlayLocks(doc: Document | undefined = typeof document !== 'undefined' ? document : undefined): boolean {
  if (!doc || !doc.body) return false
  if (doc.querySelector(OPEN_MODAL_SELECTOR)) return false

  let repaired = false
  const body = doc.body
  const root = doc.documentElement

  if (body.style.overflow === 'hidden' || body.style.overflowY === 'hidden') {
    body.style.overflow = ''
    body.style.overflowY = ''
    repaired = true
  }
  if (body.style.pointerEvents === 'none') {
    body.style.pointerEvents = ''
    repaired = true
  }
  if (body.style.paddingRight) {
    body.style.paddingRight = ''
    repaired = true
  }
  if (body.hasAttribute('data-scroll-locked')) {
    body.removeAttribute('data-scroll-locked')
    repaired = true
  }
  if (root && (root.style.overflow === 'hidden' || root.style.overflowY === 'hidden')) {
    root.style.overflow = ''
    root.style.overflowY = ''
    repaired = true
  }
  return repaired
}

/**
 * Shell-level invariant guard that guarantees route navigations and nested
 * modal/drawer exits can never leave document.body permanently unscrollable
 * or pointer-blocked.
 */
export function useOverlaySafetyGuard(): void {
  const router = useRouter()
  let sweepTimer: ReturnType<typeof setTimeout> | null = null
  let observer: MutationObserver | null = null

  function clearSweepTimer() {
    if (sweepTimer !== null) {
      clearTimeout(sweepTimer)
      sweepTimer = null
    }
  }

  function scheduleReconcile(delayMs = 280) {
    if (typeof document === 'undefined') return
    clearSweepTimer()
    sweepTimer = setTimeout(() => {
      sweepTimer = null
      if (typeof document === 'undefined') return
      // If a closing portal is still finishing its short exit animation, wait one more beat.
      if (document.querySelector(CLOSING_MODAL_SELECTOR) && !document.querySelector(OPEN_MODAL_SELECTOR)) {
        sweepTimer = setTimeout(() => {
          sweepTimer = null
          reconcileOrphanedOverlayLocks(document)
        }, 220)
        return
      }
      reconcileOrphanedOverlayLocks(document)
    }, delayMs)
  }

  const stopAfterEach = router.afterEach(() => {
    if (typeof document === 'undefined') return
    // Immediate scrub if no modal is open, followed by a post-transition safety sweep.
    reconcileOrphanedOverlayLocks(document)
    scheduleReconcile(320)
  })

  onMounted(() => {
    if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return
    observer = new MutationObserver(() => {
      if (!document.querySelector(OPEN_MODAL_SELECTOR)) {
        const body = document.body
        if (
          body.style.overflow === 'hidden'
          || body.style.pointerEvents === 'none'
          || body.hasAttribute('data-scroll-locked')
        ) {
          scheduleReconcile(280)
        }
      }
    })
    observer.observe(document.body, {
      attributes: true,
      attributeFilter: ['style', 'data-scroll-locked'],
      childList: true,
    })
  })

  onBeforeUnmount(() => {
    stopAfterEach()
    clearSweepTimer()
    observer?.disconnect()
    observer = null
  })
}
