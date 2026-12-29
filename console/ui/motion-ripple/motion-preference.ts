interface MotionPreferences {
  listeners: Set<(rippleMuted: boolean) => void>
  dispose: () => void
  current: () => boolean
}

const preferences = new WeakMap<Document, MotionPreferences>()

export function observePreference(doc: Document, listener: (rippleMuted: boolean) => void) {
  let state = preferences.get(doc)
  if (!state) {
    const media = doc.defaultView?.matchMedia?.('(prefers-reduced-motion: reduce)')
    const current = () =>
      doc.documentElement.dataset.reducedMotion === 'true'
      || doc.documentElement.dataset.ripple === 'false'
      || Boolean(media?.matches)
    const listeners = new Set<(rippleMuted: boolean) => void>()
    let previous = current()
    const notify = () => {
      const muted = current()
      if (muted === previous) return
      previous = muted
      for (const callback of listeners) callback(muted)
    }
    const observer = new MutationObserver(notify)
    observer.observe(doc.documentElement, {
      attributes: true,
      attributeFilter: ['data-reduced-motion', 'data-ripple'],
    })
    media?.addEventListener('change', notify)
    state = {
      current,
      listeners,
      dispose() {
        observer.disconnect()
        media?.removeEventListener('change', notify)
      },
    }
    preferences.set(doc, state)
  }
  const shared = state
  shared.listeners.add(listener)
  listener(shared.current())
  return () => {
    shared.listeners.delete(listener)
    if (shared.listeners.size) return
    shared.dispose()
    preferences.delete(doc)
  }
}
