export type InputModality = 'keyboard' | 'pointer'

interface DocModalityState {
  modality: InputModality
  pendingOverlayRestore: boolean
  pendingClearTimer?: ReturnType<typeof setTimeout>
}

const docStates = new WeakMap<Document, DocModalityState>()

const POINTER_RESTORED_ATTR = 'data-dk-pointer-restored'
const FOCUS_RESTORED_ATTR = 'data-dk-focus-restored'
const POINTER_FOCUS_ATTR = 'data-dk-pointer-focus'

const NON_NAVIGATION_KEYS = new Set([
  'Shift',
  'Control',
  'Alt',
  'Meta',
  'AltGraph',
  'OS',
  'CapsLock',
  'NumLock',
  'ScrollLock',
  'PrintScreen',
  'Pause',
  'Insert',
  'ContextMenu',
])

const NON_TEXT_INPUT_TYPES = new Set([
  'button',
  'checkbox',
  'radio',
  'submit',
  'reset',
  'range',
  'file',
  'color',
])

function isEditableTextTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  if (target instanceof HTMLTextAreaElement || target.isContentEditable) return true
  if (target instanceof HTMLInputElement) {
    return !NON_TEXT_INPUT_TYPES.has(target.type)
  }
  return false
}

function isKeyboardModalityEvent(event: KeyboardEvent): boolean {
  if (NON_NAVIGATION_KEYS.has(event.key)) {
    return false
  }
  if (event.metaKey || event.altKey || event.ctrlKey) {
    return event.key === 'Tab' || event.key === 'Escape' || event.key === 'F8'
  }
  if (isEditableTextTarget(event.target)) {
    return event.key === 'Tab' || event.key === 'Escape'
  }
  return true
}

function clearPendingRestore(state: DocModalityState): void {
  state.pendingOverlayRestore = false
  if (state.pendingClearTimer !== undefined) {
    clearTimeout(state.pendingClearTimer)
    state.pendingClearTimer = undefined
  }
}

function stampPointerFocusedElement(target: HTMLElement): void {
  if (target.hasAttribute(POINTER_FOCUS_ATTR)) return
  target.setAttribute(POINTER_FOCUS_ATTR, '')
  const clearOnBlur = () => {
    target.removeAttribute(POINTER_FOCUS_ATTR)
    target.removeEventListener('blur', clearOnBlur)
  }
  target.addEventListener('blur', clearOnBlur, { once: true })
}

function ensureDocState(doc: Document): DocModalityState {
  const existing = docStates.get(doc)
  if (existing) return existing

  const state: DocModalityState = {
    modality: 'keyboard',
    pendingOverlayRestore: false,
  }
  docStates.set(doc, state)

  const setPointer = () => {
    state.modality = 'pointer'
    if (doc.documentElement) {
      doc.documentElement.dataset.inputModality = 'pointer'
    }
  }

  doc.addEventListener('pointerdown', setPointer, { capture: true, passive: true })
  doc.addEventListener('mousedown', setPointer, { capture: true, passive: true })
  doc.addEventListener('touchstart', setPointer, { capture: true, passive: true })

  doc.addEventListener(
    'keydown',
    (event: KeyboardEvent) => {
      if (!isKeyboardModalityEvent(event)) return
      state.modality = 'keyboard'
      if (doc.documentElement) {
        doc.documentElement.dataset.inputModality = 'keyboard'
      }
      const active = doc.activeElement
      if (active instanceof HTMLElement) {
        active.removeAttribute(POINTER_RESTORED_ATTR)
        active.removeAttribute(POINTER_FOCUS_ATTR)
      }
    },
    { capture: true },
  )

  doc.addEventListener(
    'focusin',
    (event: FocusEvent) => {
      const target = event.target
      if (!(target instanceof HTMLElement)) return
      if (state.pendingOverlayRestore || target.hasAttribute(FOCUS_RESTORED_ATTR)) {
        clearPendingRestore(state)
        stampRestoredElement(target, state.modality === 'pointer')
        return
      }
      if (state.modality === 'pointer' && !isEditableTextTarget(target)) {
        stampPointerFocusedElement(target)
      }
    },
    { capture: true },
  )

  return state
}

function stampRestoredElement(target: HTMLElement, suppressFocusRing: boolean): void {
  target.setAttribute(FOCUS_RESTORED_ATTR, '')
  if (suppressFocusRing) {
    target.setAttribute(POINTER_RESTORED_ATTR, '')
    stampPointerFocusedElement(target)
  }

  const clearPointerAttr = () => {
    target.removeAttribute(POINTER_RESTORED_ATTR)
    target.removeEventListener('blur', clearPointerAttr)
  }
  if (suppressFocusRing) {
    target.addEventListener('blur', clearPointerAttr, { once: true })
  }

  const clearRestoredFlag = () => {
    target.removeAttribute(FOCUS_RESTORED_ATTR)
  }
  if (typeof requestAnimationFrame === 'function') {
    requestAnimationFrame(() => setTimeout(clearRestoredFlag, 0))
  } else {
    setTimeout(clearRestoredFlag, 0)
  }
}

export function installFocusModalityTracker(
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): void {
  if (doc) ensureDocState(doc)
}

export function getInputModality(
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): InputModality {
  if (!doc) return 'keyboard'
  return ensureDocState(doc).modality
}

export function markOverlayFocusRestorationWindow(
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): void {
  if (!doc) return
  const state = ensureDocState(doc)
  clearPendingRestore(state)
  state.pendingOverlayRestore = true
  // Reka FocusScope restores focus inside `setTimeout(..., 0)`. Clear on the following macrotask
  // so no stale suppression leaks if an unmounted overlay had no focusable opener.
  state.pendingClearTimer = setTimeout(() => {
    state.pendingClearTimer = setTimeout(() => {
      clearPendingRestore(state)
    }, 0)
  }, 0)
}

export function isFocusRestorationActive(el: Element | null | undefined): boolean {
  if (!el) return false
  return el.hasAttribute(FOCUS_RESTORED_ATTR) || el.hasAttribute(POINTER_RESTORED_ATTR)
}

export function captureActiveElement(
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): HTMLElement | null {
  if (!doc) return null
  let active = doc.activeElement instanceof HTMLElement ? doc.activeElement : null
  while (active?.shadowRoot?.activeElement instanceof HTMLElement) {
    active = active.shadowRoot.activeElement
  }
  return active
}

export function restoreOverlayFocus(
  target: HTMLElement | null | undefined,
  options?: { modality?: InputModality },
): void {
  if (!target || !target.isConnected) return
  const doc = target.ownerDocument
  const state = ensureDocState(doc)
  const modality = options?.modality ?? state.modality
  clearPendingRestore(state)
  stampRestoredElement(target, modality === 'pointer')
  target.focus({ preventScroll: true })
  clearPendingRestore(state)
}
