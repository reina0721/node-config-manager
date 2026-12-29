import { reactive } from 'vue'

export type ToastTone = 'info' | 'success' | 'warning' | 'error'

export interface DkToastItem {
  id: string
  tone: ToastTone
  title: string
  detail?: string
  requestId?: string
  durationMs: number
}

const state = reactive<{ items: DkToastItem[] }>({
  items: [],
})

let counter = 0

export function pushToast(input: {
  tone?: ToastTone
  title: string
  detail?: string
  requestId?: string
  durationMs?: number
}): string {
  const id = `dk-toast-${++counter}`
  const durationMs = input.durationMs ?? (input.tone === 'error' ? 7000 : 4000)
  const item: DkToastItem = {
    id,
    tone: input.tone ?? 'info',
    title: input.title,
    detail: input.detail,
    requestId: input.requestId,
    durationMs,
  }
  state.items.push(item)
  if (state.items.length > 5) {
    state.items.shift()
  }
  return id
}

export function dismissToast(id: string): void {
  const idx = state.items.findIndex(item => item.id === id)
  if (idx >= 0) {
    state.items.splice(idx, 1)
  }
}

export function useToast() {
  return {
    items: state.items,
    push: pushToast,
    dismiss: dismissToast,
    success: (title: string, detail?: string) => pushToast({ tone: 'success', title, detail }),
    info: (title: string, detail?: string) => pushToast({ tone: 'info', title, detail }),
    warning: (title: string, detail?: string) => pushToast({ tone: 'warning', title, detail }),
    error: (title: string, detail?: string, requestId?: string) =>
      pushToast({ tone: 'error', title, detail, requestId }),
  }
}
