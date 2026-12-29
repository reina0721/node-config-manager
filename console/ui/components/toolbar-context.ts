import { inject, provide, type InjectionKey } from 'vue'

export interface InlineToolbarContext {
  inlineControls: boolean
}

const INLINE_TOOLBAR_KEY: InjectionKey<InlineToolbarContext> = Symbol('dk-inline-toolbar')

export function provideInlineToolbar(): void {
  provide(INLINE_TOOLBAR_KEY, { inlineControls: true })
}

export function useInlineToolbar(): boolean {
  return inject(INLINE_TOOLBAR_KEY, null)?.inlineControls ?? false
}
