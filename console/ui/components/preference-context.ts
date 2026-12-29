import type {
  DefaultPageSizePreset,
  InterfaceDensity,
  LoadingFeedbackStyle,
  PageTransitionStyle,
  SkeletonAnimationStyle,
} from '../tokens/types.ts'
import { computed, inject, provide, type ComputedRef, type InjectionKey } from 'vue'

export interface UiPreferenceContext {
  readonly locale: ComputedRef<string>
  readonly dataSaver: ComputedRef<boolean>
  readonly reducedMotion: ComputedRef<boolean>
  readonly loadingStyle: ComputedRef<LoadingFeedbackStyle>
  readonly skeletonAnimation: ComputedRef<SkeletonAnimationStyle>
  readonly density: ComputedRef<InterfaceDensity>
  readonly pageTransitionStyle: ComputedRef<PageTransitionStyle>
  readonly rippleEnabled: ComputedRef<boolean>
  readonly defaultPageSize: ComputedRef<DefaultPageSizePreset>
}

const UI_PREFERENCE_CONTEXT_KEY: InjectionKey<UiPreferenceContext> = Symbol('dokidoki:ui-preferences')

const FALLBACK_CONTEXT: UiPreferenceContext = {
  locale: computed(() => 'zh-Hans'),
  dataSaver: computed(() => false),
  reducedMotion: computed(() => false),
  loadingStyle: computed(() => 'veil'),
  skeletonAnimation: computed(() => 'shimmer'),
  density: computed(() => 'compact'),
  pageTransitionStyle: computed(() => 'slide'),
  rippleEnabled: computed(() => true),
  defaultPageSize: computed(() => 20),
}

export function provideUiPreferences(ctx: UiPreferenceContext): void {
  provide(UI_PREFERENCE_CONTEXT_KEY, ctx)
}

export function useUiPreferences(): UiPreferenceContext {
  return inject(UI_PREFERENCE_CONTEXT_KEY, FALLBACK_CONTEXT)
}
