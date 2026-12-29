import type { LoadingFeedbackStyle } from '../tokens/types.ts'
import {
  computed,
  onScopeDispose,
  readonly,
  ref,
  watch,
  type ComputedRef,
  type DeepReadonly,
  type Ref,
} from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

export interface AsyncVisualStateOptions {
  loading: () => boolean
  failed?: () => boolean
  hasData?: () => boolean
  resolvedHint?: () => boolean
  scopeKey?: () => unknown
  loadingStyle?: () => LoadingFeedbackStyle
  minVeilDwellMs?: number
  minSkeletonDwellMs?: number
}

export interface AsyncVisualState {
  hasResolved: DeepReadonly<Ref<boolean>>
  isColdLoading: ComputedRef<boolean>
  isWarmRefreshing: ComputedRef<boolean>
  showSkeleton: ComputedRef<boolean>
  isVeiled: ComputedRef<boolean>
  effectiveStyle: ComputedRef<LoadingFeedbackStyle>
  settleCount: DeepReadonly<Ref<number>>
  reset: () => void
}

/**
 * Governs cold-vs-warm async transitions across all three user-configurable loading strategies:
 * - 'veil' (default): cold load renders structural DIY skeleton; warm refresh keeps current DOM
 *   under a soft breathing veil with minimum dwell before crystallizing fresh values.
 * - 'skeleton': both cold load and warm refresh cross-dissolve through the structural DIY skeleton.
 * - 'minimal' (or reducedMotion): instant quiet update with zero veil or warm skeleton swap.
 */
export function useAsyncVisualState(options: AsyncVisualStateOptions): AsyncVisualState {
  const prefs = useUiPreferences()
  const minVeilDwellMs = options.minVeilDwellMs ?? 180
  const minSkeletonDwellMs = options.minSkeletonDwellMs ?? 220

  const hasResolved = ref(Boolean(options.hasData?.() || options.resolvedHint?.()))
  const settleCount = ref(0)
  const veilHolding = ref(false)
  const warmSkeletonHolding = ref(false)

  let wasWarmRefreshing = false
  let warmStartedAt = 0
  let holdTimer: ReturnType<typeof setTimeout> | undefined

  function clearHoldTimer() {
    if (holdTimer) {
      clearTimeout(holdTimer)
      holdTimer = undefined
    }
  }

  const reduced = computed(() => prefs.reducedMotion.value || isReducedMotionActive())

  const effectiveStyle = computed<LoadingFeedbackStyle>(() => {
    if (reduced.value) return 'minimal'
    return options.loadingStyle ? options.loadingStyle() : prefs.loadingStyle.value
  })

  if (options.scopeKey) {
    watch(options.scopeKey, () => {
      clearHoldTimer()
      veilHolding.value = false
      warmSkeletonHolding.value = false
      hasResolved.value = Boolean(options.hasData?.() || options.resolvedHint?.())
      wasWarmRefreshing = false
    })
  }

  watch(
    [
      options.loading,
      () => Boolean(options.failed?.()),
      () => Boolean(options.hasData?.()),
      () => Boolean(options.resolvedHint?.()),
    ],
    ([isLoading, isFailed, dataPresent, hinted]) => {
      if (dataPresent || hinted || (!isLoading && !isFailed)) {
        hasResolved.value = true
      }

      const warmNow = isLoading && (dataPresent || hasResolved.value)
      if (warmNow) {
        clearHoldTimer()
        if (!wasWarmRefreshing) {
          warmStartedAt = Date.now()
        }
        wasWarmRefreshing = true
        const style = effectiveStyle.value
        if (style === 'skeleton') {
          warmSkeletonHolding.value = true
          veilHolding.value = false
        } else if (style === 'veil') {
          veilHolding.value = true
          warmSkeletonHolding.value = false
        } else {
          veilHolding.value = false
          warmSkeletonHolding.value = false
        }
      } else if (wasWarmRefreshing) {
        wasWarmRefreshing = false
        const style = effectiveStyle.value
        const elapsed = Date.now() - warmStartedAt

        if (style === 'skeleton' && warmSkeletonHolding.value) {
          const rem = Math.max(0, minSkeletonDwellMs - elapsed)
          if (rem > 0) {
            holdTimer = setTimeout(() => {
              warmSkeletonHolding.value = false
              holdTimer = undefined
              if (!isFailed) settleCount.value += 1
            }, rem)
          } else {
            warmSkeletonHolding.value = false
            if (!isFailed) settleCount.value += 1
          }
        } else if (style === 'veil' && veilHolding.value) {
          const rem = Math.max(0, minVeilDwellMs - elapsed)
          if (rem > 0) {
            holdTimer = setTimeout(() => {
              veilHolding.value = false
              holdTimer = undefined
              if (!isFailed) settleCount.value += 1
            }, rem)
          } else {
            veilHolding.value = false
            if (!isFailed) settleCount.value += 1
          }
        } else {
          veilHolding.value = false
          warmSkeletonHolding.value = false
          if (!isFailed) settleCount.value += 1
        }
      }
    },
    { immediate: true },
  )

  onScopeDispose(clearHoldTimer)

  const isColdLoading = computed(
    () => options.loading() && !options.hasData?.() && !hasResolved.value,
  )
  const isWarmRefreshing = computed(
    () => options.loading() && Boolean(options.hasData?.() || hasResolved.value),
  )
  const showSkeleton = computed(
    () =>
      isColdLoading.value
      || (effectiveStyle.value === 'skeleton' && (isWarmRefreshing.value || warmSkeletonHolding.value)),
  )
  const isVeiled = computed(
    () =>
      effectiveStyle.value === 'veil'
      && !isColdLoading.value
      && (isWarmRefreshing.value || veilHolding.value),
  )

  function reset() {
    clearHoldTimer()
    veilHolding.value = false
    warmSkeletonHolding.value = false
    hasResolved.value = false
    wasWarmRefreshing = false
  }

  return {
    hasResolved: readonly(hasResolved),
    isColdLoading,
    isWarmRefreshing,
    showSkeleton,
    isVeiled,
    effectiveStyle,
    settleCount: readonly(settleCount),
    reset,
  }
}
