<script setup lang="ts">
import type {
  DefaultPageSizePreset,
  InterfaceDensity,
  LoadingFeedbackStyle,
  PageTransitionStyle,
  SkeletonAnimationStyle,
} from '../tokens/types.ts'
import { computed } from 'vue'
import { DkLocaleProvider as RekaConfigProvider, getDateFieldTranslations } from '../overlays-adapter/index.ts'
import { provideUiPreferences } from './preference-context.ts'
import DkTooltipProvider from './DkTooltipProvider.vue'

const props = withDefaults(
  defineProps<{
    locale: string
    dataSaver?: boolean
    reducedMotion?: boolean
    loadingStyle?: LoadingFeedbackStyle
    skeletonAnimation?: SkeletonAnimationStyle
    density?: InterfaceDensity
    pageTransitionStyle?: PageTransitionStyle
    rippleEnabled?: boolean
    defaultPageSize?: DefaultPageSizePreset
  }>(),
  {
    dataSaver: false,
    reducedMotion: false,
    loadingStyle: 'veil',
    skeletonAnimation: 'shimmer',
    density: 'compact',
    pageTransitionStyle: 'slide',
    rippleEnabled: true,
    defaultPageSize: 20,
  },
)

const translations = computed(() => getDateFieldTranslations(props.locale))

provideUiPreferences({
  locale: computed(() => props.locale),
  dataSaver: computed(() => props.dataSaver),
  reducedMotion: computed(() => props.reducedMotion),
  loadingStyle: computed(() => props.loadingStyle),
  skeletonAnimation: computed(() => props.skeletonAnimation),
  density: computed(() => props.density),
  pageTransitionStyle: computed(() => props.pageTransitionStyle),
  rippleEnabled: computed(() => props.rippleEnabled),
  defaultPageSize: computed(() => props.defaultPageSize),
})
</script>

<template>
  <RekaConfigProvider :locale="locale" :translations="translations">
    <DkTooltipProvider><slot /></DkTooltipProvider>
  </RekaConfigProvider>
</template>
