<script setup lang="ts">
import { useAuth } from '~/platform/auth'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkLocaleProvider,
  DkRouteProgress,
  DkToastHost,
  applyWorkbenchPreferencesToDocument,
  readWorkbenchPreferences,
  subscribeWorkbenchPreferences,
  type WorkbenchDevicePreferences,
} from '~/ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'

const auth = useAuth()
const { locale } = useConsoleI18n()
const router = useRouter()

const workbenchPrefs = ref<WorkbenchDevicePreferences>(readWorkbenchPreferences())
const routeNavigating = ref(false)
const reducedMotion = computed(() => Boolean(auth.visualSettings.value.reducedMotion))

// Never use `mode: 'out-in'` on <NuxtPage>: rapid clicks or async domain chunk loads can stall
// Vue's out-in leave phase and leave an empty white body or stale DOM. Keying by path ensures
// every route mounts deterministically while DkAsyncBoundary handles skeleton-to-content polish.
const pageTransition = false as const

const removeBefore = router.beforeEach((to, from) => {
  if (to.path !== from.path) routeNavigating.value = true
})
const removeAfter = router.afterEach(() => {
  routeNavigating.value = false
})
const removeError = router.onError(() => {
  routeNavigating.value = false
})

let stopSub: (() => void) | undefined
onMounted(() => {
  const initial = readWorkbenchPreferences()
  workbenchPrefs.value = initial
  applyWorkbenchPreferencesToDocument(initial)
  stopSub = subscribeWorkbenchPreferences((next) => {
    workbenchPrefs.value = next
  })
})
onBeforeUnmount(() => {
  removeBefore()
  removeAfter()
  removeError()
  stopSub?.()
})
</script>

<template>
  <DkLocaleProvider
    :locale="locale"
    :data-saver="auth.visualSettings.value.dataSaverMode"
    :reduced-motion="reducedMotion"
    :loading-style="workbenchPrefs.loadingStyle"
    :skeleton-animation="workbenchPrefs.skeletonAnimation"
    :density="workbenchPrefs.density"
    :page-transition-style="workbenchPrefs.pageTransitionStyle"
    :ripple-enabled="workbenchPrefs.rippleEnabled"
    :default-page-size="workbenchPrefs.defaultPageSize"
  >
    <DkRouteProgress :active="routeNavigating" />
    <NuxtLayout>
      <NuxtPage :page-key="r => r.path" :transition="pageTransition" />
    </NuxtLayout>
    <DkToastHost />
  </DkLocaleProvider>
</template>
