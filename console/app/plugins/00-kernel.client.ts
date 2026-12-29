import accessManifest from '~/domains/access/extension.manifest.ts'
import configManifest from '~/domains/config/extension.manifest.ts'
import operationsManifest from '~/domains/operations/extension.manifest.ts'
import overviewManifest from '~/domains/overview/extension.manifest.ts'
import systemManifest from '~/domains/system/extension.manifest.ts'
import trafficManifest from '~/domains/traffic/extension.manifest.ts'
import {
  getActiveUnlockTicket,
  getCsrfToken,
  initConsolePreferences,
  initSystemAppearance,
  promptStepUpUnlock,
  triggerInPlaceReauth,
} from '~/platform/auth'
import { bindApiClientHooks, getActivePeerId } from '~/platform/data'
import { bootDomainRegistry } from '~/platform/shell'
import { installThemeTransitionOriginTracker } from '~/ui'

const CONSOLE_DOMAIN_MANIFESTS = [
  overviewManifest,
  accessManifest,
  trafficManifest,
  operationsManifest,
  configManifest,
  systemManifest,
] as const

export default defineNuxtPlugin(async (nuxtApp) => {
  const runtimeConfig = useRuntimeConfig()
  nuxtApp.vueApp.onUnmount(installThemeTransitionOriginTracker())
  await initConsolePreferences(String(runtimeConfig.public?.defaultLocale || 'zh-Hans'))
  nuxtApp.vueApp.onUnmount(initSystemAppearance())

  bindApiClientHooks({
    getCsrfToken,
    getUnlockTicket: getActiveUnlockTicket,
    getActivePeer: getActivePeerId,
    onUnauthorized: triggerInPlaceReauth,
    elevateStepUp: () => promptStepUpUnlock(),
  })

  const rawExcluded = Array.isArray(runtimeConfig.public?.excludedDomains)
    ? runtimeConfig.public.excludedDomains
    : []
  const excludedIds = new Set(
    rawExcluded.flatMap((entry) => {
      const name = String(entry ?? '').trim()
      if (!name) return []
      return name.startsWith('domain.') ? [name, name.slice('domain.'.length)] : [name, `domain.${name}`]
    }),
  )

  const enabledManifests = CONSOLE_DOMAIN_MANIFESTS.filter(m => !excludedIds.has(m.id))
  await bootDomainRegistry(enabledManifests)

  if (typeof window !== 'undefined') {
    requestAnimationFrame(() => {
      delete document.documentElement.dataset.booting
    })
  }
})
