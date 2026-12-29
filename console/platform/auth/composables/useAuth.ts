import {
  DEFAULT_VISUAL_SETTINGS,
  normalizeSupportedLocale,
  type components,
  type UserVisualSettings,
} from '~/sdk'
import { useApiClient } from '~/platform/data'
import { initConsoleI18n, setConsoleLocale } from '~/platform/i18n'
import {
  applyVisualSettingsToDocument,
  readVisualSettingsMirror,
  resolveEffectiveDarkMode,
  resolveSystemReducedMotion,
} from '~/ui'
import { computed, ref, shallowRef } from 'vue'

type ApiSchemas = components['schemas']
export type LoginRequest = ApiSchemas['LoginRequest']
export type LoginResponse = ApiSchemas['LoginResponse']
export type SessionResponse = ApiSchemas['SessionResponse']
export type UnlockRequest = ApiSchemas['UnlockRequest']
export type UnlockResponse = ApiSchemas['UnlockResponse']
export type SetupStatusResponse = ApiSchemas['SetupStatusResponse']
export type SetupInitRequest = ApiSchemas['SetupInitRequest']
export type SetupInitResponse = ApiSchemas['SetupInitResponse']
export type TlsBootstrapMode = ApiSchemas['TlsBootstrapMode']
export type JobStatusResponse = ApiSchemas['JobStatusResponse']
export type JobStep = ApiSchemas['JobStep']
export type DnsVerifyRequest = ApiSchemas['DnsVerifyRequest']
export type DnsVerifyResponse = ApiSchemas['DnsVerifyResponse']

const authenticated = ref(false)
const initialized = ref(false)
const setupChecked = ref(false)
const setupConfigured = ref(true)
const csrfToken = ref<string | null>(null)
const sessionExpiresIn = ref(0)
const reauthModalOpen = ref(false)

const unlockTicket = ref<string | null>(null)
const unlockExpiresAt = ref<number>(0)
const stepUpModalOpen = ref(false)
let stepUpResolver: ((ticket: string | null) => void) | null = null

const visualSettings = shallowRef<UserVisualSettings>({
  ...DEFAULT_VISUAL_SETTINGS,
  ...readVisualSettingsMirror(),
})
const systemDark = shallowRef(resolveEffectiveDarkMode('system'))
const systemReducedMotion = shallowRef(resolveSystemReducedMotion())

export const isDarkMode = computed(() =>
  visualSettings.value.themeType === 'system'
    ? systemDark.value
    : visualSettings.value.themeType === 'dark',
)

export const effectiveReducedMotion = computed(() =>
  visualSettings.value.reducedMotion || systemReducedMotion.value,
)

export function getCsrfToken(): string | null {
  return csrfToken.value
}

export function getActiveUnlockTicket(): string | null {
  if (!unlockTicket.value) return null
  if (Date.now() >= unlockExpiresAt.value) {
    unlockTicket.value = null
    unlockExpiresAt.value = 0
    return null
  }
  return unlockTicket.value
}

export async function initConsolePreferences(defaultLocale = 'zh-Hans'): Promise<void> {
  const mirror = readVisualSettingsMirror()
  const resolved: UserVisualSettings = {
    ...DEFAULT_VISUAL_SETTINGS,
    locale: normalizeSupportedLocale(mirror.locale ?? defaultLocale),
    ...mirror,
  }
  visualSettings.value = resolved
  applyVisualSettingsToDocument(resolved, {
    accountId: null,
    persist: false,
    systemReducedMotion: systemReducedMotion.value,
    animateTheme: false,
  })
  await initConsoleI18n(resolved.locale, resolved.timezone)
}

export function initSystemAppearance(): () => void {
  if (typeof window === 'undefined' || !window.matchMedia) return () => {}
  const colorMedia = window.matchMedia('(prefers-color-scheme: dark)')
  const motionMedia = window.matchMedia('(prefers-reduced-motion: reduce)')
  const onColor = () => {
    systemDark.value = colorMedia.matches
    if (visualSettings.value.themeType === 'system') {
      applyVisualSettingsToDocument(visualSettings.value, {
        accountId: null,
        persist: false,
        systemReducedMotion: systemReducedMotion.value,
      })
    }
  }
  const onMotion = () => {
    systemReducedMotion.value = motionMedia.matches
    applyVisualSettingsToDocument(visualSettings.value, {
      accountId: null,
      persist: false,
      systemReducedMotion: systemReducedMotion.value,
      animateTheme: false,
    })
  }
  colorMedia.addEventListener('change', onColor)
  motionMedia.addEventListener('change', onMotion)
  return () => {
    colorMedia.removeEventListener('change', onColor)
    motionMedia.removeEventListener('change', onMotion)
  }
}

export async function updateVisualSettings(patch: Partial<UserVisualSettings>): Promise<void> {
  const next: UserVisualSettings = { ...visualSettings.value, ...patch }
  visualSettings.value = next
  applyVisualSettingsToDocument(next, {
    accountId: null,
    persist: true,
    updateGuest: true,
    guestValues: next,
    systemReducedMotion: systemReducedMotion.value,
  })
  if (patch.locale) {
    await setConsoleLocale(patch.locale)
  }
}

export async function resetVisualSettings(): Promise<void> {
  await updateVisualSettings({ ...DEFAULT_VISUAL_SETTINGS })
}

export function triggerInPlaceReauth(): void {
  authenticated.value = false
  csrfToken.value = null
  reauthModalOpen.value = true
}

export function promptStepUpUnlock(): Promise<string | null> {
  const active = getActiveUnlockTicket()
  if (active) return Promise.resolve(active)
  stepUpModalOpen.value = true
  return new Promise<string | null>((resolve) => {
    stepUpResolver = resolve
  })
}

export function resolveStepUpPrompt(ticket: string | null): void {
  stepUpModalOpen.value = false
  const resolver = stepUpResolver
  stepUpResolver = null
  resolver?.(ticket)
}

export function useAuth() {
  const client = useApiClient()

  async function hydrateSession(): Promise<boolean> {
    try {
      const res = await client.get<SessionResponse>('/session', { localOnly: true, noDedup: true })
      csrfToken.value = res.csrf
      sessionExpiresIn.value = res.expires_in
      authenticated.value = true
      if (res.unlocked && res.unlock_expires_in && res.unlock_expires_in > 0 && unlockTicket.value) {
        unlockExpiresAt.value = Date.now() + res.unlock_expires_in * 1000
      }
      initialized.value = true
      return true
    } catch {
      authenticated.value = false
      csrfToken.value = null
      initialized.value = true
      return false
    }
  }

  async function login(creds: LoginRequest): Promise<LoginResponse> {
    const res = await client.post<LoginResponse>('/login', creds, { localOnly: true })
    csrfToken.value = res.csrf
    sessionExpiresIn.value = res.expires_in
    authenticated.value = true
    initialized.value = true
    reauthModalOpen.value = false
    return res
  }

  async function logout(): Promise<void> {
    try {
      await client.post('/logout', {}, { localOnly: true })
    } finally {
      authenticated.value = false
      csrfToken.value = null
      setupChecked.value = true
      setupConfigured.value = true
      unlockTicket.value = null
      unlockExpiresAt.value = 0
    }
  }

  async function fetchSetupStatus(force = false): Promise<SetupStatusResponse | null> {
    if (setupChecked.value && !force) return null
    try {
      const res = await client.get<SetupStatusResponse>('/setup/status', {
        localOnly: true,
        noDedup: true,
      })
      setupConfigured.value = res.configured
      setupChecked.value = true
      return res
    } catch {
      setupConfigured.value = true
      setupChecked.value = true
      return null
    }
  }

  async function fetchSetupJob(jobId: string): Promise<JobStatusResponse> {
    return client.get<JobStatusResponse>(`/jobs/${encodeURIComponent(jobId)}`, {
      localOnly: true,
      noDedup: true,
    })
  }

  async function verifyCloudflareToken(req: DnsVerifyRequest): Promise<DnsVerifyResponse> {
    return client.post<DnsVerifyResponse>('/dns/verify', req, { localOnly: true })
  }

  async function initializeNodeSetup(req: SetupInitRequest): Promise<SetupInitResponse> {
    const res = await client.post<SetupInitResponse>('/setup/initialize', req, { localOnly: true })
    if (res.executed) {
      setupConfigured.value = true
      setupChecked.value = true
      if (res.csrf) {
        csrfToken.value = res.csrf
        authenticated.value = true
        initialized.value = true
        reauthModalOpen.value = false
      }
    }
    return res
  }

  async function unlock(creds: UnlockRequest): Promise<UnlockResponse> {
    const res = await client.post<UnlockResponse>('/unlock', creds, { localOnly: true })
    unlockTicket.value = res.unlock
    unlockExpiresAt.value = Date.now() + res.expires_in * 1000
    resolveStepUpPrompt(res.unlock)
    return res
  }

  function lockStepUp(): void {
    unlockTicket.value = null
    unlockExpiresAt.value = 0
  }

  const stepUpRemainingSeconds = computed(() => {
    const delta = Math.ceil((unlockExpiresAt.value - Date.now()) / 1000)
    return unlockTicket.value && delta > 0 ? delta : 0
  })

  const stepUpUnlocked = computed(() => stepUpRemainingSeconds.value > 0)

  return {
    authenticated: computed(() => authenticated.value),
    initialized: computed(() => initialized.value),
    setupChecked: computed(() => setupChecked.value),
    setupConfigured: computed(() => setupConfigured.value),
    csrfToken: computed(() => csrfToken.value),
    reauthModalOpen,
    stepUpModalOpen,
    stepUpUnlocked,
    stepUpRemainingSeconds,
    visualSettings: computed(() => visualSettings.value),
    isDark: isDarkMode,
    effectiveReducedMotion,
    hydrateSession,
    fetchSetupStatus,
    fetchSetupJob,
    verifyCloudflareToken,
    initializeNodeSetup,
    login,
    logout,
    unlock,
    lockStepUp,
    promptStepUpUnlock,
    resolveStepUpPrompt,
    updateVisualSettings,
    resetPreferences: resetVisualSettings,
  }
}
