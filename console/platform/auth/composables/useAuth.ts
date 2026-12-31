import {
  DEFAULT_VISUAL_SETTINGS,
  isApiError,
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
export type SudoMode = ApiSchemas['SudoMode']
export type AuthPolicy = ApiSchemas['AuthPolicy']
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
const username = ref<string | null>(null)
const rememberMe = ref(false)
const sudoMode = ref<SudoMode>('sensitive')
const sudoTtlSecs = ref(1800)
const serverUnlocked = ref(false)

const unlockTicket = ref<string | null>(null)
const unlockExpiresAt = ref<number>(0)
const nowTick = ref<number>(Date.now())
const stepUpModalOpen = ref(false)
const pendingStepUpWaiters: Array<(ticket: string | null) => void> = []
const lockListeners = new Set<() => void>()
let tickTimer: ReturnType<typeof setInterval> | null = null
let highSecChannel: BroadcastChannel | null = null

function notifyStepUpLocked() {
  for (const fn of lockListeners) {
    try {
      fn()
    } catch {
      // ignore listener errors
    }
  }
}

function stopTicker() {
  if (tickTimer !== null) {
    clearInterval(tickTimer)
    tickTimer = null
  }
}

function ensureTicker() {
  if (typeof window === 'undefined' || tickTimer !== null) return
  tickTimer = setInterval(() => {
    nowTick.value = Date.now()
    if ((serverUnlocked.value || unlockTicket.value) && nowTick.value >= unlockExpiresAt.value) {
      serverUnlocked.value = false
      unlockTicket.value = null
      unlockExpiresAt.value = 0
      stopTicker()
      notifyStepUpLocked()
    }
  }, 1000)
}

function ensureBroadcastChannel() {
  if (typeof window === 'undefined' || typeof BroadcastChannel === 'undefined' || highSecChannel) return
  highSecChannel = new BroadcastChannel('nodectl-console-highsec')
  highSecChannel.onmessage = (ev: MessageEvent<{ type?: string; ticket?: string | null; expiresAt?: number }>) => {
    const msg = ev.data
    if (!msg) return
    if (msg.type === 'lock') {
      serverUnlocked.value = false
      unlockTicket.value = null
      unlockExpiresAt.value = 0
      stopTicker()
      notifyStepUpLocked()
    } else if (msg.type === 'unlock' && msg.expiresAt && msg.expiresAt > Date.now()) {
      serverUnlocked.value = true
      if (msg.ticket) {
        unlockTicket.value = msg.ticket
      }
      unlockExpiresAt.value = msg.expiresAt
      nowTick.value = Date.now()
      ensureTicker()
    }
  }
}

export function onStepUpLocked(listener: () => void): () => void {
  lockListeners.add(listener)
  return () => lockListeners.delete(listener)
}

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
  ensureBroadcastChannel()
  stepUpModalOpen.value = true
  return new Promise<string | null>((resolve) => {
    pendingStepUpWaiters.push(resolve)
  })
}

export function resolveStepUpPrompt(ticket: string | null): void {
  stepUpModalOpen.value = false
  const waiters = pendingStepUpWaiters.splice(0)
  for (const resolve of waiters) {
    resolve(ticket)
  }
}

export function isTotpRequiredError(err: unknown): boolean {
  if (!isApiError(err) || err.status !== 401) return false
  const code = err.code?.toLowerCase() ?? ''
  const msg = err.message?.toLowerCase() ?? ''
  const detail = (err.params?.detail ?? '').toLowerCase()
  return (
    code === 'totp_required'
    || detail === 'totp_required'
    || msg === 'totp_required'
    || msg.includes('totp_required')
  )
}

export function useAuth() {
  const client = useApiClient()

  async function hydrateSession(): Promise<boolean> {
    try {
      const res = await client.get<SessionResponse>('/session', { localOnly: true, noDedup: true })
      csrfToken.value = res.csrf
      sessionExpiresIn.value = res.expires_in
      authenticated.value = true
      username.value = res.username ?? null
      rememberMe.value = Boolean(res.remember_me)
      sudoMode.value = res.sudo_mode ?? 'sensitive'
      if (typeof res.sudo_ttl_secs === 'number' && res.sudo_ttl_secs > 0) {
        sudoTtlSecs.value = res.sudo_ttl_secs
      }
      if (res.unlocked && res.unlock_expires_in && res.unlock_expires_in > 0) {
        serverUnlocked.value = true
        unlockExpiresAt.value = Date.now() + res.unlock_expires_in * 1000
        nowTick.value = Date.now()
        ensureBroadcastChannel()
        ensureTicker()
      } else {
        serverUnlocked.value = false
        if (!unlockTicket.value) {
          unlockExpiresAt.value = 0
          stopTicker()
        }
      }
      initialized.value = true
      return true
    } catch {
      authenticated.value = false
      csrfToken.value = null
      username.value = null
      rememberMe.value = false
      serverUnlocked.value = false
      unlockTicket.value = null
      unlockExpiresAt.value = 0
      stopTicker()
      initialized.value = true
      return false
    }
  }

  function applySessionResponse(res: LoginResponse): void {
    csrfToken.value = res.csrf
    sessionExpiresIn.value = res.expires_in
    authenticated.value = true
    initialized.value = true
    reauthModalOpen.value = false
  }

  async function login(creds: LoginRequest): Promise<LoginResponse> {
    const res = await client.post<LoginResponse>('/login', creds, { localOnly: true })
    applySessionResponse(res)
    if (creds.username) {
      username.value = creds.username
    }
    if (typeof creds.remember_me === 'boolean') {
      rememberMe.value = creds.remember_me
    }
    // Hydrate server-side auth policy (`sudo_mode`, `sudo_ttl_secs`, canonical `username`) immediately after login.
    await hydrateSession()
    return res
  }

  async function logout(): Promise<void> {
    try {
      await client.post('/logout', {}, { localOnly: true })
    } finally {
      authenticated.value = false
      csrfToken.value = null
      username.value = null
      rememberMe.value = false
      setupChecked.value = true
      setupConfigured.value = true
      serverUnlocked.value = false
      unlockTicket.value = null
      unlockExpiresAt.value = 0
      stopTicker()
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
    ensureBroadcastChannel()
    const res = await client.post<UnlockResponse>('/unlock', creds, { localOnly: true })
    const expiresAt = Date.now() + res.expires_in * 1000
    serverUnlocked.value = true
    unlockTicket.value = res.unlock
    unlockExpiresAt.value = expiresAt
    nowTick.value = Date.now()
    ensureTicker()
    highSecChannel?.postMessage({ type: 'unlock', ticket: res.unlock, expiresAt })
    resolveStepUpPrompt(res.unlock)
    return res
  }

  async function lockStepUp(): Promise<void> {
    ensureBroadcastChannel()
    serverUnlocked.value = false
    unlockTicket.value = null
    unlockExpiresAt.value = 0
    stopTicker()
    try {
      await client.post('/lock', {}, { localOnly: true })
    } catch {
      // Ignore network/session errors when explicitly locking step-up
    } finally {
      highSecChannel?.postMessage({ type: 'lock' })
      notifyStepUpLocked()
    }
  }

  const sudoModeOff = computed(() => sudoMode.value === 'off')

  const stepUpRemainingSeconds = computed(() => {
    const delta = Math.ceil((unlockExpiresAt.value - nowTick.value) / 1000)
    return (serverUnlocked.value || unlockTicket.value) && delta > 0 ? delta : 0
  })

  const stepUpUnlocked = computed(() => sudoModeOff.value || stepUpRemainingSeconds.value > 0)

  return {
    authenticated: computed(() => authenticated.value),
    initialized: computed(() => initialized.value),
    setupChecked: computed(() => setupChecked.value),
    setupConfigured: computed(() => setupConfigured.value),
    csrfToken: computed(() => csrfToken.value),
    username: computed(() => username.value),
    rememberMe: computed(() => rememberMe.value),
    sudoMode: computed(() => sudoMode.value),
    sudoTtlSecs: computed(() => sudoTtlSecs.value),
    sudoModeOff,
    serverUnlocked: computed(() => serverUnlocked.value),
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
    applySessionResponse,
    login,
    logout,
    unlock,
    lockStepUp,
    onStepUpLocked,
    promptStepUpUnlock,
    resolveStepUpPrompt,
    updateVisualSettings,
    resetPreferences: resetVisualSettings,
  }
}
