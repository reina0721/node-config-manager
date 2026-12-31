<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { useAuth } from '~/platform/auth'
import { reportApiErrorToast, useJobTracker, useRouteQueryState, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkConfirmDangerDialog,
  DkCopyable,
  DkDataTable,
  DkField,
  DkKeyValue,
  DkQrCode,
  DkSegmentedControl,
  DkSelect,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
  DkTabs,
  DkText,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTabItem,
  type DkTableColumn,
} from '~/ui'
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import SystemWorkspaceTabs from '../../components/SystemWorkspaceTabs.vue'
import {
  applyNodeConfig,
  changeAdminPassword,
  disableTotp,
  enableTotp,
  fetchArchitectureDiagnostics,
  fetchAuditLogs,
  fetchNodeConfig,
  fetchPanelStatus,
  fetchSessions,
  previewNodeConfig,
  revokeSessions,
  setupTotp,
  updateAuthPolicy,
  type AuditLogEntry,
  type AuthPolicy,
  type Distribution,
  type SessionInfo,
  type SubDefaultFormat,
  type SudoMode,
  type TotpSetupResponse,
} from '../../api/systemApi.ts'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()
const auth = useAuth()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

type PanelTab = 'general' | 'security' | 'audit'

const activePanelTab = useRouteQueryState<PanelTab>('tab', 'general', {
  allowed: ['general', 'security', 'audit'],
})

let disposed = false
onBeforeUnmount(() => {
  disposed = true
})

const query = useScopedQuery({
  queryKey: ['nodectl', 'panel'],
  queryFn: fetchPanelStatus,
})

const configQuery = useScopedQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchNodeConfig,
})

const sessionsQuery = useScopedQuery({
  queryKey: ['nodectl', 'sessions'],
  queryFn: fetchSessions,
})

const auditQuery = useScopedQuery({
  queryKey: ['nodectl', 'audit'],
  queryFn: () => fetchAuditLogs(100),
})

const archQuery = useScopedQuery({
  queryKey: ['nodectl', 'architecture'],
  queryFn: fetchArchitectureDiagnostics,
})

const resolvedUsername = computed(
  () => query.data.value?.username || auth.username.value || 'admin',
)

const username = ref(resolvedUsername.value)
const usernameTouched = ref(false)
watch(resolvedUsername, (next) => {
  if (!usernameTouched.value && next) {
    username.value = next
  }
})

const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const busy = ref(false)

function stripRedacted(val: string): string {
  return val.trim() === '[REDACTED]' ? '' : val
}

watch(currentPassword, (val) => {
  if (val.trim() === '[REDACTED]') currentPassword.value = ''
})
watch(newPassword, (val) => {
  if (val.trim() === '[REDACTED]') newPassword.value = ''
})
watch(confirmPassword, (val) => {
  if (val.trim() === '[REDACTED]') confirmPassword.value = ''
})

// TOTP 2FA state
const totpSetup = ref<TotpSetupResponse | null>(null)
const totpVerifyCode = ref('')
const totpRecoveryCodes = ref<string[]>([])
const totpBusy = ref(false)
const totpDisableDialogOpen = ref(false)

const totpEnabled = computed(() => Boolean(query.data.value?.totp_enabled))
const totpRecoveryRemaining = computed(() => query.data.value?.totp_recovery_remaining ?? 0)

async function onStartTotpSetup() {
  totpBusy.value = true
  try {
    totpSetup.value = await setupTotp()
    totpVerifyCode.value = ''
    totpRecoveryCodes.value = []
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    totpBusy.value = false
  }
}

function onCancelTotpSetup() {
  totpSetup.value = null
  totpVerifyCode.value = ''
}

async function onEnableTotp() {
  const code = totpVerifyCode.value.trim()
  if (!code) return
  totpBusy.value = true
  try {
    const res = await enableTotp({ code })
    totpSetup.value = null
    totpVerifyCode.value = ''
    totpRecoveryCodes.value = res.recovery_codes
    toast.success(t('system.panel.totpEnabledToast'))
    await Promise.all([query.refetch(), auditQuery.refetch(), auth.hydrateSession()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    totpBusy.value = false
  }
}

async function confirmDisableTotp() {
  totpBusy.value = true
  try {
    await disableTotp()
    totpDisableDialogOpen.value = false
    totpSetup.value = null
    totpRecoveryCodes.value = []
    toast.success(t('system.panel.totpDisabledToast'))
    await Promise.all([query.refetch(), auditQuery.refetch(), auth.hydrateSession()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    totpBusy.value = false
  }
}

async function copyRecoveryCodes() {
  if (!totpRecoveryCodes.value.length) return
  await navigator.clipboard.writeText(totpRecoveryCodes.value.join('\n'))
  toast.success(t('system.panel.totpCodesCopiedToast'))
}

function downloadRecoveryCodes() {
  if (!totpRecoveryCodes.value.length) return
  const content = [
    'nodectl Console TOTP 2FA Recovery Codes',
    'Each code can only be used once. Store in a safe place.',
    '',
    ...totpRecoveryCodes.value,
    '',
  ].join('\n')
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'nodectl-2fa-recovery-codes.txt'
  a.click()
  URL.revokeObjectURL(url)
  toast.success(t('system.panel.totpCodesDownloadedToast'))
}

const policyDraft = reactive<AuthPolicy>({
  sudo_mode: 'sensitive',
  sudo_ttl_secs: 1800,
  session_idle_secs: 86_400,
  session_lifetime_secs: 604_800,
  remember_idle_secs: 604_800,
  remember_lifetime_secs: 2_592_000,
})
const savingPolicy = ref(false)

watch(
  () => query.data.value?.auth_policy,
  (policy) => {
    if (!policy) return
    policyDraft.sudo_mode = policy.sudo_mode
    policyDraft.sudo_ttl_secs = policy.sudo_ttl_secs
    policyDraft.session_idle_secs = policy.session_idle_secs
    policyDraft.session_lifetime_secs = policy.session_lifetime_secs
    policyDraft.remember_idle_secs = policy.remember_idle_secs
    policyDraft.remember_lifetime_secs = policy.remember_lifetime_secs
  },
  { immediate: true },
)

const sudoModeOptions = computed(() => [
  { value: 'sensitive', label: t('system.panel.sudoModeSensitive') },
  { value: 'strict', label: t('system.panel.sudoModeStrict') },
  { value: 'off', label: t('system.panel.sudoModeOff') },
])

function formatDurationSeconds(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) return t('shell.duration.seconds', { n: 0 })
  if (secs % 86_400 === 0 && secs >= 86_400) {
    return t('shell.duration.days', { n: secs / 86_400 })
  }
  if (secs % 3600 === 0 && secs >= 3600) {
    return t('shell.duration.hours', { n: secs / 3600 })
  }
  if (secs % 60 === 0 && secs >= 60) {
    return t('shell.duration.minutes', { n: secs / 60 })
  }
  if (secs > 86_400) {
    const days = Math.floor(secs / 86_400)
    const hours = Math.floor((secs % 86_400) / 3600)
    return hours > 0
      ? `${t('shell.duration.days', { n: days })} ${t('shell.duration.hours', { n: hours })}`
      : t('shell.duration.days', { n: days })
  }
  if (secs > 3600) {
    const hours = Math.floor(secs / 3600)
    const mins = Math.floor((secs % 3600) / 60)
    return mins > 0
      ? `${t('shell.duration.hours', { n: hours })} ${t('shell.duration.minutes', { n: mins })}`
      : t('shell.duration.hours', { n: hours })
  }
  return t('shell.duration.seconds', { n: secs })
}

function buildDurationOptions(presets: readonly number[], currentValue: number): DkSelectOption[] {
  const values = presets.includes(currentValue) ? [...presets] : [...presets, currentValue].toSorted((a, b) => a - b)
  return values.map(secs => ({ value: String(secs), label: formatDurationSeconds(secs) }))
}

const sudoTtlOptions = computed(() =>
  buildDurationOptions([300, 900, 1800, 3600, 7200, 14_400], policyDraft.sudo_ttl_secs),
)
const sessionIdleOptions = computed(() =>
  buildDurationOptions([3600, 21_600, 43_200, 86_400, 259_200, 604_800], policyDraft.session_idle_secs),
)
const sessionLifetimeOptions = computed(() =>
  buildDurationOptions([86_400, 259_200, 604_800, 1_209_600, 2_592_000], policyDraft.session_lifetime_secs),
)
const rememberIdleOptions = computed(() =>
  buildDurationOptions([86_400, 259_200, 604_800, 1_209_600, 2_592_000], policyDraft.remember_idle_secs),
)
const rememberLifetimeOptions = computed(() =>
  buildDurationOptions([604_800, 1_209_600, 2_592_000, 5_184_000, 7_776_000], policyDraft.remember_lifetime_secs),
)

async function onSaveAuthPolicy() {
  savingPolicy.value = true
  try {
    await updateAuthPolicy({ ...policyDraft })
    toast.success(t('system.panel.authPolicySaved'))
    await Promise.all([query.refetch(), auth.hydrateSession(), auditQuery.refetch()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    savingPolicy.value = false
  }
}

const revokingPrefix = ref<string | null>(null)
const revokingOthers = ref(false)

const sessionRows = computed<Array<SessionInfo & { id: string }>>(() =>
  (sessionsQuery.data.value?.sessions ?? []).map(s => ({
    ...s,
    id: s.id_prefix,
  })),
)

const otherSessionsCount = computed(() =>
  sessionRows.value.filter(s => !s.current).length,
)

const sessionColumns = computed<DkTableColumn[]>(() => [
  { key: 'id_prefix', label: t('system.panel.sessionColId'), width: '210px' },
  { key: 'device', label: t('system.panel.sessionColDevice') },
  { key: 'timestamps', label: t('system.panel.sessionColActivity'), width: '210px' },
  { key: 'actions', label: t('system.panel.sessionColActions'), width: '110px' },
])

async function onRevokeSession(prefix: string) {
  revokingPrefix.value = prefix
  try {
    const res = await revokeSessions({ id_prefix: prefix })
    toast.success(t('system.panel.sessionRevokedToast', { count: String(res.revoked) }))
    await Promise.all([sessionsQuery.refetch(), query.refetch(), auditQuery.refetch()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    revokingPrefix.value = null
  }
}

async function onRevokeOtherSessions() {
  revokingOthers.value = true
  try {
    const res = await revokeSessions({ all_other: true })
    toast.success(t('system.panel.sessionsRevokedOthersToast', { count: String(res.revoked) }))
    await Promise.all([sessionsQuery.refetch(), query.refetch(), auditQuery.refetch()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    revokingOthers.value = false
  }
}

async function onChangePassword() {
  const safeCurrent = stripRedacted(currentPassword.value)
  const safeNew = stripRedacted(newPassword.value)
  const safeConfirm = stripRedacted(confirmPassword.value)
  if (safeNew.length < 8) {
    toast.warning(t('system.panel.passwordTooShort'))
    return
  }
  if (safeNew !== safeConfirm) {
    toast.warning(t('system.panel.passwordMismatch'))
    return
  }
  busy.value = true
  try {
    const res = await changeAdminPassword({
      username: username.value.trim() || resolvedUsername.value,
      current_password: safeCurrent,
      new_password: safeNew,
    })
    auth.applySessionResponse({
      csrf: res.csrf,
      expires_in: res.expires_in,
      idle_timeout: res.idle_timeout,
    })
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    usernameTouched.value = false
    toast.success(t('system.panel.passwordUpdated'))
    await Promise.all([query.refetch(), sessionsQuery.refetch(), auditQuery.refetch(), auth.hydrateSession()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

const auditColumns = computed<DkTableColumn[]>(() => [
  { key: 'timestamp', label: t('system.panel.auditTime'), width: '180px' },
  { key: 'actor', label: t('system.panel.auditActor'), width: '130px' },
  { key: 'action', label: t('system.panel.auditAction') },
  { key: 'ok', label: t('system.panel.auditOutcome'), width: '110px' },
])

const auditRows = computed<Array<AuditLogEntry & { id: string }>>(() =>
  (auditQuery.data.value?.entries ?? []).map((entry, idx) => ({
    ...entry,
    id: `${entry.timestamp}-${entry.action}-${idx}`,
  })),
)

function archHostStateLabel(state?: string | null): string {
  const norm = (state ?? '').trim().toLowerCase()
  if (norm === 'running' || norm === 'ready' || norm === 'active') return t('system.panel.archStateRunning')
  if (norm === 'booting' || norm === 'starting' || norm === 'init') return t('system.panel.archStateBooting')
  if (norm === 'draining' || norm === 'stopping') return t('system.panel.archStateDraining')
  if (norm === 'stopped' || norm === 'shutdown') return t('system.panel.archStateStopped')
  if (norm === 'degraded') return t('system.panel.archStateDegraded')
  return state || '—'
}

// Global Subscription Settings (config.distribution)
const subEnabled = ref(false)
const subProfileTitle = ref('')
const subUpdateIntervalHours = ref('')
const subDefaultFormat = ref<'' | SubDefaultFormat>('')
const subPublicBaseUrl = ref('')
const subSupportUrl = ref('')
const savingSub = ref(false)

const panelInnerTabs = computed<DkTabItem[]>(() => [
  {
    id: 'general',
    label: t('system.panel.tabGeneral'),
    icon: 'link',
  },
  {
    id: 'security',
    label: t('system.panel.tabSecurity'),
    icon: 'shield-check',
    badge: sessionRows.value.length || undefined,
  },
  {
    id: 'audit',
    label: t('system.panel.tabAudit'),
    icon: 'activity',
  },
])

const subDefaultFormatOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('system.panel.subFormatUnset') },
  { value: 'auto', label: t('system.panel.subFormatAuto') },
  { value: 'mihomo-weighted', label: 'Mihomo / Clash (Weighted)' },
  { value: 'mihomo', label: 'Mihomo / Clash' },
  { value: 'singbox', label: 'sing-box' },
  { value: 'base64', label: 'Base64 (V2Ray / Shadowrocket)' },
  { value: 'xray', label: 'Xray JSON' },
])

function hydrateDistributionDraft(dist?: Distribution | null) {
  subEnabled.value = Boolean(dist?.enabled)
  subProfileTitle.value = dist?.profile_title ?? ''
  subUpdateIntervalHours.value = dist?.update_interval_hours != null ? String(dist.update_interval_hours) : ''
  subDefaultFormat.value = dist?.default_format ?? ''
  subPublicBaseUrl.value = dist?.public_base_url ?? ''
  subSupportUrl.value = dist?.support_url ?? ''
}

watch(
  () => configQuery.data.value,
  (val) => {
    if (!val || savingSub.value) return
    hydrateDistributionDraft(val.config.distribution ?? null)
  },
  { immediate: true },
)

async function onSaveSubscriptionSettings() {
  const baseCfg = configQuery.data.value?.config
  if (!baseCfg) return

  const rawInterval = subUpdateIntervalHours.value.trim()
  let parsedInterval: number | null = null
  if (rawInterval) {
    const num = Number.parseInt(rawInterval, 10)
    if (!Number.isFinite(num) || String(num) !== rawInterval || num < 1 || num > 720) {
      toast.warning(t('system.panel.subIntervalInvalid'))
      return
    }
    parsedInterval = num
  }

  savingSub.value = true
  try {
    const nextDistribution: Distribution = {
      enabled: subEnabled.value,
      profile_title: subProfileTitle.value.trim() || null,
      update_interval_hours: parsedInterval,
      default_format: subDefaultFormat.value || null,
      public_base_url: subPublicBaseUrl.value.trim() || null,
      support_url: subSupportUrl.value.trim() || null,
    }
    const candidate = {
      ...baseCfg,
      distribution: nextDistribution,
    }
    const preview = await previewNodeConfig({ config: candidate })
    if (disposed) return
    const task = await applyNodeConfig({
      plan: preview.plan,
      confirm: preview.plan,
    })
    if (disposed) return
    toast.success(t('system.panel.subSettingsSubmitted'))
    const status = await jobTracker.pollJob(task.job, 1000, 120)
    if (disposed) return
    if (status.ok === false) {
      const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
      toast.error(
        t('system.panel.subSettingsFailed'),
        failedStep || status.message || status.error || undefined,
      )
    } else {
      toast.success(t('system.panel.subSettingsSaved'))
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'panel'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'audit'] }),
      ])
    }
  } catch (err) {
    if (!disposed) {
      reportApiErrorToast(err)
    }
  } finally {
    if (!disposed) {
      savingSub.value = false
    }
  }
}

function refreshAll() {
  void query.refetch()
  void configQuery.refetch()
  void sessionsQuery.refetch()
  void auditQuery.refetch()
  void archQuery.refetch()
}
</script>

<template>
  <DkWorkPage :title="t('system.panel.title')" :description="t('system.panel.description')">
    <template #actions>
      <DkButton
        variant="tonal"
        icon="refresh-cw"
        :loading="query.isFetching.value || configQuery.isFetching.value || sessionsQuery.isFetching.value || auditQuery.isFetching.value || archQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('system.common.refresh') }}
      </DkButton>
    </template>

    <SystemWorkspaceTabs active="panel" />

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <div class="nc-panel-stack">
        <DkTabs
          :model-value="activePanelTab"
          :items="panelInnerTabs"
          :label="t('system.panel.innerTabsLabel')"
          @update:model-value="v => { activePanelTab = v as PanelTab }"
        />

        <!-- TAB 1: GENERAL & SUBSCRIPTION -->
        <template v-if="activePanelTab === 'general'">
          <DkSettingGroup
            icon="link"
            :title="t('system.panel.subSettingsTitle')"
            :description="t('system.panel.subSettingsDesc')"
          >
            <template #badge>
              <DkBadge :tone="subEnabled ? 'success' : 'neutral'" size="sm">
                {{ subEnabled ? t('system.common.enabled') : t('system.common.disabled') }}
              </DkBadge>
            </template>
            <DkSettingRow
              :title="t('system.panel.subEnabledLabel')"
              :description="t('system.panel.subEnabledDesc')"
            >
              <DkSwitch
                v-model="subEnabled"
                :aria-label="t('system.panel.subEnabledLabel')"
              />
            </DkSettingRow>
            <div v-if="!subEnabled" class="nc-sub-disabled-hint">
              <DkText variant="caption" tone="muted">
                {{ t('system.panel.subDisabledHint') }}
              </DkText>
            </div>
            <div :class="{ 'nc-fields-dimmed': !subEnabled }">
              <DkSettingRow
                :title="t('system.panel.subProfileTitleLabel')"
                :description="t('system.panel.subProfileTitleDesc')"
              >
                <DkField
                  v-model="subProfileTitle"
                  :disabled="!subEnabled"
                  :placeholder="t('system.panel.subProfileTitlePlaceholder')"
                />
              </DkSettingRow>
              <DkSettingRow
                :title="t('system.panel.subUpdateIntervalLabel')"
                :description="t('system.panel.subUpdateIntervalDesc')"
              >
                <DkField
                  v-model="subUpdateIntervalHours"
                  type="number"
                  :disabled="!subEnabled"
                  placeholder="12"
                />
              </DkSettingRow>
              <DkSettingRow
                :title="t('system.panel.subDefaultFormatLabel')"
                :description="t('system.panel.subDefaultFormatDesc')"
              >
                <DkSelect
                  :model-value="subDefaultFormat"
                  :options="subDefaultFormatOptions"
                  :disabled="!subEnabled"
                  @update:model-value="val => { subDefaultFormat = val as '' | SubDefaultFormat }"
                />
              </DkSettingRow>
              <DkSettingRow
                :title="t('system.panel.subPublicBaseUrlLabel')"
                :description="t('system.panel.subPublicBaseUrlDesc')"
              >
                <DkField
                  v-model="subPublicBaseUrl"
                  :disabled="!subEnabled"
                  placeholder="https://sub.example.com"
                />
              </DkSettingRow>
              <DkSettingRow
                :title="t('system.panel.subSupportUrlLabel')"
                :description="t('system.panel.subSupportUrlDesc')"
              >
                <DkField
                  v-model="subSupportUrl"
                  :disabled="!subEnabled"
                  placeholder="https://support.example.com"
                />
              </DkSettingRow>
            </div>
            <div class="nc-actions">
              <DkButton
                variant="filled"
                :loading="savingSub"
                :disabled="!configQuery.data.value"
                @click="onSaveSubscriptionSettings"
              >
                {{ t('system.panel.saveSubSettingsAction') }}
              </DkButton>
            </div>
          </DkSettingGroup>
        </template>

        <!-- TAB 2: SECURITY & SESSIONS -->
        <template v-else-if="activePanelTab === 'security'">
          <DkSettingGroup
            icon="lock"
            :title="t('system.panel.authPolicyTitle')"
            :description="t('system.panel.authPolicyDesc')"
          >
            <DkSettingRow :title="t('system.panel.sudoModeLabel')" :description="t('system.panel.sudoModeDesc')">
              <DkSegmentedControl
                :model-value="policyDraft.sudo_mode"
                :options="sudoModeOptions"
                @update:model-value="val => { policyDraft.sudo_mode = val as SudoMode }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.sudoTtlLabel')" :description="t('system.panel.sudoTtlDesc')">
              <DkSelect
                :model-value="String(policyDraft.sudo_ttl_secs)"
                :options="sudoTtlOptions"
                :disabled="policyDraft.sudo_mode === 'off'"
                @update:model-value="val => { policyDraft.sudo_ttl_secs = Number(val) }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.stdIdleLabel')">
              <DkSelect
                :model-value="String(policyDraft.session_idle_secs)"
                :options="sessionIdleOptions"
                @update:model-value="val => { policyDraft.session_idle_secs = Number(val) }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.stdLifetimeLabel')">
              <DkSelect
                :model-value="String(policyDraft.session_lifetime_secs)"
                :options="sessionLifetimeOptions"
                @update:model-value="val => { policyDraft.session_lifetime_secs = Number(val) }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.rememberIdleLabel')">
              <DkSelect
                :model-value="String(policyDraft.remember_idle_secs)"
                :options="rememberIdleOptions"
                @update:model-value="val => { policyDraft.remember_idle_secs = Number(val) }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.rememberLifetimeLabel')">
              <DkSelect
                :model-value="String(policyDraft.remember_lifetime_secs)"
                :options="rememberLifetimeOptions"
                @update:model-value="val => { policyDraft.remember_lifetime_secs = Number(val) }"
              />
            </DkSettingRow>
            <div class="nc-actions">
              <DkButton variant="filled" :loading="savingPolicy" @click="onSaveAuthPolicy">
                {{ t('system.panel.saveAuthPolicyAction') }}
              </DkButton>
            </div>
          </DkSettingGroup>

          <DkSettingGroup
            icon="monitor"
            :title="t('system.panel.sessionsTitle')"
            :description="t('system.panel.sessionsDesc')"
          >
            <template #actions>
              <DkButton
                variant="tonal"
                size="sm"
                icon="log-out"
                :loading="revokingOthers"
                :disabled="otherSessionsCount === 0"
                @click="onRevokeOtherSessions"
              >
                {{ t('system.panel.revokeOtherSessionsAction') }}
              </DkButton>
            </template>

            <DkDataTable
              :columns="sessionColumns"
              :rows="sessionRows"
              row-key="id"
              :empty-title="t('system.panel.sessionsEmpty')"
            >
              <template #cell-id_prefix="{ row }">
                <div class="nc-session-id">
                  <span class="nc-mono">{{ row.id_prefix }}</span>
                  <div class="nc-session-badges">
                    <DkBadge v-if="row.current" tone="primary" size="sm">
                      {{ t('system.panel.sessionCurrentBadge') }}
                    </DkBadge>
                    <DkBadge v-if="row.remember_me" tone="info" size="sm">
                      {{ t('system.panel.sessionRememberBadge') }}
                    </DkBadge>
                    <DkBadge v-if="row.sudo_active" tone="warning" size="sm">
                      {{ t('system.panel.sessionSudoBadge') }}
                    </DkBadge>
                  </div>
                </div>
              </template>
              <template #cell-device="{ row }">
                <div class="nc-audit-action">
                  <span class="nc-mono">{{ row.ip_hint || '—' }}</span>
                  <span v-if="row.ua_hint" class="nc-audit-detail">{{ row.ua_hint }}</span>
                </div>
              </template>
              <template #cell-timestamps="{ row }">
                <div class="nc-audit-action">
                  <span class="nc-mono">{{ t('system.panel.sessionSeen') }}: {{ formatDateTime(Number(row.seen) * 1000) }}</span>
                  <span class="nc-audit-detail">{{ t('system.panel.sessionBorn') }}: {{ formatDateTime(Number(row.born) * 1000) }}</span>
                </div>
              </template>
              <template #cell-actions="{ row }">
                <DkButton
                  v-if="!row.current"
                  variant="text"
                  size="sm"
                  :loading="revokingPrefix === row.id_prefix"
                  @click="onRevokeSession(String(row.id_prefix))"
                >
                  {{ t('system.panel.revokeSessionAction') }}
                </DkButton>
                <span v-else class="nc-audit-detail">—</span>
              </template>
            </DkDataTable>
          </DkSettingGroup>

          <DkSettingGroup
            icon="shield-check"
            :title="t('system.panel.totpTitle')"
            :description="t('system.panel.totpDesc')"
          >
            <template #badge>
              <DkBadge :tone="totpEnabled ? 'success' : 'neutral'" size="sm">
                {{ totpEnabled ? t('system.panel.totpEnabledBadge') : t('system.panel.totpDisabledBadge') }}
              </DkBadge>
            </template>
            <template #actions>
              <DkButton
                v-if="!totpEnabled && !totpSetup"
                variant="filled"
                size="sm"
                icon="shield-check"
                :loading="totpBusy"
                @click="onStartTotpSetup"
              >
                {{ t('system.panel.totpEnableAction') }}
              </DkButton>
              <DkButton
                v-else-if="totpEnabled"
                variant="tonal"
                size="sm"
                icon="shield-off"
                :loading="totpBusy"
                @click="totpDisableDialogOpen = true"
              >
                {{ t('system.panel.totpDisableAction') }}
              </DkButton>
            </template>

            <DkKeyValue
              v-if="totpEnabled && !totpSetup"
              :columns="2"
              :items="[
                { key: 'totp-status', label: t('system.panel.totpTitle'), value: t('system.panel.totpEnabledBadge') },
                { key: 'totp-recovery', label: t('system.panel.totpRecoveryRemaining'), value: String(totpRecoveryRemaining), tabular: true },
              ]"
            />

            <div v-if="totpSetup" class="nc-totp-setup">
              <p class="nc-totp-hint">{{ t('system.panel.totpSetupHint') }}</p>
              <div class="nc-totp-setup__body">
                <DkQrCode
                  :value="totpSetup.otpauth_uri"
                  :size="176"
                  :label="t('system.panel.totpTitle')"
                />
                <div class="nc-totp-setup__fields">
                  <div class="nc-totp-secret-block">
                    <span class="nc-totp-secret-label">{{ t('system.panel.totpManualSecret') }}</span>
                    <DkCopyable :value="totpSetup.secret" mono />
                  </div>
                  <DkField
                    v-model="totpVerifyCode"
                    :label="t('system.panel.totpVerifyLabel')"
                    :placeholder="t('system.panel.totpVerifyPlaceholder')"
                    autocomplete="one-time-code"
                    @enter="onEnableTotp"
                  />
                  <div class="nc-totp-setup__actions">
                    <DkButton variant="tonal" size="sm" :disabled="totpBusy" @click="onCancelTotpSetup">
                      {{ t('system.common.cancel') }}
                    </DkButton>
                    <DkButton
                      variant="filled"
                      size="sm"
                      :loading="totpBusy"
                      :disabled="!totpVerifyCode.trim()"
                      @click="onEnableTotp"
                    >
                      {{ t('system.panel.totpVerifyAction') }}
                    </DkButton>
                  </div>
                </div>
              </div>
            </div>

            <div v-if="totpRecoveryCodes.length > 0" class="nc-totp-recovery">
              <DkBanner
                tone="warning"
                :title="t('system.panel.totpRecoveryTitle')"
                :description="t('system.panel.totpRecoveryDesc')"
              />
              <div class="nc-totp-codes-grid">
                <code v-for="code in totpRecoveryCodes" :key="code" class="nc-totp-code">{{ code }}</code>
              </div>
              <div class="nc-totp-setup__actions">
                <DkButton variant="tonal" size="sm" icon="copy" @click="copyRecoveryCodes">
                  {{ t('system.panel.totpCopyCodesAction') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="download" @click="downloadRecoveryCodes">
                  {{ t('system.panel.totpDownloadCodesAction') }}
                </DkButton>
                <DkButton variant="filled" size="sm" @click="totpRecoveryCodes = []">
                  {{ t('system.panel.totpDoneAction') }}
                </DkButton>
              </div>
            </div>
          </DkSettingGroup>

          <DkSettingGroup
            icon="key"
            :title="t('system.panel.passwordTitle')"
            :description="t('system.panel.passwordDesc')"
          >
            <template #badge>
              <DkBadge :tone="query.data.value?.administrator_configured ? 'success' : 'warning'" size="sm">
                {{ query.data.value?.administrator_configured ? t('system.common.configured') : t('system.common.notConfigured') }}
              </DkBadge>
            </template>
            <DkSettingRow :title="t('system.panel.usernameLabel')">
              <DkField
                v-model="username"
                autocomplete="username"
                @update:model-value="() => { usernameTouched = true }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.currentPasswordLabel')">
              <DkField
                v-model="currentPassword"
                type="password"
                :placeholder="t('system.panel.currentPasswordPlaceholder')"
                autocomplete="current-password"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.newPasswordLabel')">
              <DkField
                v-model="newPassword"
                type="password"
                :placeholder="t('system.panel.newPasswordPlaceholder')"
                autocomplete="new-password"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('system.panel.confirmPasswordLabel')">
              <DkField
                v-model="confirmPassword"
                type="password"
                :placeholder="t('system.panel.confirmPasswordPlaceholder')"
                autocomplete="new-password"
              />
            </DkSettingRow>
            <div class="nc-actions">
              <DkButton variant="filled" :loading="busy" @click="onChangePassword">
                {{ t('system.panel.savePasswordAction') }}
              </DkButton>
            </div>
          </DkSettingGroup>
        </template>

        <!-- TAB 3: AUDIT & DIAGNOSTICS -->
        <template v-else>
          <DkSettingGroup
            icon="activity"
            :title="t('system.panel.auditTitle')"
            :description="t('system.panel.auditDesc')"
          >
            <DkDataTable
              :columns="auditColumns"
              :rows="auditRows"
              row-key="id"
              :empty-title="t('system.panel.auditEmpty')"
            >
              <template #cell-timestamp="{ row }">
                <span class="nc-mono">{{ formatDateTime(Number(row.timestamp) * 1000) }}</span>
              </template>
              <template #cell-actor="{ row }">
                <span class="nc-mono">{{ row.actor }}</span>
              </template>
              <template #cell-action="{ row }">
                <div class="nc-audit-action">
                  <span class="nc-mono">{{ row.action }}</span>
                  <span v-if="row.detail" class="nc-audit-detail">{{ row.detail }}</span>
                </div>
              </template>
              <template #cell-ok="{ row }">
                <DkBadge :tone="row.ok ? 'success' : 'danger'" size="sm">
                  {{ row.ok ? t('system.panel.auditOk') : t('system.panel.auditFailed') }}
                </DkBadge>
              </template>
            </DkDataTable>
          </DkSettingGroup>

          <details v-if="archQuery.data.value" class="nc-arch-disclosure">
            <summary class="nc-arch-disclosure__summary">
              <span>{{ t('system.panel.archDisclosureSummary') }}</span>
              <DkBadge tone="success" size="sm">
                {{ archHostStateLabel(archQuery.data.value.host_state) }}
              </DkBadge>
            </summary>
            <div class="nc-arch-disclosure__body">
              <DkSettingGroup
                icon="cpu"
                :title="t('system.panel.archTitle')"
                :description="t('system.panel.archDesc')"
              >
                <template #badge>
                  <DkBadge tone="success" size="sm">{{ archHostStateLabel(archQuery.data.value.host_state) }}</DkBadge>
                </template>
                <DkKeyValue
                  :items="[
                    { key: 'state', label: t('system.panel.archHostState'), value: `${archHostStateLabel(archQuery.data.value.host_state)} (v${archQuery.data.value.version})` },
                    { key: 'topo', label: t('system.panel.archTopoOrder'), value: archQuery.data.value.topo_order.join(' -> ') || t('system.panel.archNone') },
                    { key: 'units', label: t('system.panel.archManagedUnits'), value: archQuery.data.value.managed_systemd_units.join(', ') || t('system.panel.archNone') },
                  ]"
                />
                <div class="nc-arch-modules">
                  <DkTonalRow
                    v-for="mod in archQuery.data.value.modules"
                    :key="mod.id"
                    :label="mod.id"
                    :description="`${t('system.panel.archStatePaths')}: ${mod.owned_state_paths.join(', ') || t('system.panel.archNone')} · ${t('system.panel.archDependsOn')}: ${mod.depends_on.join(', ') || t('system.panel.archNone')}`"
                  >
                    <div class="nc-arch-badges">
                      <DkBadge tone="info" size="sm">
                        {{ t('system.panel.archRoutes', { count: String(mod.http_routes.length) }) }}
                      </DkBadge>
                      <DkBadge v-if="mod.managed_systemd_units.length" tone="neutral" size="sm">
                        {{ mod.managed_systemd_units.join(', ') }}
                      </DkBadge>
                    </div>
                  </DkTonalRow>
                </div>
              </DkSettingGroup>
            </div>
          </details>
        </template>
      </div>
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="totpDisableDialogOpen"
      :title="t('system.panel.totpDisableDialogTitle')"
      :description="t('system.panel.totpDisableDialogDesc')"
      confirm-keyword="disable"
      :require-reason="false"
      :confirm-label="t('system.panel.totpDisableAction')"
      :cancel-label="t('system.common.cancel')"
      :loading="totpBusy"
      @update:open="v => { totpDisableDialogOpen = v }"
      @confirm="confirmDisableTotp"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-totp-setup,
.nc-totp-recovery {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-totp-hint {
  margin: 0;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-totp-setup__body {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  gap: 20px;
}
.nc-totp-setup__fields {
  flex: 1 1 260px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}
.nc-totp-secret-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.nc-totp-secret-label {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-totp-setup__actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
}
.nc-totp-codes-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 8px;
}
.nc-totp-code {
  padding: 8px 10px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-high);
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-sm);
  text-align: center;
  letter-spacing: 0.06em;
}
.nc-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  font-variant-numeric: tabular-nums;
}
.nc-session-id {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.nc-session-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.nc-audit-action {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nc-audit-detail {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-arch-modules {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 12px;
}
.nc-panel-stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nc-sub-disabled-hint {
  padding: 10px 12px;
  margin: 4px 0 8px;
  border-radius: var(--dk-radius-sm);
  background: var(--dk-surface-inset);
}
.nc-fields-dimmed {
  opacity: 0.52;
  transition: opacity 0.15s ease;
}
.nc-arch-disclosure {
  border: 1px solid var(--md-sys-color-outline-variant);
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  overflow: hidden;
}
.nc-arch-disclosure__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 16px;
  cursor: pointer;
  user-select: none;
  font-size: var(--dk-text-sm);
  font-weight: 500;
  color: var(--md-sys-color-on-surface-variant);
}
.nc-arch-disclosure__summary:hover {
  color: var(--md-sys-color-on-surface);
}
.nc-arch-disclosure__body {
  padding: 12px 16px 16px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface);
}
.nc-arch-badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
</style>
