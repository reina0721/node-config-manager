<script setup lang="ts">
import { HighSecSessionBanner, useAuth } from '~/platform/auth'
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkDataTable,
  DkField,
  DkKeyValue,
  DkSegmentedControl,
  DkSelect,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTableColumn,
} from '~/ui'
import { computed, reactive, ref, watch } from 'vue'
import {
  changeAdminPassword,
  fetchArchitectureDiagnostics,
  fetchAuditLogs,
  fetchPanelStatus,
  fetchSessions,
  revokeSessions,
  updateAuthPolicy,
  type AuditLogEntry,
  type AuthPolicy,
  type SessionInfo,
  type SudoMode,
} from '../../api/systemApi.ts'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()
const auth = useAuth()

const query = useScopedQuery({
  queryKey: ['nodectl', 'panel'],
  queryFn: fetchPanelStatus,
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
  if (secs % 86_400 === 0 && secs >= 86_400) return `${secs / 86_400}d`
  if (secs % 3600 === 0 && secs >= 3600) return `${secs / 3600}h`
  if (secs % 60 === 0 && secs >= 60) return `${secs / 60}m`
  return `${secs}s`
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
  if (newPassword.value.length < 8) {
    toast.warning(t('system.panel.passwordTooShort'))
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    toast.warning(t('system.panel.passwordMismatch'))
    return
  }
  busy.value = true
  try {
    const res = await changeAdminPassword({
      username: username.value.trim() || resolvedUsername.value,
      current_password: currentPassword.value,
      new_password: newPassword.value,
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

function refreshAll() {
  void query.refetch()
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
        :loading="query.isFetching.value || sessionsQuery.isFetching.value || auditQuery.isFetching.value || archQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('system.common.refresh') }}
      </DkButton>
    </template>

    <HighSecSessionBanner />

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup v-if="query.data.value" icon="shield-check" :title="t('system.panel.policyTitle')">
        <template #badge>
          <DkBadge :tone="query.data.value.subscription_enabled ? 'success' : 'neutral'" size="sm">
            /nodes/ {{ query.data.value.subscription_enabled ? t('system.common.enabled') : t('system.common.disabled') }}
          </DkBadge>
        </template>
        <DkKeyValue
          :columns="2"
          :items="[
            {
              key: 'admin',
              label: t('system.panel.adminAccount'),
              value: query.data.value.username || (query.data.value.administrator_configured ? t('system.common.configured') : t('system.common.notConfigured')),
              mono: Boolean(query.data.value.username),
            },
            {
              key: 'sessions',
              label: t('system.panel.activeSessionsCount'),
              value: String(query.data.value.active_sessions ?? sessionRows.length),
              tabular: true,
            },
            { key: 'lifetime', label: t('system.panel.sessionLifetime'), value: formatDurationSeconds(query.data.value.session_lifetime), mono: true },
            { key: 'idle', label: t('system.panel.idleTimeout'), value: formatDurationSeconds(query.data.value.session_idle_timeout), mono: true },
            { key: 'browser', label: t('system.panel.browserTtl'), value: formatDurationSeconds(query.data.value.browser_ttl), mono: true },
          ]"
        />
      </DkSettingGroup>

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
        icon="key"
        :title="t('system.panel.passwordTitle')"
        :description="t('system.panel.passwordDesc')"
      >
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

      <DkSettingGroup
        v-if="archQuery.data.value"
        icon="cpu"
        :title="t('system.panel.archTitle')"
        :description="t('system.panel.archDesc')"
      >
        <template #badge>
          <DkBadge tone="success" size="sm">{{ archQuery.data.value.host_state }}</DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'state', label: t('system.panel.archHostState'), value: `${archQuery.data.value.host_state} (v${archQuery.data.value.version})` },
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
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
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
.nc-arch-badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
</style>
