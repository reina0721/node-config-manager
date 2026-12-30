<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { HighSecSessionBanner, useAuth } from '~/platform/auth'
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkDataTable,
  DkField,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, ref } from 'vue'
import {
  changeAdminPassword,
  fetchArchitectureDiagnostics,
  fetchAuditLogs,
  fetchPanelStatus,
  type AuditLogEntry,
} from '../../api/systemApi.ts'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()
const auth = useAuth()

const query = useQuery({
  queryKey: ['nodectl', 'panel'],
  queryFn: fetchPanelStatus,
})

const auditQuery = useQuery({
  queryKey: ['nodectl', 'audit'],
  queryFn: () => fetchAuditLogs(100),
})

const archQuery = useQuery({
  queryKey: ['nodectl', 'architecture'],
  queryFn: fetchArchitectureDiagnostics,
})

const username = ref('admin')
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const busy = ref(false)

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
      username: username.value.trim() || 'admin',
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
    toast.success(t('system.panel.passwordUpdated'))
    void auditQuery.refetch()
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
</script>

<template>
  <DkWorkPage :title="t('system.panel.title')" :description="t('system.panel.description')">
    <template #actions>
      <DkButton
        variant="tonal"
        icon="refresh-cw"
        :loading="query.isFetching.value || auditQuery.isFetching.value || archQuery.isFetching.value"
        @click="query.refetch(); auditQuery.refetch(); archQuery.refetch()"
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
            { key: 'admin', label: t('system.panel.adminAccount'), value: query.data.value.administrator_configured ? t('system.common.configured') : t('system.common.notConfigured') },
            { key: 'lifetime', label: t('system.panel.sessionLifetime'), value: `${query.data.value.session_lifetime}s`, mono: true },
            { key: 'idle', label: t('system.panel.idleTimeout'), value: `${query.data.value.session_idle_timeout}s`, mono: true },
            { key: 'browser', label: t('system.panel.browserTtl'), value: `${query.data.value.browser_ttl}s`, mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="key"
        :title="t('system.panel.passwordTitle')"
        :description="t('system.panel.passwordDesc')"
      >
        <DkSettingRow :title="t('system.panel.usernameLabel')">
          <DkField v-model="username" autocomplete="username" />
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
