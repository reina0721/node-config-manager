<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCodeBlock,
  DkConfirmDangerDialog,
  DkDrawer,
  DkEmptyState,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import { fetchServiceLogs, fetchServices, runOperation } from '../../api/operationsApi.ts'
import OperationsWorkspaceTabs from '../../components/OperationsWorkspaceTabs.vue'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

type ServiceActionKind = 'start' | 'stop' | 'reload' | 'restart'

const pendingAction = ref<{ service: string; operation: ServiceActionKind } | null>(null)
const actionBusy = ref(false)
const logUnit = ref<string | null>(null)

const query = useScopedQuery({
  queryKey: ['nodectl', 'services'],
  queryFn: fetchServices,
  refetchInterval: 10_000,
})

const logsQuery = useScopedQuery({
  queryKey: computed(() => ['nodectl', 'service-logs', logUnit.value]),
  queryFn: () => fetchServiceLogs(logUnit.value!, 120),
  enabled: computed(() => Boolean(logUnit.value)),
})

const logText = computed(() => (logsQuery.data.value?.lines ?? []).join('\n'))

function normalizeStateToken(raw: string): string {
  return raw.trim().toLowerCase().split(/[\s(]/)[0] ?? raw.trim().toLowerCase()
}

function serviceStateLabel(state: string): string {
  const normalized = normalizeStateToken(state)
  switch (normalized) {
    case 'active':
      return t('operations.services.stateActive')
    case 'inactive':
      return t('operations.services.stateInactive')
    case 'failed':
      return t('operations.services.stateFailed')
    case 'activating':
    case 'reloading':
      return t('operations.services.stateActivating')
    case 'deactivating':
      return t('operations.services.stateDeactivating')
    case 'exited':
      return t('operations.services.stateExited')
    default:
      return state
  }
}

const KNOWN_SUB_STATES = new Set([
  'running',
  'exited',
  'dead',
  'listening',
  'waiting',
  'auto-restart',
  'failed',
  'start-pre',
  'start',
  'stop',
  'reload',
])

function serviceSubStateLabel(sub: string): string {
  const key = sub.trim().toLowerCase()
  return KNOWN_SUB_STATES.has(key) ? t(`operations.services.subState.${key}`) : sub
}

function isOptionalPortalService(name: string): boolean {
  const normalized = name.trim().toLowerCase()
  return normalized === 'nodectl-proxy-access' || normalized === 'nodectl-proxy-access.service'
}

function serviceBadgeTone(svc: { name: string; active: boolean; active_state: string }): 'success' | 'danger' | 'warning' | 'neutral' {
  if (svc.active) return 'success'
  if (normalizeStateToken(svc.active_state) === 'failed') return 'danger'
  if (isOptionalPortalService(svc.name)) return 'neutral'
  return 'warning'
}

function serviceDescription(svc: { name: string; active: boolean; active_state: string; sub_state?: string | null; enabled: boolean }): string {
  const enabledText = svc.enabled ? t('operations.common.yes') : t('operations.common.no')
  const normActive = normalizeStateToken(svc.active_state)
  const normSub = svc.sub_state?.trim().toLowerCase() ?? ''
  const redundantSub = !normSub
    || (normActive === 'active' && normSub === 'running')
    || (normActive === 'inactive' && normSub === 'dead')
    || normSub === normActive
  const baseMeta = redundantSub
    ? t('operations.services.unitBootMeta', { enabled: enabledText })
    : t('operations.services.unitSubMeta', { sub: serviceSubStateLabel(svc.sub_state ?? ''), enabled: enabledText })
  if (isOptionalPortalService(svc.name)) {
    const roleHint = svc.active
      ? t('operations.services.optionalPortalRole')
      : t('operations.services.optionalPortalStoppedHint')
    return `${roleHint} · ${baseMeta}`
  }
  return baseMeta
}

const actionDialogMeta = computed(() => {
  const act = pendingAction.value
  if (!act) return { title: '', desc: '', confirmLabel: '' }
  if (act.operation === 'start') {
    return {
      title: t('operations.services.startDialogTitle'),
      desc: t('operations.services.startDialogDesc', { name: act.service }),
      confirmLabel: t('operations.services.startAction'),
    }
  }
  if (act.operation === 'stop') {
    return {
      title: t('operations.services.stopDialogTitle'),
      desc: t('operations.services.stopDialogDesc', { name: act.service }),
      confirmLabel: t('operations.services.stopAction'),
    }
  }
  if (act.operation === 'reload') {
    return {
      title: t('operations.services.reloadDialogTitle'),
      desc: t('operations.services.reloadDialogDesc', { name: act.service }),
      confirmLabel: t('operations.services.reloadAction'),
    }
  }
  return {
    title: t('operations.services.restartDialogTitle'),
    desc: t('operations.services.restartDialogDesc', { name: act.service }),
    confirmLabel: t('operations.services.restartAction'),
  }
})

async function confirmServiceAction() {
  if (!pendingAction.value) return
  const { service: name, operation } = pendingAction.value
  actionBusy.value = true
  try {
    const task = await runOperation({ operation, service: name, confirm: name })
    pendingAction.value = null
    void jobTracker.pollJob(task.job)
      .then(() => queryClient.invalidateQueries({ queryKey: ['nodectl', 'services'] }))
      .catch(() => {})
    const toastKey =
      operation === 'start'
        ? 'operations.services.startSubmitted'
        : operation === 'stop'
          ? 'operations.services.stopSubmitted'
          : operation === 'reload'
            ? 'operations.services.reloadSubmitted'
            : 'operations.services.restartSubmitted'
    toast.success(t(toastKey, { name }))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'services'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    actionBusy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('operations.services.title')" :description="t('operations.services.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <OperationsWorkspaceTabs active="services" />

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      skeleton-variant="queue"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup
        v-if="query.data.value && query.data.value.length > 0"
        icon="server"
        :title="t('operations.services.groupTitle')"
      >
        <div class="nc-list">
          <DkTonalRow
            v-for="svc in query.data.value"
            :key="svc.name"
            :label="svc.name"
            :description="serviceDescription(svc)"
          >
            <div class="nc-row-actions">
              <DkBadge v-if="isOptionalPortalService(svc.name) && !svc.active" tone="neutral" size="sm">
                {{ t('operations.services.optionalPortalRole') }}
              </DkBadge>
              <DkBadge :tone="serviceBadgeTone(svc)" size="sm">
                {{ serviceStateLabel(svc.active_state) }}
              </DkBadge>
              <DkButton
                variant="text"
                size="sm"
                icon="terminal"
                @click="logUnit = svc.name"
              >
                {{ t('operations.services.logsAction') }}
              </DkButton>
              <DkButton
                v-if="!svc.active"
                variant="tonal"
                size="sm"
                icon="play"
                @click="pendingAction = { service: svc.name, operation: 'start' }"
              >
                {{ t('operations.services.startAction') }}
              </DkButton>
              <DkButton
                v-if="svc.active"
                variant="text"
                size="sm"
                icon="refresh-cw"
                @click="pendingAction = { service: svc.name, operation: 'reload' }"
              >
                {{ t('operations.services.reloadAction') }}
              </DkButton>
              <DkButton
                variant="tonal"
                size="sm"
                icon="rotate-cw"
                @click="pendingAction = { service: svc.name, operation: 'restart' }"
              >
                {{ t('operations.services.restartAction') }}
              </DkButton>
              <DkButton
                v-if="svc.active"
                variant="text"
                size="sm"
                icon="square"
                @click="pendingAction = { service: svc.name, operation: 'stop' }"
              >
                {{ t('operations.services.stopAction') }}
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkEmptyState
        v-else
        icon="server"
        :title="t('operations.services.emptyTitle')"
        :description="t('operations.services.emptyDescription')"
      />
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="Boolean(pendingAction)"
      :title="actionDialogMeta.title"
      :description="actionDialogMeta.desc"
      :confirm-keyword="pendingAction?.operation === 'stop' ? pendingAction.service : undefined"
      :require-reason="false"
      :confirm-label="actionDialogMeta.confirmLabel"
      :cancel-label="t('operations.common.cancel')"
      :loading="actionBusy"
      @update:open="v => { if (!v) pendingAction = null }"
      @confirm="confirmServiceAction"
    />

    <DkDrawer
      :open="Boolean(logUnit)"
      :title="logUnit ? t('operations.services.logsDrawerTitle', { name: logUnit }) : ''"
      @update:open="v => { if (!v) logUnit = null }"
    >
      <div class="nc-logs-toolbar">
        <DkButton variant="tonal" size="sm" icon="refresh-cw" :loading="logsQuery.isFetching.value" @click="logsQuery.refetch()">
          {{ t('operations.common.refresh') }}
        </DkButton>
      </div>
      <DkAsyncBoundary
        :loading="logsQuery.isPending.value || logsQuery.isFetching.value"
        :has-data="Boolean(logsQuery.data.value)"
        :resolved="logsQuery.isSuccess.value"
        :error="logsQuery.error.value"
        show-progress
        @retry="logsQuery.refetch()"
      >
        <DkCodeBlock v-if="logText" :code="logText" language="text" />
        <DkEmptyState
          v-else
          icon="terminal"
          :title="t('operations.services.logsEmptyTitle')"
          :description="t('operations.services.logsEmptyDesc')"
        />
      </DkAsyncBoundary>
    </DkDrawer>
  </DkWorkPage>
</template>

<style scoped>
.nc-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-row-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.nc-logs-toolbar {
  display: flex;
  justify-content: flex-end;
  margin-bottom: 10px;
}
</style>
