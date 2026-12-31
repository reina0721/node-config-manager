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

const restartTarget = ref<string | null>(null)
const restarting = ref(false)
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

function serviceStateLabel(state: string): string {
  switch (state) {
    case 'active':
      return t('operations.services.stateActive')
    case 'inactive':
      return t('operations.services.stateInactive')
    case 'failed':
      return t('operations.services.stateFailed')
    case 'activating':
    case 'reloading':
      return t('operations.services.stateActivating')
    default:
      return state
  }
}

function serviceDescription(svc: { active_state: string; sub_state?: string | null; enabled: boolean }): string {
  const enabledText = svc.enabled ? t('operations.common.yes') : t('operations.common.no')
  const redundantSub = !svc.sub_state
    || (svc.active_state === 'active' && svc.sub_state === 'running')
    || (svc.active_state === 'inactive' && svc.sub_state === 'dead')
    || svc.sub_state === svc.active_state
  if (redundantSub) {
    return t('operations.services.unitBootMeta', { enabled: enabledText })
  }
  return t('operations.services.unitSubMeta', { sub: svc.sub_state ?? '', enabled: enabledText })
}

async function confirmRestart() {
  if (!restartTarget.value) return
  const name = restartTarget.value
  restarting.value = true
  try {
    const task = await runOperation({ operation: 'restart', service: name, confirm: name })
    restartTarget.value = null
    void jobTracker.pollJob(task.job)
    toast.success(t('operations.services.restartSubmitted', { name }))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'services'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    restarting.value = false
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
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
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
              <DkBadge :tone="svc.active ? 'success' : svc.active_state === 'failed' ? 'danger' : 'warning'" size="sm">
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
                variant="tonal"
                size="sm"
                icon="rotate-cw"
                @click="restartTarget = svc.name"
              >
                {{ t('operations.services.restartAction') }}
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
      :open="Boolean(restartTarget)"
      :title="t('operations.services.restartDialogTitle')"
      :description="t('operations.services.restartDialogDesc', { name: restartTarget ?? '' })"
      :confirm-keyword="restartTarget ?? 'restart'"
      :require-reason="false"
      :confirm-label="t('operations.services.restartAction')"
      :cancel-label="t('operations.common.cancel')"
      :loading="restarting"
      @update:open="v => { if (!v) restartTarget = null }"
      @confirm="confirmRestart"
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
        :loading="logsQuery.isFetching.value"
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
  align-items: center;
  gap: 8px;
}
.nc-logs-toolbar {
  display: flex;
  justify-content: flex-end;
  margin-bottom: 10px;
}
</style>
