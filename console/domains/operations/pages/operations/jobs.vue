<script setup lang="ts">
import { useRouteQueryState, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCopyable,
  DkDrawer,
  DkEmptyState,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { fetchOperations, type JobStatusResponse } from '../../api/operationsApi.ts'
import OperationsWorkspaceTabs from '../../components/OperationsWorkspaceTabs.vue'

const { t, formatDateTime } = useConsoleI18n()

const selectedJobId = useRouteQueryState<string>('id', '')

const query = useScopedQuery({
  queryKey: ['nodectl', 'operations'],
  queryFn: fetchOperations,
  refetchInterval: 4_000,
})

const jobs = computed<JobStatusResponse[]>(() => query.data.value?.data.jobs ?? [])
const selectedJob = computed<JobStatusResponse | null>(() => {
  if (!selectedJobId.value) return null
  return jobs.value.find(j => j.id === selectedJobId.value) ?? null
})

function jobTone(ok?: boolean | null): 'success' | 'danger' | 'info' {
  if (ok === true) return 'success'
  if (ok === false) return 'danger'
  return 'info'
}

function jobKindLabel(kind: string): string {
  switch (kind) {
    case 'dns_tls_provision':
      return t('operations.jobs.kindDnsProvision')
    case 'config_apply':
      return t('operations.jobs.kindConfigApply')
    case 'config_check':
      return t('operations.jobs.kindConfigCheck')
    case 'config_rollback':
      return t('operations.jobs.kindConfigRollback')
    case 'backup_restore':
      return t('operations.jobs.kindBackupRestore')
    case 'setup_initialize':
      return t('operations.jobs.kindSetupInit')
    case 'op_restart':
      return t('operations.jobs.kindOpRestart')
    case 'op_reload':
      return t('operations.jobs.kindOpReload')
    case 'op_render':
      return t('operations.jobs.kindOpRender')
    case 'self_update':
      return t('operations.jobs.kindSelfUpdate')
    case 'catalogue_commit':
      return t('operations.jobs.kindCatalogueCommit')
    case 'outbound_test':
      return t('operations.jobs.kindOutboundTest')
    case 'secret_rotate':
    case 'credential_rotate':
      return t('operations.jobs.kindSecretRotate')
    case 'fleet_copy':
      return t('operations.jobs.kindFleetCopy')
    case 'preset_apply':
      return t('operations.jobs.kindPresetApply')
    case 'nginx_edge_commit':
      return t('operations.jobs.kindNginxEdgeCommit')
    default:
      return kind
  }
}

function stepStatusLabel(status: string): string {
  switch (status) {
    case 'done':
      return t('operations.jobs.stepDone')
    case 'failed':
      return t('operations.jobs.stepFailed')
    case 'running':
      return t('operations.jobs.stepRunning')
    case 'skipped':
      return t('operations.jobs.stepSkipped')
    default:
      return t('operations.jobs.stepPending')
  }
}
</script>

<template>
  <DkWorkPage :title="t('operations.jobs.title')" :description="t('operations.jobs.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <OperationsWorkspaceTabs active="jobs" />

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
        v-if="jobs.length > 0"
        icon="activity"
        :title="t('operations.jobs.listTitle')"
        :description="t('operations.jobs.listDesc')"
      >
        <div class="nc-list">
          <DkTonalRow
            v-for="job in jobs"
            :key="job.id"
            :label="jobKindLabel(job.kind)"
            :description="`${job.id.slice(0, 14)} · ${formatDateTime(job.started * 1000)}`"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="jobTone(job.ok)" size="sm">
                {{ job.ok === true ? t('operations.jobs.statusSuccess') : job.ok === false ? t('operations.jobs.statusFailed') : t('operations.jobs.statusRunning') }}
              </DkBadge>
              <DkButton variant="text" size="sm" @click="selectedJobId = job.id">
                {{ t('operations.jobs.detailAction') }}
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkEmptyState
        v-else
        icon="activity"
        :title="t('operations.jobs.emptyTitle')"
        :description="t('operations.jobs.emptyDesc')"
      />

      <DkDrawer
        :open="Boolean(selectedJob)"
        :title="selectedJob ? t('operations.jobs.drawerTitle', { kind: jobKindLabel(selectedJob.kind) }) : ''"
        @update:open="v => { if (!v) selectedJobId = '' }"
      >
        <template v-if="selectedJob">
          <div class="nc-job-id-box">
            <span class="nc-job-id-label">{{ t('operations.jobs.jobIdLabel') }}</span>
            <DkCopyable :value="selectedJob.id" mono />
          </div>
          <DkKeyValue
            :items="[
              { key: 'started', label: t('operations.jobs.startedAtLabel'), value: formatDateTime(selectedJob.started * 1000) },
              ...(selectedJob.message ? [{ key: 'msg', label: t('operations.jobs.errorMessageLabel'), value: selectedJob.message }] : []),
            ]"
          />
          <div v-if="selectedJob.steps?.length" class="nc-steps">
            <DkTonalRow
              v-for="step in selectedJob.steps"
              :key="step.id"
              :label="step.id"
              :description="step.detail || '—'"
            >
              <DkBadge
                :tone="step.status === 'done' ? 'success' : step.status === 'failed' ? 'danger' : step.status === 'running' ? 'info' : 'neutral'"
                size="sm"
              >
                {{ stepStatusLabel(step.status) }}
              </DkBadge>
            </DkTonalRow>
          </div>
        </template>
      </DkDrawer>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-list,
.nc-steps {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-steps {
  margin-top: 14px;
}
.nc-row-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-job-id-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-bottom: 12px;
}
.nc-job-id-label {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
