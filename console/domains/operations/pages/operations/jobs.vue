<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkDrawer,
  DkEmptyState,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed, ref } from 'vue'
import { fetchOperations, type JobStatusResponse } from '../../api/operationsApi.ts'

const { t, formatDateTime } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'operations'],
  queryFn: fetchOperations,
  refetchInterval: 8_000,
})

const jobs = computed<JobStatusResponse[]>(() => query.data.value?.data.jobs ?? [])
const selectedJob = ref<JobStatusResponse | null>(null)

function jobTone(ok?: boolean | null): 'success' | 'danger' | 'info' {
  if (ok === true) return 'success'
  if (ok === false) return 'danger'
  return 'info'
}
</script>

<template>
  <DkWorkPage :title="t('operations.jobs.title')" :description="t('operations.jobs.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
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
            :label="job.kind"
            :description="`${job.id.slice(0, 14)} · ${formatDateTime(job.started * 1000)}`"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="jobTone(job.ok)" size="sm">
                {{ job.ok === true ? t('operations.jobs.statusSuccess') : job.ok === false ? t('operations.jobs.statusFailed') : t('operations.jobs.statusRunning') }}
              </DkBadge>
              <DkButton variant="text" size="sm" @click="selectedJob = job">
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
        :title="selectedJob ? t('operations.jobs.drawerTitle', { kind: selectedJob.kind }) : ''"
        @update:open="v => { if (!v) selectedJob = null }"
      >
        <template v-if="selectedJob">
          <DkKeyValue
            :items="[
              { key: 'id', label: t('operations.jobs.jobIdLabel'), value: selectedJob.id },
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
                :tone="step.status === 'done' ? 'success' : step.status === 'failed' ? 'danger' : 'neutral'"
                size="sm"
              >
                {{ step.status }}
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
</style>
