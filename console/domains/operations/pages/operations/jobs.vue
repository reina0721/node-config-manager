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
import { fetchOperations } from '../../api/operationsApi.ts'

interface JobStepItem {
  id: string
  status: string
  detail?: string | null
}
interface JobItem {
  id: string
  kind: string
  started: number
  finished?: number | null
  ok?: boolean | null
  error?: string | null
  message?: string | null
  steps?: JobStepItem[]
}

const { t, formatDateTime } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'operations'],
  queryFn: fetchOperations,
  refetchInterval: 8_000,
})

const jobs = computed<JobItem[]>(() => {
  const raw = (query.data.value?.data as { jobs?: JobItem[] } | undefined)?.jobs
  return Array.isArray(raw) ? raw : []
})

const selectedJob = ref<JobItem | null>(null)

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
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup v-if="jobs.length > 0" icon="activity" title="近期后台任务记录" description="点击任意任务查看分步执行轨迹">
        <div class="nc-list">
          <DkTonalRow
            v-for="job in jobs"
            :key="job.id"
            :label="job.kind"
            :description="`${job.id.slice(0, 14)} · ${formatDateTime(job.started * 1000)}`"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="jobTone(job.ok)" size="sm">
                {{ job.ok === true ? '成功' : job.ok === false ? '失败' : '执行中' }}
              </DkBadge>
              <DkButton variant="text" size="sm" @click="selectedJob = job">
                详情
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkEmptyState
        v-else
        icon="activity"
        title="暂无后台任务记录"
        description="执行配置应用、快照渲染或服务重启后，任务步骤会自动记录于此。"
      />

      <DkDrawer
        :open="Boolean(selectedJob)"
        :title="selectedJob ? `任务详情 · ${selectedJob.kind}` : ''"
        @update:open="v => { if (!v) selectedJob = null }"
      >
        <template v-if="selectedJob">
          <DkKeyValue
            :items="[
              { key: 'id', label: '任务 ID', value: selectedJob.id },
              { key: 'started', label: '开始时间', value: formatDateTime(selectedJob.started * 1000) },
              ...(selectedJob.message ? [{ key: 'msg', label: '错误信息', value: selectedJob.message }] : []),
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
