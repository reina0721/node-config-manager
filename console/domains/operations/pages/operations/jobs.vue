<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkCodeBlock, DkElevatedCard, DkTonalRow, DkWorkPage } from '~/ui'
import { fetchOperations } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const tracker = useJobTracker()
const query = useQuery({ queryKey: ['nodectl', 'operations', 'list'], queryFn: fetchOperations })
</script>

<template>
  <DkWorkPage :title="t('operations.jobs.title')" :description="t('operations.jobs.description')">
    <DkElevatedCard v-if="tracker.jobs.value.length">
      <div class="nc-jobs-list">
        <DkTonalRow v-for="job in tracker.jobs.value" :key="job.id">
          <span>{{ job.kind }} ({{ job.id.slice(0, 12) }})</span>
          <DkBadge :tone="job.ok === true ? 'success' : job.ok === false ? 'danger' : 'info'">
            {{ job.ok === true ? 'OK' : job.ok === false ? (job.error || 'ERR') : 'RUNNING' }}
          </DkBadge>
        </DkTonalRow>
      </div>
    </DkElevatedCard>
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="JSON.stringify(query.data.value.data, null, 2)" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-jobs-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
</style>
