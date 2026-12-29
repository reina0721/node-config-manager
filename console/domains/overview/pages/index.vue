<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkExtensionSlot } from '~/platform/shell'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkElevatedCard,
  DkGrid,
  DkKeyValue,
  DkStatCard,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { fetchOverview } from '../api/overviewApi.ts'

const { t, formatBytes } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'overview'],
  queryFn: fetchOverview,
  refetchInterval: 10_000,
})

const data = computed(() => query.data.value)
const memSummary = computed(() => {
  const sample = data.value?.telemetry
  if (!sample) return '—'
  return `${formatBytes(sample.memory_used_bytes)} / ${formatBytes(sample.memory_total_bytes)}`
})
const diskSummary = computed(() => {
  const sample = data.value?.telemetry
  if (!sample) return '—'
  return `${formatBytes(sample.disk_used_bytes)} / ${formatBytes(sample.disk_total_bytes)}`
})
</script>

<template>
  <DkWorkPage :title="t('overview.page.title')" :description="t('overview.page.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('overview.page.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkGrid :columns="4" gap="md">
        <DkStatCard
          :label="t('overview.kpi.status')"
          :value="data?.healthy ? t('overview.kpi.healthy') : t('overview.kpi.undeployed')"
          :tone="data?.healthy ? 'success' : 'warning'"
        />
        <DkStatCard
          :label="t('overview.kpi.preset')"
          :value="data?.preset || 'generic'"
        />
        <DkStatCard
          :label="t('overview.kpi.cpu')"
          :value="data ? `${data.telemetry.cpu_percent.toFixed(1)}%` : '—'"
        />
        <DkStatCard
          :label="t('overview.kpi.memory')"
          :value="memSummary"
        />
      </DkGrid>

      <DkExtensionSlot point-id="overview.kpi.cards@1" layout="grid" />

      <DkElevatedCard>
        <DkKeyValue
          :items="[
            { key: 'version', label: t('overview.detail.version'), value: data?.version || '—' },
            { key: 'release', label: t('overview.detail.release'), value: data?.deployed_release || t('overview.kpi.undeployed') },
            { key: 'disk', label: t('overview.detail.disk'), value: diskSummary },
            { key: 'uptime', label: t('overview.detail.uptime'), value: data ? `${data.telemetry.uptime_seconds}s` : '—' },
          ]"
        />
        <div v-if="data?.services.length" class="nc-svc-strip">
          <DkBadge
            v-for="svc in data.services"
            :key="svc.name"
            :tone="svc.active ? 'success' : 'danger'"
          >
            {{ svc.name }} · {{ svc.active_state }}
          </DkBadge>
        </div>
      </DkElevatedCard>

      <DkExtensionSlot point-id="overview.health.probes@1" layout="stack" />
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-svc-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 14px;
}
</style>
