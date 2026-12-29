<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkEmptyState,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { ref } from 'vue'
import { fetchServices, runOperation } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()
const restarting = ref<string | null>(null)

const query = useQuery({
  queryKey: ['nodectl', 'services'],
  queryFn: fetchServices,
  refetchInterval: 10_000,
})

async function onRestart(name: string) {
  restarting.value = name
  try {
    const task = await runOperation({ operation: 'restart', service: name, confirm: name })
    void jobTracker.pollJob(task.job)
    toast.success(t('operations.services.restartSubmitted', { name }))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'services'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    restarting.value = null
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

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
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
            :description="t('operations.services.unitMeta', { active: svc.active_state, sub: svc.sub_state, enabled: svc.enabled ? t('operations.common.yes') : t('operations.common.no') })"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="svc.active ? 'success' : 'warning'" size="sm">
                {{ svc.active_state }}
              </DkBadge>
              <DkButton
                variant="tonal"
                size="sm"
                icon="rotate-cw"
                :loading="restarting === svc.name"
                @click="onRestart(svc.name)"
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
</style>
