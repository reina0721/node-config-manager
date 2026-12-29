<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkButton, DkElevatedCard, DkEmptyState, DkTonalRow, DkWorkPage } from '~/ui'
import { fetchServices } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'operations', 'services'], queryFn: fetchServices })
</script>

<template>
  <DkWorkPage :title="t('operations.services.title')" :description="t('operations.services.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard>
        <div v-if="query.data.value?.length" class="nc-service-list">
          <DkTonalRow v-for="svc in query.data.value" :key="svc.name">
            <strong>{{ svc.name }}</strong>
            <DkBadge :tone="svc.active ? 'success' : 'danger'">
              {{ svc.active_state }} / {{ svc.sub_state }}
            </DkBadge>
          </DkTonalRow>
        </div>
        <DkEmptyState
          v-else
          icon="cpu"
          :title="t('operations.services.emptyTitle')"
          :description="t('operations.services.emptyDescription')"
        />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-service-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
</style>
