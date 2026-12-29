<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkCodeBlock, DkElevatedCard, DkWorkPage } from '~/ui'
import { fetchFleet } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'operations', 'fleet'], queryFn: fetchFleet })
</script>

<template>
  <DkWorkPage :title="t('operations.fleet.title')" :description="t('operations.fleet.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="JSON.stringify(query.data.value.data, null, 2)" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
