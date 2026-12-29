<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkCodeBlock, DkElevatedCard, DkWorkPage } from '~/ui'
import { fetchOpenApiSpec } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'system', 'openapi'], queryFn: fetchOpenApiSpec })
</script>

<template>
  <DkWorkPage :title="t('system.openapi.title')" :description="t('system.openapi.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="JSON.stringify(query.data.value, null, 2)" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
