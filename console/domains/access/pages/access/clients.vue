<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkButton, DkCodeBlock, DkElevatedCard, DkWorkPage } from '~/ui'
import { fetchProxyAccess } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'access', 'proxy-access'], queryFn: fetchProxyAccess })
</script>

<template>
  <DkWorkPage :title="t('access.clients.title')" :description="t('access.clients.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" @click="query.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="JSON.stringify(query.data.value.data, null, 2)" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
