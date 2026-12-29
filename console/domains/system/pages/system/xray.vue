<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkCodeBlock, DkElevatedCard, DkKeyValue, DkWorkPage } from '~/ui'
import { fetchXraySnapshot } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'system', 'xray'], queryFn: fetchXraySnapshot })
</script>

<template>
  <DkWorkPage :title="t('system.xray.title')" :description="t('system.xray.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkKeyValue
          :items="[
            { key: 'release', label: t('system.xray.release'), value: query.data.value.release },
            { key: 'encrypted', label: t('system.xray.encrypted'), value: String(query.data.value.encrypted) },
            { key: 'routing', label: t('system.xray.managedRouting'), value: String(query.data.value.managed_routing) },
          ]"
        />
      </DkElevatedCard>
      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="JSON.stringify(query.data.value.configuration, null, 2)" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
