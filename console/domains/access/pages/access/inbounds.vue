<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkCodeBlock, DkElevatedCard, DkKeyValue, DkWorkPage } from '~/ui'
import { fetchAccessConfig } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'access', 'config'], queryFn: fetchAccessConfig })
</script>

<template>
  <DkWorkPage :title="t('access.inbounds.title')" :description="t('access.inbounds.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkKeyValue
          :items="[
            { key: 'domain', label: t('access.inbounds.primaryDomain'), value: query.data.value.config.node.domain },
            { key: 'realityDomain', label: t('access.inbounds.realityDomain'), value: query.data.value.config.node.reality_domain },
            { key: 'xhttpPath', label: t('access.inbounds.xhttpPath'), value: query.data.value.config.transport.xhttp.path },
            { key: 'wsPath', label: t('access.inbounds.wsPath'), value: query.data.value.config.transport.ws.path },
            { key: 'realityPort', label: t('access.inbounds.realityPort'), value: String(query.data.value.config.ports.reality) },
          ]"
        />
        <div class="nc-row-badges">
          <DkBadge tone="info">XHTTP {{ query.data.value.config.clients.xhttp_weight }}%</DkBadge>
          <DkBadge tone="info">WS {{ query.data.value.config.clients.ws_weight }}%</DkBadge>
          <DkBadge tone="info">REALITY {{ query.data.value.config.clients.reality_weight }}%</DkBadge>
        </div>
      </DkElevatedCard>

      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="JSON.stringify(query.data.value.capabilities, null, 2)" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-row-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}
</style>
