<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkElevatedCard, DkKeyValue, DkWorkPage } from '~/ui'
import { fetchPanelStatus } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'system', 'panel'], queryFn: fetchPanelStatus })
</script>

<template>
  <DkWorkPage :title="t('system.panel.title')" :description="t('system.panel.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkKeyValue
          :items="[
            { key: 'configured', label: t('system.panel.configured'), value: String(query.data.value.administrator_configured) },
            { key: 'lifetime', label: t('system.panel.sessionLifetime'), value: `${query.data.value.session_lifetime}s` },
            { key: 'idle', label: t('system.panel.idleTimeout'), value: `${query.data.value.session_idle_timeout}s` },
            { key: 'browserTtl', label: t('system.panel.browserTtl'), value: `${query.data.value.browser_ttl}s` },
          ]"
        />
        <div class="nc-panel-badges">
          <DkBadge :tone="query.data.value.subscription_enabled ? 'success' : 'neutral'">
            /nodes/ {{ query.data.value.subscription_enabled ? 'ON' : 'OFF' }}
          </DkBadge>
          <DkBadge :tone="query.data.value.browser_access ? 'success' : 'neutral'">
            Browser Access {{ query.data.value.browser_access ? 'ON' : 'OFF' }}
          </DkBadge>
        </div>
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-panel-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}
</style>
