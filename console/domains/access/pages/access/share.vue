<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkElevatedCard, DkKeyValue, DkWorkPage } from '~/ui'
import { fetchAccessConfig } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'access', 'share-config'], queryFn: fetchAccessConfig })
</script>

<template>
  <DkWorkPage :title="t('access.share.title')" :description="t('access.share.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkKeyValue
          :items="[
            { key: 'endpoint', label: t('access.share.endpoint'), value: `https://${query.data.value.config.node.domain}/nodes/` },
            { key: 'enabled', label: t('access.share.enabled'), value: String(Boolean(query.data.value.config.distribution?.enabled)) },
          ]"
        />
        <div class="nc-share-badge">
          <DkBadge :tone="query.data.value.config.distribution?.enabled ? 'success' : 'neutral'">
            {{ query.data.value.config.distribution?.enabled ? t('access.share.active') : t('access.share.inactive') }}
          </DkBadge>
        </div>
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-share-badge { margin-top: 12px; }
</style>
