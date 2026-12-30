<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkCopyable, DkElevatedCard, DkKeyValue, DkWorkPage } from '~/ui'
import { computed } from 'vue'
import { fetchAccessConfig } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const query = useQuery({ queryKey: ['nodectl', 'access', 'share-config'], queryFn: fetchAccessConfig })

const shareEndpoint = computed(() =>
  query.data.value ? `https://${query.data.value.config.node.domain}/nodes/` : '',
)
</script>

<template>
  <DkWorkPage :title="t('access.share.title')" :description="t('access.share.description')">
    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkElevatedCard v-if="query.data.value">
        <DkKeyValue
          :items="[
            { key: 'enabled', label: t('access.share.enabled'), value: String(Boolean(query.data.value.config.distribution?.enabled)) },
          ]"
        />
        <div class="nc-share-copy">
          <span class="nc-share-label">{{ t('access.share.endpoint') }}</span>
          <DkCopyable :value="shareEndpoint" mono />
        </div>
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
.nc-share-copy {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 12px;
}
.nc-share-label {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-share-badge {
  margin-top: 12px;
}
</style>
