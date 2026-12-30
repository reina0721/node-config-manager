<script setup lang="ts">
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkBadge, DkElevatedCard, DkGrid, DkKeyValue, DkWorkPage } from '~/ui'
import { fetchPresets } from '../../api/configApi.ts'

const { t } = useConsoleI18n()
const query = useScopedQuery({ queryKey: ['nodectl', 'config', 'presets'], queryFn: fetchPresets })
</script>

<template>
  <DkWorkPage :title="t('config.presets.title')" :description="t('config.presets.description')">
    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkGrid v-if="query.data.value" :columns="2" gap="md">
        <DkElevatedCard v-for="preset in query.data.value.presets" :key="preset.id">
          <div class="nc-preset-head">
            <h3>{{ preset.display_name }}</h3>
            <DkBadge :tone="preset.default_active ? 'success' : 'neutral'" size="sm">
              {{ preset.default_active ? t('config.presets.defaultBadge') : preset.id }}
            </DkBadge>
          </div>
          <p class="nc-preset-summary">{{ preset.summary }}</p>
          <DkKeyValue
            :columns="2"
            :items="[
              { key: 'policy', label: t('config.presets.policyProfile'), value: preset.policy.profile, mono: true },
              { key: 'http3', label: t('config.presets.requireHttp3'), value: preset.policy.require_http3 ? t('config.common.enabled') : t('config.common.disabled') },
              { key: 'tls13', label: t('config.presets.requireTls13'), value: preset.policy.require_tls13 ? t('config.common.enabled') : t('config.common.disabled') },
              { key: 'route', label: t('config.presets.protectDefaultRoute'), value: preset.policy.protect_default_route ? t('config.common.enabled') : t('config.common.disabled') },
            ]"
          />
        </DkElevatedCard>
      </DkGrid>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-preset-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-preset-head h3 {
  margin: 0;
  font-size: var(--dk-text-lg);
}
.nc-preset-summary {
  margin: 8px 0 14px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
