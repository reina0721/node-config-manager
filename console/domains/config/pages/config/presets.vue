<script setup lang="ts">
import { ref } from 'vue'
import { HighSecSessionBanner } from '~/platform/auth'
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkElevatedCard,
  DkGrid,
  DkKeyValue,
  DkWorkPage,
} from '~/ui'
import { fetchPresets } from '../../api/configApi.ts'
import PresetDefaultsDialog from '../../components/PresetDefaultsDialog.vue'

const { t } = useConsoleI18n()
const query = useScopedQuery({ queryKey: ['nodectl', 'config', 'presets'], queryFn: fetchPresets })

const selectedPreset = ref<{ id: string; name: string } | null>(null)
const dialogOpen = ref(false)

function openApplyDialog(id: string, name: string) {
  selectedPreset.value = { id, name }
  dialogOpen.value = true
}
</script>

<template>
  <DkWorkPage :title="t('config.presets.title')" :description="t('config.presets.description')">
    <template #actions>
      <DkButton
        variant="tonal"
        size="sm"
        icon="refresh-cw"
        :loading="query.isFetching.value"
        @click="query.refetch()"
      >
        {{ t('config.common.refresh') }}
      </DkButton>
    </template>

    <HighSecSessionBanner />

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
            <h2>{{ preset.display_name }}</h2>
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
          <div class="nc-preset-actions">
            <DkButton
              variant="filled"
              size="sm"
              icon="sparkles"
              @click="openApplyDialog(preset.id, preset.display_name)"
            >
              {{ t('config.presets.applyOneClick') }}
            </DkButton>
          </div>
        </DkElevatedCard>
      </DkGrid>

      <PresetDefaultsDialog
        v-model:open="dialogOpen"
        :preset-id="selectedPreset?.id ?? ''"
        :preset-name="selectedPreset?.name"
      />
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
.nc-preset-head h2 {
  margin: 0;
  font-size: var(--dk-text-lg);
}
.nc-preset-summary {
  margin: 8px 0 14px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-preset-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}
</style>
