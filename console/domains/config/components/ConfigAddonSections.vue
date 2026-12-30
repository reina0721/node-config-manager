<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkField,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
} from '~/ui'
import { computed } from 'vue'
import type { ConfigResponse } from '../api/configApi.ts'

const props = defineProps<{
  section: 'warp' | 'cn_warp' | 'website' | 'web_services' | 'policy'
  fallbackPolicy?: ConfigResponse['policy']
}>()

const draft = defineModel<ConfigResponse['config']>('draft', { required: true })

const emit = defineEmits<{
  toggleOptional: [block: 'cn_warp' | 'web_services', enable: boolean]
  ensurePolicy: []
}>()

const { t } = useConsoleI18n()

const reservedPathsText = computed(() => (draft.value.website.reserved_paths ?? []).join(', '))
const effectivePolicy = computed(() => draft.value.policy ?? props.fallbackPolicy)

function setPolicyFlag(
  key: 'protect_default_route' | 'require_tls13' | 'require_http2' | 'require_http3',
  value: boolean,
) {
  emit('ensurePolicy')
  if (draft.value.policy) {
    draft.value.policy[key] = value
  }
}
</script>

<template>
  <!-- 9. warp -->
  <DkSettingGroup v-if="section === 'warp'" icon="shield" :title="t('config.node.sec.warp')">
    <DkSettingRow :title="t('config.node.warpEnabledLabel')" :description="t('config.node.warpEnabledDesc')">
      <DkSwitch v-model="draft.warp.enabled" :aria-label="t('config.node.warpEnabledLabel')" />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.field.warpTakeOver')">
      <DkSwitch v-model="draft.warp.take_over_default_route" :aria-label="t('config.node.field.warpTakeOver')" />
    </DkSettingRow>
    <details class="nc-boundary-details">
      <summary class="nc-boundary-details__summary">
        {{ t('config.node.showHostBoundaryPaths') }}
        <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
      </summary>
      <div class="nc-boundary-details__body">
        <DkSettingRow :title="t('config.node.field.warpConfigFile')" :description="t('config.node.immutableBoundaryDesc')">
          <DkField :model-value="draft.warp.config_file" readonly disabled />
        </DkSettingRow>
      </div>
    </details>
  </DkSettingGroup>

  <!-- 10. cn_warp -->
  <DkSettingGroup v-else-if="section === 'cn_warp'" icon="network" :title="t('config.node.sec.cn_warp')">
    <DkSettingRow :title="t('config.node.field.cnWarpEnabled')">
      <DkSwitch
        :model-value="Boolean(draft.cn_warp?.enabled)"
        :aria-label="t('config.node.field.cnWarpEnabled')"
        @update:model-value="v => emit('toggleOptional', 'cn_warp', v)"
      />
    </DkSettingRow>
    <template v-if="draft.cn_warp?.enabled">
      <DkSettingRow :title="t('config.node.field.cnWarpIface')"><DkField v-model="draft.cn_warp.interface" /></DkSettingRow>
      <DkSettingRow :title="t('config.node.field.cnWarpTable')">
        <DkField :model-value="String(draft.cn_warp.routing_table)" type="number" @update:model-value="v => { const n = Number(v); if (draft.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.routing_table = n }" />
      </DkSettingRow>
      <DkSettingRow :title="t('config.node.field.cnWarpPriority')">
        <DkField :model-value="String(draft.cn_warp.rule_priority)" type="number" @update:model-value="v => { const n = Number(v); if (draft.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.rule_priority = n }" />
      </DkSettingRow>
      <DkSettingRow :title="t('config.node.field.cnWarpMark')">
        <DkField :model-value="String(draft.cn_warp.socket_mark)" type="number" @update:model-value="v => { const n = Number(v); if (draft.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.socket_mark = n }" />
      </DkSettingRow>
      <details class="nc-boundary-details">
        <summary class="nc-boundary-details__summary">
          {{ t('config.node.showHostBoundaryPaths') }}
          <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
        </summary>
        <div class="nc-boundary-details__body">
          <DkSettingRow :title="t('config.node.field.cnWarpGeodata')" :description="t('config.node.immutableBoundaryDesc')">
            <DkField :model-value="draft.cn_warp.geodata_dir" readonly disabled />
          </DkSettingRow>
        </div>
      </details>
    </template>
  </DkSettingGroup>

  <!-- 11. website -->
  <DkSettingGroup v-else-if="section === 'website'" icon="layout-grid" :title="t('config.node.sec.website')">
    <details class="nc-boundary-details" open>
      <summary class="nc-boundary-details__summary">
        {{ t('config.node.showHostBoundaryPaths') }}
        <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
      </summary>
      <div class="nc-boundary-details__body">
        <DkSettingRow :title="t('config.node.websiteRootLabel')" :description="t('config.node.immutableBoundaryDesc')">
          <DkField :model-value="draft.website.root" readonly disabled />
        </DkSettingRow>
        <DkSettingRow :title="t('config.node.field.reservedPaths')" :description="t('config.node.immutableBoundaryDesc')">
          <DkField :model-value="reservedPathsText" readonly disabled />
        </DkSettingRow>
      </div>
    </details>
  </DkSettingGroup>

  <!-- 12. web_services -->
  <DkSettingGroup v-else-if="section === 'web_services'" icon="layers" :title="t('config.node.sec.web_services')">
    <DkBanner
      tone="info"
      :title="t('config.node.webServicesCamouflageTitle')"
      :description="t('config.node.webServicesCamouflageDesc', { domain: draft.node.domain, realityDomain: draft.node.reality_domain })"
    />
    <DkSettingRow :title="t('config.node.field.webServicesEnabled')" :description="t('config.node.field.webServicesEnabledDesc')">
      <DkSwitch
        :model-value="Boolean(draft.web_services?.enabled)"
        :aria-label="t('config.node.field.webServicesEnabled')"
        @update:model-value="v => emit('toggleOptional', 'web_services', v)"
      />
    </DkSettingRow>
    <template v-if="draft.web_services?.enabled">
      <DkSettingRow :title="t('config.node.field.librespeedPort')" :description="t('config.node.field.librespeedPortDesc')">
        <DkField :model-value="String(draft.web_services.librespeed_port)" type="number" @update:model-value="v => { const n = Number(v); if (draft.web_services && v !== '' && Number.isFinite(n)) draft.web_services.librespeed_port = n }" />
      </DkSettingRow>
      <DkSettingRow :title="t('config.node.field.openlistPort')" :description="t('config.node.field.openlistPortDesc')">
        <DkField :model-value="String(draft.web_services.openlist_port)" type="number" @update:model-value="v => { const n = Number(v); if (draft.web_services && v !== '' && Number.isFinite(n)) draft.web_services.openlist_port = n }" />
      </DkSettingRow>
      <DkSettingRow :title="t('config.node.field.downloadSize')" :description="t('config.node.field.downloadSizeDesc')">
        <DkField :model-value="String(draft.web_services.download_size_mib)" type="number" @update:model-value="v => { const n = Number(v); if (draft.web_services && v !== '' && Number.isFinite(n)) draft.web_services.download_size_mib = n }" />
      </DkSettingRow>
      <details class="nc-boundary-details">
        <summary class="nc-boundary-details__summary">
          {{ t('config.node.showHostBoundaryPaths') }}
          <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
        </summary>
        <div class="nc-boundary-details__body">
          <DkSettingRow :title="t('config.node.field.openlistDataDir')" :description="t('config.node.immutableBoundaryDesc')">
            <DkField :model-value="draft.web_services.openlist_data_dir" readonly disabled />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.field.openlistFilesDir')" :description="t('config.node.immutableBoundaryDesc')">
            <DkField :model-value="draft.web_services.openlist_files_dir" readonly disabled />
          </DkSettingRow>
        </div>
      </details>
    </template>
  </DkSettingGroup>

  <!-- 13. policy -->
  <DkSettingGroup v-else icon="lock" :title="t('config.node.sec.policy')">
    <DkSettingRow :title="t('config.node.field.policyProtectRoute')">
      <DkSwitch
        :model-value="effectivePolicy?.protect_default_route ?? true"
        :aria-label="t('config.node.field.policyProtectRoute')"
        @update:model-value="v => setPolicyFlag('protect_default_route', v)"
      />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.field.policyRequireTls13')">
      <DkSwitch
        :model-value="effectivePolicy?.require_tls13 ?? true"
        :aria-label="t('config.node.field.policyRequireTls13')"
        @update:model-value="v => setPolicyFlag('require_tls13', v)"
      />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.field.policyRequireHttp2')">
      <DkSwitch
        :model-value="effectivePolicy?.require_http2 ?? true"
        :aria-label="t('config.node.field.policyRequireHttp2')"
        @update:model-value="v => setPolicyFlag('require_http2', v)"
      />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.field.policyRequireHttp3')">
      <DkSwitch
        :model-value="effectivePolicy?.require_http3 ?? false"
        :aria-label="t('config.node.field.policyRequireHttp3')"
        @update:model-value="v => setPolicyFlag('require_http3', v)"
      />
    </DkSettingRow>
  </DkSettingGroup>
</template>

<style scoped>
.nc-boundary-details {
  margin-top: 8px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px dashed var(--md-sys-color-outline-variant);
}
.nc-boundary-details__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: var(--dk-text-xs);
  font-weight: 500;
  color: var(--md-sys-color-on-surface-variant);
  cursor: pointer;
  user-select: none;
}
.nc-boundary-details__body {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 10px;
}
</style>
