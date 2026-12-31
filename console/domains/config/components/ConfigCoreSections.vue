<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkField,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import type { ConfigResponse } from '../api/configApi.ts'

defineProps<{
  section: 'node' | 'ports' | 'transport' | 'tls'
  builtinsMaterialized?: boolean
  isFieldProtected: (path: string) => boolean
  isFieldDirty: (path: string) => boolean
}>()

const draft = defineModel<ConfigResponse['config']>('draft', { required: true })

const emit = defineEmits<{
  resetField: [path: string]
}>()

const { t } = useConsoleI18n()
const router = useRouter()

const aliasesText = computed({
  get: () => (draft.value.node.aliases ?? []).join(', '),
  set: (v: string) => {
    draft.value.node.aliases = v.split(',').map(s => s.trim()).filter(Boolean)
  },
})
</script>

<template>
  <!-- 1. node -->
  <DkSettingGroup v-if="section === 'node'" icon="globe" :title="t('config.node.sec.node')">
    <DkSettingRow :title="t('config.node.domainLabel')" :description="t('config.node.domainDesc')">
      <div class="nc-field-ctrl">
        <DkField v-model="draft.node.domain" />
        <DkButton v-if="isFieldDirty('node.domain')" variant="text" size="sm" @click="emit('resetField', 'node.domain')">
          {{ t('config.common.resetField') }}
        </DkButton>
      </div>
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.realityDomainLabel')" :description="t('config.node.realityDomainDesc')">
      <div class="nc-field-ctrl">
        <DkField v-model="draft.node.reality_domain" />
        <DkButton v-if="isFieldDirty('node.reality_domain')" variant="text" size="sm" @click="emit('resetField', 'node.reality_domain')">
          {{ t('config.common.resetField') }}
        </DkButton>
      </div>
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.field.aliases')">
      <DkField v-model="aliasesText" placeholder="alt1.example.com, alt2.example.com" />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.ipv4Label')" :description="t('config.node.ipv4Desc')">
      <DkField v-model="draft.node.ipv4" />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.ipv6Label')" :description="t('config.node.ipv6Desc')">
      <DkField v-model="draft.node.ipv6" />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.sharedConsoleLabel')" :description="t('config.node.sharedConsoleDesc')">
      <div class="nc-field-ctrl">
        <DkBadge v-if="isFieldProtected('shared_console')" tone="warning" size="sm">
          {{ t('config.node.protectedBadge') }}
        </DkBadge>
        <DkSwitch
          :model-value="Boolean(draft.shared_console)"
          :aria-label="t('config.node.sharedConsoleLabel')"
          @update:model-value="v => { draft.shared_console = v }"
        />
      </div>
    </DkSettingRow>
  </DkSettingGroup>

  <!-- 2. ports -->
  <DkSettingGroup v-else-if="section === 'ports'" icon="sliders" :title="t('config.node.sec.ports')">
    <DkSettingRow :title="t('config.node.httpPortLabel')" :description="t('config.node.httpPortDesc')">
      <div class="nc-field-ctrl">
        <DkBadge v-if="isFieldProtected('ports.http')" tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
        <DkField :model-value="String(draft.ports.http)" type="number" @update:model-value="v => { draft.ports.http = Number(v) || 80 }" />
      </div>
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.httpsPortLabel')" :description="t('config.node.httpsPortDesc')">
      <div class="nc-field-ctrl">
        <DkBadge v-if="isFieldProtected('ports.https')" tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
        <DkField :model-value="String(draft.ports.https)" type="number" @update:model-value="v => { draft.ports.https = Number(v) || 443 }" />
      </div>
    </DkSettingRow>
    <DkSettingRow v-if="!builtinsMaterialized" :title="t('config.node.realityPortLabel')" :description="t('config.node.realityPortDesc')">
      <div class="nc-field-ctrl">
        <DkBadge v-if="isFieldProtected('ports.reality')" tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
        <DkField :model-value="String(draft.ports.reality)" type="number" @update:model-value="v => { draft.ports.reality = Number(v) || 8443 }" />
      </div>
    </DkSettingRow>
    <DkBanner
      v-else
      tone="info"
      :title="t('config.node.materializedNoticeTitle')"
      :description="t('config.node.materializedNoticeDesc')"
    >
      <template #actions>
        <DkButton variant="tonal" size="sm" icon="cable" @click="router.push('/access/inbounds')">
          {{ t('config.node.openInboundsAction') }}
        </DkButton>
        <DkButton variant="text" size="sm" icon="globe" @click="router.push('/access/hosts')">
          {{ t('config.node.openHostsAction') }}
        </DkButton>
      </template>
    </DkBanner>
  </DkSettingGroup>

  <!-- 3. transport -->
  <DkSettingGroup v-else-if="section === 'transport'" icon="radio" :title="t('config.node.sec.transport')">
    <DkBanner
      v-if="builtinsMaterialized"
      tone="info"
      :title="t('config.node.materializedNoticeTitle')"
      :description="t('config.node.materializedNoticeDesc')"
    >
      <template #actions>
        <DkButton variant="tonal" size="sm" icon="cable" @click="router.push('/access/inbounds')">
          {{ t('config.node.openInboundsAction') }}
        </DkButton>
        <DkButton variant="text" size="sm" icon="globe" @click="router.push('/access/hosts')">
          {{ t('config.node.openHostsAction') }}
        </DkButton>
      </template>
    </DkBanner>
    <template v-else>
      <DkSettingRow :title="t('config.node.field.xhttpPath')"><DkField v-model="draft.transport.xhttp.path" /></DkSettingRow>
      <DkSettingRow :title="t('config.node.field.xhttpMode')"><DkField v-model="draft.transport.xhttp.mode" /></DkSettingRow>
      <DkSettingRow :title="t('config.node.field.wsPath')"><DkField v-model="draft.transport.ws.path" /></DkSettingRow>
      <DkSettingRow :title="t('config.node.field.realityPath')"><DkField v-model="draft.transport.reality.path" /></DkSettingRow>
      <DkSettingRow :title="t('config.node.field.realityMode')"><DkField v-model="draft.transport.reality.mode" /></DkSettingRow>
      <details class="nc-boundary-details">
        <summary class="nc-boundary-details__summary">
          {{ t('config.node.showHostBoundaryPaths') }}
          <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
        </summary>
        <div class="nc-boundary-details__body">
          <DkSettingRow :title="t('config.node.field.xhttpSocket')" :description="t('config.node.immutableBoundaryDesc')">
            <DkField :model-value="draft.transport.xhttp.socket" readonly disabled />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.field.wsSocket')" :description="t('config.node.immutableBoundaryDesc')">
            <DkField :model-value="draft.transport.ws.socket" readonly disabled />
          </DkSettingRow>
        </div>
      </details>
    </template>
  </DkSettingGroup>

  <!-- 4. tls -->
  <DkSettingGroup v-else icon="lock" :title="t('config.node.sec.tls')">
    <DkSettingRow :title="t('config.node.http2Label')" :description="t('config.node.http2Desc')">
      <DkSwitch v-model="draft.tls.http2" :aria-label="t('config.node.http2Label')" />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.http3Label')" :description="t('config.node.http3Desc')">
      <DkSwitch v-model="draft.tls.http3" :aria-label="t('config.node.http3Label')" />
    </DkSettingRow>
    <DkSettingRow :title="t('config.node.field.altSvcMaxAge')">
      <DkField :model-value="String(draft.tls.alt_svc_max_age)" type="number" @update:model-value="v => { draft.tls.alt_svc_max_age = Number(v) || 86400 }" />
    </DkSettingRow>
    <details class="nc-boundary-details">
      <summary class="nc-boundary-details__summary">
        {{ t('config.node.showHostBoundaryPaths') }}
        <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
      </summary>
      <div class="nc-boundary-details__body">
        <DkSettingRow :title="t('config.node.certDirLabel')" :description="t('config.node.immutableBoundaryDesc')">
          <DkField :model-value="draft.tls.domain_cert_dir" readonly disabled />
        </DkSettingRow>
        <DkSettingRow :title="t('config.node.field.ipCertDir')" :description="t('config.node.immutableBoundaryDesc')">
          <DkField :model-value="draft.tls.ip_cert_dir" readonly disabled />
        </DkSettingRow>
      </div>
    </details>
  </DkSettingGroup>
</template>

<style scoped>
.nc-field-ctrl {
  display: flex;
  align-items: center;
  gap: 8px;
}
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
