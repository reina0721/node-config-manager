<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBanner,
  DkButton,
  DkField,
  DkMeter,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import type { ConfigResponse } from '../api/configApi.ts'

defineProps<{
  section: 'clients' | 'vless' | 'distribution' | 'auth_portal'
  builtinsMaterialized?: boolean
  weightTotal: number
}>()

const draft = defineModel<ConfigResponse['config']>('draft', { required: true })

const emit = defineEmits<{
  toggleOptional: [block: 'vless' | 'distribution' | 'auth_portal', enable: boolean]
}>()

const { t } = useConsoleI18n()
const router = useRouter()

const fingerprintText = computed({
  get: () =>
    Object.entries(draft.value.clients.fingerprint_weights ?? {})
      .map(([k, w]) => `${k}=${w}`)
      .join(', '),
  set: (v: string) => {
    const next: Record<string, number> = {}
    for (const part of v.split(',')) {
      const [k, rawW] = part.split('=').map(s => s.trim())
      const num = Number(rawW)
      if (k && Number.isFinite(num) && num > 0) next[k] = Math.round(num)
    }
    draft.value.clients.fingerprint_weights = next
  },
})
</script>

<template>
  <!-- 5. clients -->
  <DkSettingGroup v-if="section === 'clients'" icon="git-branch" :title="t('config.node.sec.clients')">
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
      <DkMeter :label="t('config.node.xhttpWeightDesc', { total: weightTotal })" :value="Math.min(100, weightTotal)" :max="100" />
      <DkSettingRow :title="t('config.node.xhttpWeightLabel')">
        <DkField :model-value="String(draft.clients.xhttp_weight)" type="number" @update:model-value="v => { draft.clients.xhttp_weight = Number(v) || 0 }" />
      </DkSettingRow>
      <DkSettingRow :title="t('config.node.wsWeightLabel')">
        <DkField :model-value="String(draft.clients.ws_weight)" type="number" @update:model-value="v => { draft.clients.ws_weight = Number(v) || 0 }" />
      </DkSettingRow>
      <DkSettingRow :title="t('config.node.realityWeightLabel')">
        <DkField :model-value="String(draft.clients.reality_weight)" type="number" @update:model-value="v => { draft.clients.reality_weight = Number(v) || 0 }" />
      </DkSettingRow>
    </template>
    <DkSettingRow :title="t('config.node.field.fingerprints')">
      <DkField v-model="fingerprintText" placeholder="chrome=5, firefox=3, ios=2, qq=1" />
    </DkSettingRow>
  </DkSettingGroup>

  <!-- 6. vless -->
  <DkSettingGroup v-else-if="section === 'vless'" icon="shield-check" :title="t('config.node.sec.vless')">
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
    <DkSettingRow v-else :title="t('config.node.field.vlessEncryption')">
      <DkSwitch
        :model-value="Boolean(draft.vless?.encryption)"
        :aria-label="t('config.node.field.vlessEncryption')"
        @update:model-value="v => emit('toggleOptional', 'vless', v)"
      />
    </DkSettingRow>
  </DkSettingGroup>

  <!-- 7. distribution -->
  <DkSettingGroup v-else-if="section === 'distribution'" icon="download" :title="t('config.node.sec.distribution')">
    <DkSettingRow :title="t('config.node.field.distributionEnabled')">
      <DkSwitch
        :model-value="Boolean(draft.distribution?.enabled)"
        :aria-label="t('config.node.field.distributionEnabled')"
        @update:model-value="v => emit('toggleOptional', 'distribution', v)"
      />
    </DkSettingRow>
  </DkSettingGroup>

  <!-- 8. auth_portal -->
  <DkSettingGroup v-else icon="key" :title="t('config.node.sec.auth_portal')">
    <DkSettingRow :title="t('config.node.enableModule')">
      <DkSwitch
        :model-value="Boolean(draft.auth_portal)"
        :aria-label="t('config.node.enableModule')"
        @update:model-value="v => emit('toggleOptional', 'auth_portal', v)"
      />
    </DkSettingRow>
    <template v-if="draft.auth_portal">
      <DkSettingRow :title="t('config.node.field.authPortalRoot')"><DkField v-model="draft.auth_portal.root_domain" /></DkSettingRow>
      <DkSettingRow :title="t('config.node.field.authPortalPrefix')"><DkField v-model="draft.auth_portal.prefix" /></DkSettingRow>
    </template>
  </DkSettingGroup>
</template>
