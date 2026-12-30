<script setup lang="ts">
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkGrid,
  DkKeyValue,
  DkMeter,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { fetchAccessConfig } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const router = useRouter()

const query = useScopedQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchAccessConfig,
})

const cfg = computed(() => query.data.value?.config)
const inbounds = computed(() => {
  const c = cfg.value
  if (!c) return []
  return [
    {
      id: 'xhttp',
      name: 'VLESS + XHTTP (UDS)',
      port: c.ports.https,
      host: c.node.domain,
      path: c.transport.xhttp.path,
      weight: c.clients.xhttp_weight,
      tls: 'TLS 1.3 + H2/H3',
    },
    {
      id: 'ws',
      name: 'VLESS + WebSocket (UDS)',
      port: c.ports.https,
      host: c.node.domain,
      path: c.transport.ws.path,
      weight: c.clients.ws_weight,
      tls: 'TLS 1.3 + H2',
    },
    {
      id: 'reality',
      name: 'VLESS + REALITY',
      port: c.ports.reality,
      host: c.node.reality_domain,
      path: c.transport.reality.path,
      weight: c.clients.reality_weight,
      tls: 'XTLS REALITY (X25519)',
    },
  ]
})
</script>

<template>
  <DkWorkPage :title="t('access.inbounds.title')" :description="t('access.inbounds.description')">
    <template #actions>
      <DkButton variant="filled" icon="sliders" @click="router.push('/config/node?section=transport')">
        {{ t('access.inbounds.editAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkGrid :cols="3" gap="md">
        <DkSettingGroup
          v-for="item in inbounds"
          :key="item.id"
          icon="radio"
          :title="item.name"
          :description="item.tls"
        >
          <template #badge>
            <DkBadge tone="success" size="sm">:{{ item.port }}</DkBadge>
          </template>
          <DkKeyValue
            :items="[
              { key: 'host', label: t('access.inbounds.hostLabel'), value: item.host },
              { key: 'path', label: t('access.inbounds.pathLabel'), value: item.path },
              { key: 'weight', label: t('access.inbounds.weightLabel'), value: `${item.weight}%` },
            ]"
          />
          <DkMeter :label="t('access.inbounds.trafficShareLabel', { weight: item.weight })" :value="item.weight" :value-text="`${item.weight}%`" :max="100" />
        </DkSettingGroup>
      </DkGrid>

      <DkSettingGroup
        v-if="cfg"
        icon="shield-check"
        :title="t('access.inbounds.securityTitle')"
        :description="t('access.inbounds.securityDesc')"
      >
        <DkTonalRow
          :label="t('access.inbounds.vlessEncryptionLabel')"
          :description="cfg.vless?.encryption ? t('access.inbounds.vlessEncryptedDesc') : t('access.inbounds.vlessCompatDesc')"
        >
          <DkBadge :tone="cfg.vless?.encryption ? 'info' : 'success'" size="sm">
            {{ cfg.vless?.encryption ? t('access.inbounds.vlessEncryptedBadge') : t('access.inbounds.vlessCompatBadge') }}
          </DkBadge>
        </DkTonalRow>
        <DkTonalRow
          :label="t('access.inbounds.fingerprintLabel')"
          :description="Object.keys(cfg.clients.fingerprint_weights ?? {}).join(', ') || 'chrome'"
        >
          <DkBadge tone="info" size="sm">{{ t('access.inbounds.pqSafeBadge') }}</DkBadge>
        </DkTonalRow>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
