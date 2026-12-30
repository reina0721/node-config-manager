<script setup lang="ts">
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { fetchNetwork } from '../../api/trafficApi.ts'

const { t } = useConsoleI18n()
const router = useRouter()

const query = useScopedQuery({
  queryKey: ['nodectl', 'network'],
  queryFn: fetchNetwork,
})

const payload = computed(() => query.data.value?.data)
</script>

<template>
  <DkWorkPage :title="t('traffic.egress.title')" :description="t('traffic.egress.description')">
    <template #actions>
      <DkButton variant="filled" icon="sliders" @click="router.push('/config/node?section=warp')">
        {{ t('traffic.egress.configureAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('traffic.common.refresh') }}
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
      <DkSettingGroup icon="network" :title="t('traffic.egress.hostTitle')">
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'ipv4', label: t('traffic.egress.publicIpv4'), value: payload?.ipv4 || '—', mono: true },
            { key: 'ipv6', label: t('traffic.egress.publicIpv6'), value: payload?.ipv6 || t('traffic.common.disabled'), mono: true },
            { key: 'http', label: t('traffic.egress.httpPort'), value: String(payload?.ports?.http ?? 80), mono: true },
            { key: 'https', label: t('traffic.egress.httpsPort'), value: String(payload?.ports?.https ?? 443), mono: true },
            { key: 'reality', label: t('traffic.egress.realityPort'), value: String(payload?.ports?.reality ?? 8443), mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="shield"
        :title="t('traffic.egress.tunnelTitle')"
        :description="t('traffic.egress.tunnelDesc')"
      >
        <DkTonalRow :label="t('traffic.egress.warpLabel')" :description="t('traffic.egress.warpDesc')">
          <DkBadge :tone="payload?.warp_enabled ? 'success' : 'neutral'" size="sm">
            {{ payload?.warp_enabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
          </DkBadge>
        </DkTonalRow>
        <DkTonalRow :label="t('traffic.egress.cnWarpLabel')" :description="t('traffic.egress.cnWarpDesc')">
          <DkBadge :tone="payload?.cn_warp_enabled ? 'success' : 'neutral'" size="sm">
            {{ payload?.cn_warp_enabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
          </DkBadge>
        </DkTonalRow>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
