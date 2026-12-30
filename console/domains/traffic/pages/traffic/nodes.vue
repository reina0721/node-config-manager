<script setup lang="ts">
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkKeyValue,
  DkMeter,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { fetchNodes } from '../../api/trafficApi.ts'

const { t } = useConsoleI18n()
const router = useRouter()

const query = useScopedQuery({
  queryKey: ['nodectl', 'nodes'],
  queryFn: fetchNodes,
})

const payload = computed(() => query.data.value?.data)
</script>

<template>
  <DkWorkPage :title="t('traffic.nodes.title')" :description="t('traffic.nodes.description')">
    <template #actions>
      <DkButton variant="filled" icon="download" @click="router.push('/access/clients-export')">
        {{ t('traffic.nodes.exportAction') }}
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
      <DkSettingGroup
        icon="globe"
        :title="t('traffic.nodes.topologyTitle')"
        :description="t('traffic.nodes.topologyDesc')"
      >
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'domain', label: t('traffic.nodes.primaryDomain'), value: payload?.domain || '—', mono: true },
            { key: 'reality', label: t('traffic.nodes.realityDomain'), value: payload?.reality_domain || '—', mono: true },
            { key: 'ipv4', label: t('traffic.nodes.publicIpv4'), value: payload?.ipv4 || '—', mono: true },
            { key: 'ipv6', label: t('traffic.nodes.publicIpv6'), value: payload?.ipv6 || t('traffic.common.notConfigured'), mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="git-branch"
        :title="t('traffic.nodes.weightsTitle')"
        :description="t('traffic.nodes.weightsDesc')"
      >
        <div class="nc-stack">
          <div v-for="ib in payload?.inbounds ?? []" :key="ib.tag" class="nc-inbound-item">
            <DkTonalRow
              :label="ib.tag.toUpperCase()"
              :description="t('traffic.nodes.portLabel', { protocol: ib.protocol.toUpperCase(), port: ib.port })"
            >
              <DkBadge tone="primary" size="sm">{{ ib.weight }}%</DkBadge>
            </DkTonalRow>
            <DkMeter :label="ib.tag" :value="ib.weight" :value-text="`${ib.weight}%`" :max="100" />
          </div>
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-stack {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-inbound-item {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
</style>
