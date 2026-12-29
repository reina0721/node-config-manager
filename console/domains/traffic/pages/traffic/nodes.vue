<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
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

const query = useQuery({
  queryKey: ['nodectl', 'nodes'],
  queryFn: fetchNodes,
})

const payload = computed(() => (query.data.value?.data ?? {}) as {
  domain?: string
  reality_domain?: string
  ipv4?: string
  ipv6?: string
  inbounds?: Array<{ tag: string; protocol: string; port: number; weight: number }>
  export_formats?: string[]
})
</script>

<template>
  <DkWorkPage :title="t('traffic.nodes.title')" :description="t('traffic.nodes.description')">
    <template #actions>
      <DkButton variant="filled" icon="download" @click="router.push('/access/clients-export')">
        导出订阅
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="globe" title="节点网络拓扑" description="当前节点对外暴露的主入口与 REALITY 域名信息">
        <DkKeyValue
          :items="[
            { key: 'domain', label: '主域名', value: payload.domain || '—' },
            { key: 'reality', label: 'REALITY 域名', value: payload.reality_domain || '—' },
            { key: 'ipv4', label: '公网 IPv4', value: payload.ipv4 || '—' },
            { key: 'ipv6', label: '公网 IPv6', value: payload.ipv6 || '未配置' },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="git-branch" title="入口分流权重" description="Clash / Mihomo 加权负载均衡组按此比例分发流量">
        <div class="nc-stack">
          <div v-for="ib in payload.inbounds ?? []" :key="ib.tag" class="nc-inbound-item">
            <DkTonalRow :label="ib.tag.toUpperCase()" :description="`${ib.protocol.toUpperCase()} · 端口 ${ib.port}`">
              <DkBadge tone="primary" size="sm">{{ ib.weight }}%</DkBadge>
            </DkTonalRow>
            <DkMeter :label="ib.tag" :value="ib.weight" :max="100" />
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
