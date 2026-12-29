<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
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

const query = useQuery({
  queryKey: ['nodectl', 'network'],
  queryFn: fetchNetwork,
})

const payload = computed(() => (query.data.value?.data ?? {}) as {
  ipv4?: string
  ipv6?: string
  ports?: { http?: number; https?: number; reality?: number }
  warp_enabled?: boolean
  cn_warp_enabled?: boolean
})
</script>

<template>
  <DkWorkPage :title="t('traffic.egress.title')" :description="t('traffic.egress.description')">
    <template #actions>
      <DkButton variant="filled" icon="sliders" @click="router.push('/config/node')">
        前往节点配置调整
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="network" title="宿主机地址与监听端口">
        <DkKeyValue
          :items="[
            { key: 'ipv4', label: '公网 IPv4', value: payload.ipv4 || '—' },
            { key: 'ipv6', label: '公网 IPv6', value: payload.ipv6 || '未启用' },
            { key: 'http', label: 'HTTP 端口', value: String(payload.ports?.http ?? 80) },
            { key: 'https', label: 'HTTPS 端口', value: String(payload.ports?.https ?? 443) },
            { key: 'reality', label: 'REALITY 端口', value: String(payload.ports?.reality ?? 8443) },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="shield" title="出站隧道与策略分流" description="所有 WARP 隧道严格隔离，绝不接管宿主机默认路由">
        <DkTonalRow label="Cloudflare WARP 独立出口" description="用于解锁 AI / 流媒体等特定出站流量">
          <DkBadge :tone="payload.warp_enabled ? 'success' : 'neutral'" size="sm">
            {{ payload.warp_enabled ? '已启用' : '未启用' }}
          </DkBadge>
        </DkTonalRow>
        <DkTonalRow label="CN WARP 回流策略" description="独立 usque 隧道，按国内分流规则按需出口">
          <DkBadge :tone="payload.cn_warp_enabled ? 'success' : 'neutral'" size="sm">
            {{ payload.cn_warp_enabled ? '已启用' : '未启用' }}
          </DkBadge>
        </DkTonalRow>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
