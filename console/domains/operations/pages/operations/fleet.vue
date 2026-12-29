<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkEmptyState,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { fetchFleet } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'fleet'],
  queryFn: fetchFleet,
})

const payload = computed(() => (query.data.value?.data ?? {}) as {
  local?: { id?: string; version?: string; domain?: string | null }
  peers?: Array<{ id?: string; name?: string; hostname?: string; address?: string }>
})
const peers = computed(() => (Array.isArray(payload.value.peers) ? payload.value.peers : []))
</script>

<template>
  <DkWorkPage :title="t('operations.fleet.title')" :description="t('operations.fleet.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="server" title="本机控制节点">
        <template #badge>
          <DkBadge tone="success" size="sm">Local</DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'id', label: '节点标识', value: payload.local?.id || 'local' },
            { key: 'version', label: '引擎版本', value: payload.local?.version || '—' },
            { key: 'domain', label: '绑定域名', value: payload.local?.domain || '未配置' },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="network" title="已配对远程节点">
        <div v-if="peers.length" class="nc-list">
          <DkTonalRow
            v-for="(peer, idx) in peers"
            :key="peer.id || idx"
            :label="peer.name || peer.hostname || `peer-${idx + 1}`"
            :description="peer.address || peer.hostname || '—'"
          >
            <DkBadge tone="info" size="sm">Paired</DkBadge>
          </DkTonalRow>
        </div>
        <DkEmptyState
          v-else
          icon="network"
          title="当前为单节点模式"
          description="尚未配对其他远程 nodectl 节点；配对后可在顶栏一键切换管理多台服务器。"
        />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
</style>
