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
import { fetchProxyAccess } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: fetchProxyAccess,
})

const payload = computed(() => (query.data.value?.data ?? {}) as {
  enabled?: boolean
  ttl_seconds?: number
  state?: { users?: Array<{ name?: string; id?: string }>; sessions?: Array<{ id?: string }> }
})
const users = computed(() => payload.value.state?.users ?? [])
const sessions = computed(() => payload.value.state?.sessions ?? [])
</script>

<template>
  <DkWorkPage :title="t('access.clients.title')" :description="t('access.clients.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="users" title="浏览器自助领取与接入状态" description="管理通过浏览器验证后领取设备凭证的代理访问通道">
        <template #badge>
          <DkBadge :tone="payload.enabled ? 'success' : 'neutral'" size="sm">
            {{ payload.enabled ? '已启用' : '未启用' }}
          </DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'enabled', label: '接入网关状态', value: payload.enabled ? '运行中' : '未开启' },
            { key: 'ttl', label: '单次授权有效期', value: `${payload.ttl_seconds ?? 86400}s` },
            { key: 'users', label: '已登记用户数', value: String(users.length) },
            { key: 'sessions', label: '活跃设备会话', value: String(sessions.length) },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="user-check" title="已登记用户清单">
        <div v-if="users.length" class="nc-list">
          <DkTonalRow
            v-for="(u, idx) in users"
            :key="u.id || idx"
            :label="u.name || u.id || `user-${idx + 1}`"
            :description="u.id || '—'"
          >
            <DkBadge tone="info" size="sm">active</DkBadge>
          </DkTonalRow>
        </div>
        <DkEmptyState
          v-else
          icon="users"
          title="尚未登记浏览器接入用户"
          description="当前节点未启用浏览器认证领取，可直接在「客户端导出」页面获取标准 Clash / Xray 订阅配置。"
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
