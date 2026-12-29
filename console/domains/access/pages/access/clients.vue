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

interface ProxyAccessStateView {
  users?: Array<{ name?: string; id?: string }>
  sessions?: Array<{ id?: string }>
}

const { t } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: fetchProxyAccess,
})

const payload = computed(() => query.data.value?.data)
const accessState = computed(() => (payload.value?.state ?? {}) as ProxyAccessStateView)
const users = computed(() => (Array.isArray(accessState.value.users) ? accessState.value.users : []))
const sessions = computed(() => (Array.isArray(accessState.value.sessions) ? accessState.value.sessions : []))
</script>

<template>
  <DkWorkPage :title="t('access.clients.title')" :description="t('access.clients.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup
        icon="users"
        :title="t('access.clients.gatewayTitle')"
        :description="t('access.clients.gatewayDesc')"
      >
        <template #badge>
          <DkBadge :tone="payload?.enabled ? 'success' : 'neutral'" size="sm">
            {{ payload?.enabled ? t('access.common.enabled') : t('access.common.disabled') }}
          </DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'enabled', label: t('access.clients.gatewayStatus'), value: payload?.enabled ? t('access.clients.gatewayRunning') : t('access.clients.gatewayStopped') },
            { key: 'ttl', label: t('access.clients.ttlLabel'), value: `${payload?.ttl_seconds ?? 86400}s` },
            { key: 'users', label: t('access.clients.usersCountLabel'), value: String(users.length) },
            { key: 'sessions', label: t('access.clients.sessionsCountLabel'), value: String(sessions.length) },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="user-check" :title="t('access.clients.usersListTitle')">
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
          :title="t('access.clients.emptyTitle')"
          :description="t('access.clients.emptyDesc')"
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
