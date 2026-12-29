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

interface FleetPeerEntry {
  id?: string
  name?: string
  hostname?: string
  address?: string
}

const { t } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'fleet'],
  queryFn: fetchFleet,
})

const payload = computed(() => query.data.value?.data)
const peers = computed<FleetPeerEntry[]>(() =>
  Array.isArray(payload.value?.peers) ? (payload.value.peers as FleetPeerEntry[]) : [],
)
</script>

<template>
  <DkWorkPage :title="t('operations.fleet.title')" :description="t('operations.fleet.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="server" :title="t('operations.fleet.localTitle')">
        <template #badge>
          <DkBadge tone="success" size="sm">Local</DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'id', label: t('operations.fleet.nodeIdLabel'), value: payload?.local.id || 'local' },
            { key: 'version', label: t('operations.fleet.versionLabel'), value: payload?.local.version || '—' },
            { key: 'domain', label: t('operations.fleet.domainLabel'), value: payload?.local.domain || t('operations.common.notConfigured') },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="network" :title="t('operations.fleet.peersTitle')">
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
          :title="t('operations.fleet.emptyTitle')"
          :description="t('operations.fleet.emptyDesc')"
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
