<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useFleetContext } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkCopyable,
  DkDialog,
  DkEmptyState,
  DkField,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { createFleetGrant, fetchFleet, registerFleetPeer, removeFleetItem } from '../../api/operationsApi.ts'

interface FleetPeerEntry {
  id?: string
  name?: string
  hostname?: string
  address?: string
}

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const fleetCtx = useFleetContext()

const query = useQuery({
  queryKey: ['nodectl', 'fleet'],
  queryFn: fetchFleet,
})

const payload = computed(() => query.data.value?.data)
const peers = computed<FleetPeerEntry[]>(() =>
  Array.isArray(payload.value?.peers) ? (payload.value.peers as FleetPeerEntry[]) : [],
)

watch(
  peers,
  (list) => {
    fleetCtx.registerPeers(
      list
        .filter((p): p is FleetPeerEntry & { id: string } => Boolean(p.id))
        .map(p => ({
          id: p.id,
          label: p.name || p.hostname || p.id,
          hostname: p.hostname,
        })),
    )
  },
  { immediate: true },
)

const grantDialogOpen = ref(false)
const grantName = ref('')
const grantScope = ref('read')
const grantBusy = ref(false)
const createdGrantToken = ref('')

const pairDialogOpen = ref(false)
const pairName = ref('')
const pairHostname = ref('')
const pairAddress = ref('')
const pairPort = ref('443')
const pairToken = ref('')
const pairBusy = ref(false)

const removeTarget = ref<FleetPeerEntry | null>(null)
const removeBusy = ref(false)

async function onCreateGrant() {
  if (!grantName.value.trim()) return
  grantBusy.value = true
  try {
    const res = await createFleetGrant({ name: grantName.value.trim(), scope: grantScope.value.trim() || 'read' })
    const data = res.data as Record<string, unknown> | undefined
    createdGrantToken.value = typeof data?.token === 'string' ? data.token : JSON.stringify(res.data)
    toast.success(t('operations.fleet.grantCreatedToast'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'fleet'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    grantBusy.value = false
  }
}

async function onPairPeer() {
  if (!pairName.value.trim() || !pairHostname.value.trim() || !pairToken.value.trim()) return
  pairBusy.value = true
  try {
    await registerFleetPeer({
      name: pairName.value.trim(),
      hostname: pairHostname.value.trim(),
      address: pairAddress.value.trim() || pairHostname.value.trim(),
      port: Number(pairPort.value) || 443,
      token: pairToken.value.trim(),
    })
    pairDialogOpen.value = false
    pairName.value = ''
    pairHostname.value = ''
    pairAddress.value = ''
    pairToken.value = ''
    toast.success(t('operations.fleet.peerPairedToast'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'fleet'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    pairBusy.value = false
  }
}

async function onConfirmRemove() {
  if (!removeTarget.value?.id) return
  removeBusy.value = true
  try {
    await removeFleetItem({ id: removeTarget.value.id, grant: false })
    removeTarget.value = null
    toast.success(t('operations.fleet.peerRemovedToast'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'fleet'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    removeBusy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('operations.fleet.title')" :description="t('operations.fleet.description')">
    <template #actions>
      <DkButton variant="tonal" icon="key" @click="createdGrantToken = ''; grantDialogOpen = true">
        {{ t('operations.fleet.createGrantAction') }}
      </DkButton>
      <DkButton variant="filled" icon="plus" @click="pairDialogOpen = true">
        {{ t('operations.fleet.pairPeerAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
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
            <div class="nc-row-actions">
              <DkBadge tone="info" size="sm">Paired</DkBadge>
              <DkButton
                v-if="peer.id"
                variant="text"
                size="sm"
                icon="trash-2"
                @click="removeTarget = peer"
              >
                {{ t('operations.fleet.removeAction') }}
              </DkButton>
            </div>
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

    <DkDialog
      :open="grantDialogOpen"
      :title="t('operations.fleet.grantDialogTitle')"
      @update:open="v => { grantDialogOpen = v }"
    >
      <div class="nc-dialog-form">
        <DkSettingRow :title="t('operations.fleet.grantNameLabel')">
          <DkField v-model="grantName" placeholder="controller-peer" />
        </DkSettingRow>
        <DkSettingRow :title="t('operations.fleet.grantScopeLabel')">
          <DkField v-model="grantScope" placeholder="read / write" />
        </DkSettingRow>
        <div v-if="createdGrantToken" class="nc-token-box">
          <span class="nc-token-label">{{ t('operations.fleet.grantTokenLabel') }}</span>
          <DkCopyable :value="createdGrantToken" mono />
        </div>
        <div class="nc-dialog-actions">
          <DkButton variant="text" @click="grantDialogOpen = false">{{ t('operations.common.cancel') }}</DkButton>
          <DkButton variant="filled" :loading="grantBusy" @click="onCreateGrant">
            {{ t('operations.fleet.createGrantAction') }}
          </DkButton>
        </div>
      </div>
    </DkDialog>

    <DkDialog
      :open="pairDialogOpen"
      :title="t('operations.fleet.pairDialogTitle')"
      @update:open="v => { pairDialogOpen = v }"
    >
      <div class="nc-dialog-form">
        <DkSettingRow :title="t('operations.fleet.pairNameLabel')">
          <DkField v-model="pairName" placeholder="sg-edge-01" />
        </DkSettingRow>
        <DkSettingRow :title="t('operations.fleet.pairHostnameLabel')">
          <DkField v-model="pairHostname" placeholder="node.example.com" />
        </DkSettingRow>
        <DkSettingRow :title="t('operations.fleet.pairAddressLabel')">
          <DkField v-model="pairAddress" placeholder="203.0.113.10" />
        </DkSettingRow>
        <DkSettingRow :title="t('operations.fleet.pairPortLabel')">
          <DkField v-model="pairPort" type="number" />
        </DkSettingRow>
        <DkSettingRow :title="t('operations.fleet.pairTokenLabel')">
          <DkField v-model="pairToken" type="password" />
        </DkSettingRow>
        <div class="nc-dialog-actions">
          <DkButton variant="text" @click="pairDialogOpen = false">{{ t('operations.common.cancel') }}</DkButton>
          <DkButton variant="filled" :loading="pairBusy" @click="onPairPeer">
            {{ t('operations.fleet.pairPeerAction') }}
          </DkButton>
        </div>
      </div>
    </DkDialog>

    <DkConfirmDangerDialog
      :open="Boolean(removeTarget)"
      :title="t('operations.fleet.removeDialogTitle')"
      :description="t('operations.fleet.removeDialogDesc', { name: removeTarget?.name || removeTarget?.hostname || '' })"
      :confirm-text="removeTarget?.name || 'remove'"
      :loading="removeBusy"
      @update:open="v => { if (!v) removeTarget = null }"
      @confirm="onConfirmRemove"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-row-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-dialog-form {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.nc-token-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.nc-token-label {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-dialog-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 8px;
}
</style>
