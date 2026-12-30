<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useFleetContext, useScopedQuery } from '~/platform/data'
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
  DkSegmentedControl,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, reactive, ref, watch } from 'vue'
import {
  createFleetGrant,
  fetchFleet,
  probeFleetPeer,
  registerFleetPeer,
  removeFleetItem,
  type FleetGrantSummary,
  type FleetPeerSummary,
  type FleetProbeResponse,
} from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const fleetCtx = useFleetContext()

const query = useScopedQuery({
  queryKey: ['nodectl', 'fleet'],
  queryFn: fetchFleet,
  localOnly: true,
})

const payload = computed(() => query.data.value?.data)
const peers = computed<FleetPeerSummary[]>(() => payload.value?.peers ?? [])
const grants = computed<FleetGrantSummary[]>(() => payload.value?.grants ?? [])

watch(
  peers,
  (list) => {
    fleetCtx.registerPeers(
      list.map(p => ({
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
const grantScope = ref<'read' | 'manage'>('read')
const grantBusy = ref(false)
const createdGrantToken = ref('')

const scopeOptions = computed(() => [
  { value: 'read', label: t('operations.fleet.scopeRead') },
  { value: 'manage', label: t('operations.fleet.scopeManage') },
])

const pairDialogOpen = ref(false)
const pairName = ref('')
const pairHostname = ref('')
const pairAddress = ref('')
const pairPort = ref('443')
const pairToken = ref('')
const pairBusy = ref(false)

const removeTarget = ref<{ id: string; label: string; isGrant: boolean } | null>(null)
const removeBusy = ref(false)

const probeBusy = reactive<Record<string, boolean>>({})
const probeResults = reactive<Record<string, FleetProbeResponse['data']>>({})

async function onCreateGrant() {
  if (!grantName.value.trim()) return
  grantBusy.value = true
  try {
    const res = await createFleetGrant({ name: grantName.value.trim(), scope: grantScope.value })
    createdGrantToken.value = res.data.token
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

async function onProbePeer(peer: FleetPeerSummary) {
  probeBusy[peer.id] = true
  try {
    const res = await probeFleetPeer(peer.id)
    probeResults[peer.id] = res.data
    if (res.data.reachable) {
      toast.success(
        t('operations.fleet.probeOk', {
          version: res.data.remote_version || '—',
          latency: String(res.data.latency_ms),
        }),
      )
    } else {
      toast.warning(
        t('operations.fleet.probeFail', {
          status: String(res.data.status || 0),
          code: res.data.error_code || 'unreachable',
        }),
      )
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    probeBusy[peer.id] = false
  }
}

async function onConfirmRemove() {
  if (!removeTarget.value) return
  removeBusy.value = true
  try {
    await removeFleetItem({ id: removeTarget.value.id, grant: removeTarget.value.isGrant })
    const wasGrant = removeTarget.value.isGrant
    if (!wasGrant && fleetCtx.currentPeer.value === removeTarget.value.id) {
      fleetCtx.setActivePeer('local')
    }
    removeTarget.value = null
    toast.success(wasGrant ? t('operations.fleet.grantRevokedToast') : t('operations.fleet.peerRemovedToast'))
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
          <DkBadge tone="success" size="sm">{{ t('operations.fleet.localBadge') }}</DkBadge>
        </template>
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'id', label: t('operations.fleet.nodeIdLabel'), value: payload?.local.id || 'local', mono: true },
            { key: 'version', label: t('operations.fleet.versionLabel'), value: payload?.local.version || '—', mono: true },
            { key: 'domain', label: t('operations.fleet.domainLabel'), value: payload?.local.domain || t('operations.common.notConfigured'), mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="network" :title="t('operations.fleet.peersTitle')">
        <div v-if="peers.length" class="nc-list">
          <DkTonalRow
            v-for="peer in peers"
            :key="peer.id"
            :label="peer.name || peer.hostname"
            :description="`${peer.hostname} · ${peer.address}:${peer.port}`"
          >
            <div class="nc-row-actions">
              <DkBadge
                v-if="probeResults[peer.id]"
                :tone="probeResults[peer.id]?.reachable ? 'success' : 'danger'"
                size="sm"
              >
                {{
                  probeResults[peer.id]?.reachable
                    ? `${probeResults[peer.id]?.remote_version || 'OK'} · ${probeResults[peer.id]?.latency_ms}ms`
                    : `${probeResults[peer.id]?.error_code || 'ERR'} (${probeResults[peer.id]?.status})`
                }}
              </DkBadge>
              <DkBadge
                :tone="fleetCtx.currentPeer.value === peer.id ? 'success' : 'info'"
                size="sm"
              >
                {{ fleetCtx.currentPeer.value === peer.id ? t('operations.fleet.activeNodeBadge') : t('operations.fleet.pairedBadge') }}
              </DkBadge>
              <DkButton
                variant="tonal"
                size="sm"
                icon="activity"
                :loading="Boolean(probeBusy[peer.id])"
                @click="onProbePeer(peer)"
              >
                {{ t('operations.fleet.probeAction') }}
              </DkButton>
              <DkButton
                v-if="fleetCtx.currentPeer.value !== peer.id"
                variant="tonal"
                size="sm"
                icon="arrow-right-left"
                @click="fleetCtx.setActivePeer(peer.id)"
              >
                {{ t('operations.fleet.switchNodeAction') }}
              </DkButton>
              <DkButton
                variant="text"
                size="sm"
                icon="trash-2"
                @click="removeTarget = { id: peer.id, label: peer.name || peer.hostname, isGrant: false }"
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

      <DkSettingGroup
        icon="key"
        :title="t('operations.fleet.grantsTitle')"
        :description="t('operations.fleet.grantsDesc')"
      >
        <div v-if="grants.length" class="nc-list">
          <DkTonalRow
            v-for="grant in grants"
            :key="grant.id"
            :label="grant.name"
            :description="grant.id"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="grant.scope === 'manage' ? 'warning' : 'info'" size="sm">
                {{ grant.scope === 'manage' ? t('operations.fleet.scopeManage') : t('operations.fleet.scopeRead') }}
              </DkBadge>
              <DkButton
                variant="text"
                size="sm"
                icon="trash-2"
                @click="removeTarget = { id: grant.id, label: grant.name, isGrant: true }"
              >
                {{ t('operations.fleet.revokeGrantAction') }}
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
        <DkEmptyState
          v-else
          icon="key"
          :title="t('operations.fleet.grantsEmptyTitle')"
          :description="t('operations.fleet.grantsEmptyDesc')"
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
          <DkSegmentedControl
            :model-value="grantScope"
            :options="scopeOptions"
            @update:model-value="v => { grantScope = v as 'read' | 'manage' }"
          />
        </DkSettingRow>
        <div v-if="createdGrantToken" class="nc-token-box">
          <span class="nc-token-label">{{ t('operations.fleet.grantTokenLabel') }}</span>
          <DkCopyable :value="createdGrantToken" mono />
        </div>
      </div>
      <template #footer>
        <DkButton variant="text" @click="grantDialogOpen = false">{{ t('operations.common.cancel') }}</DkButton>
        <DkButton variant="filled" :loading="grantBusy" @click="onCreateGrant">
          {{ t('operations.fleet.createGrantAction') }}
        </DkButton>
      </template>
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
      </div>
      <template #footer>
        <DkButton variant="text" @click="pairDialogOpen = false">{{ t('operations.common.cancel') }}</DkButton>
        <DkButton variant="filled" :loading="pairBusy" @click="onPairPeer">
          {{ t('operations.fleet.pairPeerAction') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkConfirmDangerDialog
      :open="Boolean(removeTarget)"
      :title="removeTarget?.isGrant ? t('operations.fleet.revokeGrantDialogTitle') : t('operations.fleet.removeDialogTitle')"
      :description="
        removeTarget?.isGrant
          ? t('operations.fleet.revokeGrantDialogDesc', { name: removeTarget?.label || '' })
          : t('operations.fleet.removeDialogDesc', { name: removeTarget?.label || '' })
      "
      :confirm-keyword="removeTarget?.label || 'remove'"
      :require-reason="false"
      :confirm-label="removeTarget?.isGrant ? t('operations.fleet.revokeGrantAction') : t('operations.fleet.removeAction')"
      :cancel-label="t('operations.common.cancel')"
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
  flex-wrap: wrap;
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
</style>
