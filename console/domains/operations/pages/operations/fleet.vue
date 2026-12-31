<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useFleetContext, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCheckbox,
  DkCodeBlock,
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
  commitCatalogue,
  createFleetGrant,
  fetchFleet,
  fetchPeerCatalogueOverview,
  probeFleetPeer,
  registerFleetPeer,
  removeFleetItem,
  type CatalogueCommitResponse,
  type CatalogueEdit,
  type CatalogueOverviewResponse,
  type FleetGrantSummary,
  type FleetPeerSummary,
  type FleetProbeResponse,
} from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const fleetCtx = useFleetContext()
const jobTracker = useJobTracker()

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

// Cross-node catalogue copy preview state
interface CopyableResourceItem {
  key: string
  kind: 'inbound' | 'host' | 'group' | 'upstream' | 'rule'
  id: string
  label: string
}

const copyPeer = ref<FleetPeerSummary | null>(null)
const copyLoadingResources = ref(false)
const copySourceOverview = ref<CatalogueOverviewResponse | null>(null)
const copyTargetBase = ref('')
const copyResources = ref<CopyableResourceItem[]>([])
const copySelectedKeys = ref<Record<string, boolean>>({})
const copyPreviewBusy = ref(false)
const copyApplyBusy = ref(false)
const copyPreviewResult = ref<CatalogueCommitResponse | null>(null)

const selectedCopyItems = computed<CopyableResourceItem[]>(() =>
  copyResources.value.filter(item => Boolean(copySelectedKeys.value[item.key])),
)

function buildCopyEdits(): CatalogueEdit[] {
  const cat = copySourceOverview.value?.catalogue
  if (!cat) return []

  const inboundIds = new Set<string>()
  const hostIds = new Set<string>()
  const groupIds = new Set<string>()
  const upstreamIds = new Set<string>()
  const ruleIds = new Set<string>()

  for (const item of selectedCopyItems.value) {
    if (item.kind === 'inbound') inboundIds.add(item.id)
    else if (item.kind === 'host') hostIds.add(item.id)
    else if (item.kind === 'group') groupIds.add(item.id)
    else if (item.kind === 'upstream') upstreamIds.add(item.id)
    else if (item.kind === 'rule') ruleIds.add(item.id)
  }

  // Dependency closure: group -> hosts & inbounds
  for (const gid of groupIds) {
    const group = cat.groups?.[gid]
    if (!group) continue
    for (const hid of group.hosts ?? []) {
      if (cat.hosts?.[hid]) hostIds.add(hid)
    }
    for (const iid of group.inbounds ?? []) {
      if (cat.inbounds?.[iid]) inboundIds.add(iid)
    }
  }

  // Dependency closure: host -> inbound
  for (const hid of hostIds) {
    const host = cat.hosts?.[hid]
    if (host?.inbound && cat.inbounds?.[host.inbound]) {
      inboundIds.add(host.inbound)
    }
  }

  // Dependency closure: rule -> inbounds & target upstream
  for (const rid of ruleIds) {
    const rule = cat.rules?.[rid]
    for (const iid of rule?.inbounds ?? []) {
      if (cat.inbounds?.[iid]) inboundIds.add(iid)
    }
    if (rule?.outbound && cat.upstreams) {
      for (const uid of Object.keys(cat.upstreams)) {
        if (
          rule.outbound === `upstream-${uid.replace(/-/g, '')}` ||
          rule.outbound === `upstream-${uid}` ||
          rule.outbound === uid
        ) {
          upstreamIds.add(uid)
        }
      }
    }
  }

  // Dependency closure: upstream -> via / pool members
  const upstreamQueue = [...upstreamIds]
  while (upstreamQueue.length > 0) {
    const uid = upstreamQueue.pop()!
    const up = cat.upstreams?.[uid]
    if (!up) continue
    if (up.via && cat.upstreams?.[up.via] && !upstreamIds.has(up.via)) {
      upstreamIds.add(up.via)
      upstreamQueue.push(up.via)
    }
    for (const memberId of up.members ?? []) {
      if (cat.upstreams?.[memberId] && !upstreamIds.has(memberId)) {
        upstreamIds.add(memberId)
        upstreamQueue.push(memberId)
      }
    }
  }

  const edits: CatalogueEdit[] = []
  for (const id of inboundIds) {
    const value = cat.inbounds?.[id]
    if (value) edits.push({ kind: 'inbound', id, value, secrets: null })
  }
  for (const id of hostIds) {
    const value = cat.hosts?.[id]
    if (value) edits.push({ kind: 'host', id, value })
  }
  for (const id of groupIds) {
    const value = cat.groups?.[id]
    if (value) edits.push({ kind: 'group', id, value })
  }
  for (const id of upstreamIds) {
    const value = cat.upstreams?.[id]
    if (value) edits.push({ kind: 'upstream', id, value, credential: null, clear_credential: null })
  }
  for (const id of ruleIds) {
    const value = cat.rules?.[id]
    if (value) edits.push({ kind: 'rule', id, value })
  }
  return edits
}

let copyLoadSeq = 0

async function openCopyFromPeer(peer: FleetPeerSummary) {
  const seq = ++copyLoadSeq
  copyPeer.value = peer
  copyLoadingResources.value = true
  copySourceOverview.value = null
  copyResources.value = []
  copySelectedKeys.value = {}
  copyPreviewResult.value = null
  try {
    const [sourceOverview, localOverview] = await Promise.all([
      fetchPeerCatalogueOverview(peer.id),
      fetchPeerCatalogueOverview('local'),
    ])
    if (seq !== copyLoadSeq || copyPeer.value?.id !== peer.id) return
    copySourceOverview.value = sourceOverview
    copyTargetBase.value = localOverview.revision

    const items: CopyableResourceItem[] = []
    for (const [id, ib] of Object.entries(sourceOverview.catalogue.inbounds ?? {})) {
      items.push({ key: `inbound:${id}`, kind: 'inbound', id, label: ib.remark || id.slice(0, 8) })
    }
    for (const [id, host] of Object.entries(sourceOverview.catalogue.hosts ?? {})) {
      items.push({ key: `host:${id}`, kind: 'host', id, label: host.remark || host.addresses?.[0] || id.slice(0, 8) })
    }
    for (const [id, group] of Object.entries(sourceOverview.catalogue.groups ?? {})) {
      items.push({ key: `group:${id}`, kind: 'group', id, label: group.name || id.slice(0, 8) })
    }
    for (const [id, up] of Object.entries(sourceOverview.catalogue.upstreams ?? {})) {
      items.push({ key: `upstream:${id}`, kind: 'upstream', id, label: up.name || id.slice(0, 8) })
    }
    for (const [id, rule] of Object.entries(sourceOverview.catalogue.rules ?? {})) {
      items.push({ key: `rule:${id}`, kind: 'rule', id, label: rule.name || id.slice(0, 8) })
    }
    copyResources.value = items
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    copyLoadingResources.value = false
  }
}

function toggleCopyResource(key: string, checked: boolean) {
  copySelectedKeys.value = { ...copySelectedKeys.value, [key]: checked }
  copyPreviewResult.value = null
}

async function onRunCopyPreview() {
  if (!copyPeer.value) return
  const edits = buildCopyEdits()
  if (edits.length === 0) return
  copyPreviewBusy.value = true
  try {
    copyPreviewResult.value = await commitCatalogue({
      base_revision: copyTargetBase.value || null,
      dry_run: true,
      edits,
    })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    copyPreviewBusy.value = false
  }
}

async function onApplyCopy() {
  if (!copyPeer.value) return
  const edits = buildCopyEdits()
  if (edits.length === 0) return
  copyApplyBusy.value = true
  try {
    const res = await commitCatalogue({
      base_revision: copyTargetBase.value || null,
      dry_run: false,
      edits,
    })
    if (res.job) {
      const status = await jobTracker.pollJob(res.job)
      if (status.ok === false) {
        toast.error(status.error || t('operations.fleet.copyApplyFailed'))
        return
      }
    }
    toast.success(t('operations.fleet.copyAppliedToast', { count: String(edits.length) }))
    copyPeer.value = null
    copyPreviewResult.value = null
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'catalogue'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'fleet'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
    ])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    copyApplyBusy.value = false
  }
}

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
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      skeleton-variant="detail"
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
                variant="tonal"
                size="sm"
                icon="copy"
                @click="openCopyFromPeer(peer)"
              >
                {{ t('operations.fleet.copyFromPeerAction') }}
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

    <DkDialog
      :open="Boolean(copyPeer)"
      :title="t('operations.fleet.copyDialogTitle', { name: copyPeer?.name || copyPeer?.hostname || '' })"
      @update:open="v => { if (!v && !copyApplyBusy) { copyLoadSeq += 1; copyPeer = null; copyPreviewResult = null } }"
    >
      <div class="nc-dialog-form">
        <DkEmptyState
          v-if="!copyLoadingResources && copyResources.length === 0"
          icon="copy"
          :title="t('operations.fleet.copyEmptyTitle')"
          :description="t('operations.fleet.copyEmptyDesc')"
        />
        <div v-else class="nc-copy-resource-list">
          <DkTonalRow
            v-for="item in copyResources"
            :key="item.key"
            :label="item.label"
            :description="`${item.kind} · ${item.id.slice(0, 8)}`"
          >
            <DkCheckbox
              :model-value="Boolean(copySelectedKeys[item.key])"
              :aria-label="item.label"
              @update:model-value="v => toggleCopyResource(item.key, Boolean(v))"
            />
          </DkTonalRow>
        </div>

        <div v-if="copyPreviewResult" class="nc-copy-preview-box">
          <DkBadge :tone="copyPreviewResult.changes.length ? 'warning' : 'success'" size="sm">
            {{
              copyPreviewResult.changes.length
                ? t('operations.fleet.copyChangeCount', { count: String(copyPreviewResult.changes.length) })
                : t('operations.fleet.copyNoChanges')
            }}
          </DkBadge>
          <DkCodeBlock
            v-if="copyPreviewResult.diff"
            :code="copyPreviewResult.diff"
            language="diff"
            max-height="260px"
          />
        </div>
      </div>
      <template #footer>
        <DkButton variant="text" :disabled="copyApplyBusy" @click="copyPeer = null; copyPreviewResult = null">
          {{ t('operations.common.cancel') }}
        </DkButton>
        <DkButton
          variant="tonal"
          icon="file-diff"
          :loading="copyPreviewBusy"
          :disabled="copyLoadingResources || copyApplyBusy || selectedCopyItems.length === 0"
          @click="onRunCopyPreview"
        >
          {{ t('operations.fleet.copyPreviewAction') }}
        </DkButton>
        <DkButton
          variant="filled"
          icon="check"
          :loading="copyApplyBusy"
          :disabled="copyLoadingResources || copyPreviewBusy || selectedCopyItems.length === 0"
          @click="onApplyCopy"
        >
          {{ t('operations.fleet.copyApplyAction') }}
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
.nc-copy-resource-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 240px;
  overflow-y: auto;
}
.nc-copy-preview-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 8px;
}
</style>
