<script setup lang="ts">
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkIcon,
  DkIconButton,
  DkSettingGroup,
  DkSwitch,
  DkTonalRow,
  DkTrafficPill,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  fetchProxyAccess,
  type Host,
  type Inbound,
  type Security,
  type TrafficCounterDto,
} from '../../api/accessApi.ts'
import HostShareLinksDialog from '../../components/HostShareLinksDialog.vue'
import InboundEditorDrawer from '../../components/InboundEditorDrawer.vue'
import {
  useAccessCatalogueMutations,
  useCatalogueCapabilitiesQuery,
  useCatalogueOverviewQuery,
  useTrafficStatsQuery,
} from '../../composables/useAccessCatalogue.ts'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()

const overviewQuery = useCatalogueOverviewQuery()
const capabilitiesQuery = useCatalogueCapabilitiesQuery()
const trafficStatsQuery = useTrafficStatsQuery()
const proxyAccessQuery = useScopedQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: async () => {
    try {
      return await fetchProxyAccess()
    } catch {
      return null
    }
  },
  retry: false,
})
const { commitEdits, resetStats } = useAccessCatalogueMutations()

const overview = computed(() => overviewQuery.data.value ?? null)
const capabilities = computed(() => capabilitiesQuery.data.value ?? null)
const trafficStats = computed(() => trafficStatsQuery.data.value ?? null)

const busy = ref(false)
const drawerOpen = ref(false)
const editingInboundId = ref<string | null>(null)
const editingInbound = ref<Inbound | null>(null)
const isCloneMode = ref(false)

const shareOpen = ref(false)
const shareInbounds = ref<string[]>([])
const shareHostIds = ref<string[]>([])
const deleteTarget = ref<{ id: string; inbound: Inbound } | null>(null)
const expandedIds = ref<string[]>([])

interface MountedHostEntry {
  id: string
  host: Host
}

interface UnifiedInboundTableRow extends Record<string, unknown> {
  rowId: string
  rowType: 'inbound' | 'host'
  id: string
  inbound: Inbound
  remark: string
  protocol: string
  transport: string
  security: Security
  listener: string
  endpointLabel: string
  sniffing: boolean
  enabled: boolean
  clientsLabel: string
  clientsCount: number | null
  trafficTag: string
  upBytes: number
  downBytes: number
  mountedHosts: MountedHostEntry[]
  groupCount: number
  ruleCount: number
  fallbackChildCount: number
  hostEntry?: MountedHostEntry
}

const eligibleVlessClientCount = computed(() => {
  const data = proxyAccessQuery.data.value?.data
  if (!data) return 0
  return data.devices.filter(d => d.active).length
})

function resolveTrafficCounter(
  id: string,
  ib: Inbound,
): { tag: string; counter: TrafficCounterDto | null } {
  const map = trafficStats.value?.inbounds ?? {}
  const candidates = [
    ib.tag,
    id,
    `vless-${id}`,
    `inbound-${id}`,
    `managed-${id}`,
    ib.remark,
  ].filter((c): c is string => Boolean(c))
  for (const candidate of candidates) {
    if (map[candidate]) return { tag: candidate, counter: map[candidate] ?? null }
  }
  return { tag: ib.tag || id, counter: null }
}

const allMountedHostEntries = computed<MountedHostEntry[]>(() => {
  const ov = overview.value
  if (!ov) return []
  return Object.entries(ov.catalogue.hosts)
    .map(([id, host]) => ({ id, host }))
    .toSorted((a, b) => (a.host.order ?? 0) - (b.host.order ?? 0) || a.id.localeCompare(b.id))
})

const parentRows = computed<UnifiedInboundTableRow[]>(() => {
  const ov = overview.value
  if (!ov) return []
  const groups = Object.values(ov.catalogue.groups)
  const rules = Object.values(ov.catalogue.rules)
  const inboundEntries = Object.entries(ov.catalogue.inbounds)
  const caps = capabilities.value?.combinations ?? []
  const hostEntries = allMountedHostEntries.value

  return inboundEntries.map(([id, ib]) => {
    const cap = caps.find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security),
    )
    const tr = ib.transport ?? cap?.transport ?? 'raw'
    const sec: Security = ib.security ?? cap?.security ?? 'none'
    const lis = ib.listener ?? cap?.listener ?? 'dedicated'
    const listenPrefix = ib.listen ? `${ib.listen}:` : ':'
    const endpoint = lis === 'shared-https'
      ? `:443 · ${ib.path || '/'}`
      : ib.port > 0
        ? `${listenPrefix}${ib.port}${ib.path ? ` · ${ib.path}` : ''}`
        : (ib.path || '-')
    const traffic = resolveTrafficCounter(id, ib)
    const mounted = hostEntries.filter(h => h.host.inbound === id)
    const isVless = ib.protocol === 'vless'

    return {
      rowId: `ib:${id}`,
      rowType: 'inbound',
      id,
      inbound: ib,
      remark: ib.remark,
      protocol: ib.protocol,
      transport: tr,
      security: sec,
      listener: lis,
      endpointLabel: endpoint,
      sniffing: ib.sniffing !== false,
      enabled: ib.enabled,
      clientsLabel: isVless
        ? t('access.inbounds.clientsEligible', { count: eligibleVlessClientCount.value })
        : t('access.inbounds.clientsSingle'),
      clientsCount: isVless ? eligibleVlessClientCount.value : null,
      trafficTag: traffic.tag,
      upBytes: traffic.counter?.up_bytes ?? 0,
      downBytes: traffic.counter?.down_bytes ?? 0,
      mountedHosts: mounted,
      groupCount: groups.filter(g => g.inbounds.includes(id)).length,
      ruleCount: rules.filter(r => r.inbounds.includes(id)).length,
      fallbackChildCount: inboundEntries.filter(([otherId, otherIb]) => otherId !== id && otherIb.fallback_parent === id).length,
    }
  })
})

const tableRows = computed<UnifiedInboundTableRow[]>(() => {
  const expanded = new Set(expandedIds.value)
  const out: UnifiedInboundTableRow[] = []
  for (const parent of parentRows.value) {
    out.push(parent)
    if (expanded.has(parent.id) && parent.mountedHosts.length > 0) {
      for (const hEntry of parent.mountedHosts) {
        out.push({
          ...parent,
          rowId: `host:${parent.id}:${hEntry.id}`,
          rowType: 'host',
          hostEntry: hEntry,
        })
      }
    }
  }
  return out
})

// Compact 1440px-safe column budget (total min <= 740px -> zero horizontal overflow with expanded sidebar)
const columns = computed<DkTableColumn<UnifiedInboundTableRow>[]>(() => [
  { key: 'enabled', label: t('access.inbounds.colEnabled'), width: '56px' },
  { key: 'remark', label: t('access.inbounds.colRemark'), minWidth: '180px' },
  { key: 'endpoint', label: t('access.inbounds.colEndpoint'), minWidth: '140px' },
  { key: 'clients', label: t('access.inbounds.colClients'), width: '82px' },
  { key: 'traffic', label: t('access.inbounds.colTraffic'), width: '148px' },
  { key: 'actions', label: t('access.inbounds.colActions'), width: '144px', align: 'right' },
])

function isExpanded(inboundId: string): boolean {
  return expandedIds.value.includes(inboundId)
}

function toggleExpand(inboundId: string) {
  if (expandedIds.value.includes(inboundId)) {
    expandedIds.value = expandedIds.value.filter(id => id !== inboundId)
  } else {
    expandedIds.value = [...expandedIds.value, inboundId]
  }
}

function openCreate() {
  isCloneMode.value = false
  editingInboundId.value = null
  editingInbound.value = null
  drawerOpen.value = true
}

function openEdit(row: UnifiedInboundTableRow) {
  isCloneMode.value = false
  editingInboundId.value = row.id
  editingInbound.value = row.inbound
  drawerOpen.value = true
}

function openClone(row: UnifiedInboundTableRow) {
  const ov = overview.value
  const usedPorts = new Set(
    Object.values(ov?.catalogue.inbounds ?? {})
      .map(ib => ib.port)
      .filter(p => p > 0),
  )
  let nextPort = row.inbound.port
  if (row.listener === 'dedicated' && nextPort > 0) {
    nextPort += 1
    while (usedPorts.has(nextPort) && nextPort < 65535) {
      nextPort += 1
    }
  }
  const suffix = t('access.inbounds.cloneSuffix')
  const nextPath = row.inbound.path
    ? `${row.inbound.path.replace(/\/+$/, '')}${suffix}`
    : ''

  isCloneMode.value = true
  editingInboundId.value = null
  editingInbound.value = {
    ...row.inbound,
    remark: `${row.inbound.remark}${suffix}`,
    tag: null,
    uds_socket: null,
    port: nextPort,
    path: nextPath,
  }
  drawerOpen.value = true
}

function openShareInbound(inboundId: string) {
  shareHostIds.value = []
  shareInbounds.value = [inboundId]
  shareOpen.value = true
}

function openShareHost(entry: MountedHostEntry) {
  shareInbounds.value = []
  shareHostIds.value = [entry.id]
  shareOpen.value = true
}

async function refreshAll() {
  await Promise.all([overviewQuery.refetch(), trafficStatsQuery.refetch(), proxyAccessQuery.refetch()])
}

async function onResetInboundTraffic(row: UnifiedInboundTableRow) {
  busy.value = true
  try {
    await resetStats({ scope: `inbound:${row.trafficTag}` })
    toast.success(t('access.inbounds.trafficResetToast', { remark: row.remark }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onToggleEnabled(row: UnifiedInboundTableRow, nextEnabled: boolean) {
  if (!overview.value) return
  busy.value = true
  try {
    await commitEdits(
      [{ kind: 'inbound', id: row.id, value: { ...row.inbound, enabled: nextEnabled } }],
      { baseRevision: overview.value.revision },
    )
    toast.success(t('access.inbounds.toggledToast', { remark: row.inbound.remark }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

function requestDelete(row: UnifiedInboundTableRow) {
  const refs = {
    hosts: row.mountedHosts.length,
    groups: row.groupCount,
    rules: row.ruleCount,
    fallbacks: row.fallbackChildCount,
  }
  if (refs.hosts + refs.groups + refs.rules + refs.fallbacks > 0) {
    toast.warning(t('access.inbounds.deleteBlockedDesc', refs))
    return
  }
  deleteTarget.value = {
    id: row.id,
    inbound: row.inbound,
  }
}

async function onConfirmDelete() {
  if (!overview.value || !deleteTarget.value) return
  const target = deleteTarget.value
  busy.value = true
  try {
    await commitEdits(
      [{ kind: 'inbound', id: target.id, value: null }],
      { baseRevision: overview.value.revision },
    )
    deleteTarget.value = null
    toast.success(t('access.inbounds.deletedToast', { remark: target.inbound.remark }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

function securityBadgeTone(sec: Security): 'info' | 'success' | 'neutral' {
  if (sec === 'reality') return 'info'
  if (sec === 'tls') return 'success'
  return 'neutral'
}

function securityLabel(sec: Security): string {
  if (sec === 'reality') return t('access.hosts.securityReality')
  if (sec === 'tls') return t('access.hosts.securityTls')
  return t('access.hosts.securityNone')
}
</script>

<template>
  <DkWorkPage :title="t('access.inbounds.title')" :description="t('access.inbounds.description')" wide>
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('access.inbounds.addManagedAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="refresh"
        :loading="overviewQuery.isFetching.value || trafficStatsQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      show-progress
      @retry="refreshAll"
    >
      <DkDataTable
        v-if="overview"
        :rows="tableRows"
        :columns="columns"
        row-key="rowId"
        :row-height="58"
        :loading="overviewQuery.isFetching.value"
        :empty-title="t('access.inbounds.emptyManagedTitle')"
        :empty-description="t('access.inbounds.emptyManagedDesc')"
      >
        <template #cell-enabled="{ row }">
          <DkSwitch
            v-if="row.rowType === 'inbound'"
            :model-value="row.enabled"
            :disabled="busy"
            :aria-label="row.remark"
            @update:model-value="val => onToggleEnabled(row, val)"
          />
          <DkBadge
            v-else-if="row.hostEntry"
            :tone="row.hostEntry.host.enabled !== false ? 'success' : 'neutral'"
            size="sm"
          >
            {{ row.hostEntry.host.enabled !== false ? t('access.common.enabled') : t('access.common.disabled') }}
          </DkBadge>
        </template>

        <template #cell-remark="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-remark-cell">
            <DkIconButton
              v-if="row.mountedHosts.length > 0"
              :icon="isExpanded(row.id) ? 'chevron-down' : 'chevron-right'"
              :label="t('access.inbounds.toggleHostsExpand')"
              @click.stop="toggleExpand(row.id)"
            />
            <span v-else class="nc-expand-spacer" aria-hidden="true" />
            <div class="nc-stack-cell">
              <div class="nc-inline-row">
                <strong class="nc-ellipsis" :title="row.remark">{{ row.remark }}</strong>
                <DkBadge tone="info" size="sm">{{ row.protocol.toUpperCase() }}</DkBadge>
                <DkBadge
                  v-if="row.mountedHosts.length > 0"
                  tone="neutral"
                  size="sm"
                  class="nc-host-chip"
                  @click.stop="toggleExpand(row.id)"
                >
                  {{ t('access.inbounds.hostsCount', { count: row.mountedHosts.length }) }}
                </DkBadge>
              </div>
              <span
                class="nc-muted"
                :title="`${row.transport} · ${row.listener}${row.inbound.tag ? ` · ${row.inbound.tag}` : ''}`"
              >
                {{ row.transport }} · {{ row.listener }}
                <template v-if="row.inbound.tag"> · {{ row.inbound.tag }}</template>
              </span>
            </div>
          </div>
          <div v-else-if="row.hostEntry" class="nc-subrow-cell">
            <DkIcon name="corner-down-right" :size="14" class="nc-subrow-icon" />
            <div class="nc-stack-cell">
              <div class="nc-inline-row">
                <span class="nc-subrow-title nc-ellipsis" :title="row.hostEntry.host.remark">
                  {{ row.hostEntry.host.remark }}
                </span>
                <DkBadge v-if="row.hostEntry.host.hidden" tone="warning" size="sm">
                  {{ t('access.hosts.hiddenBadge') }}
                </DkBadge>
              </div>
              <span class="nc-muted" :title="row.hostEntry.host.sni || overview.domain">
                {{ row.hostEntry.host.sni || overview.domain }}
              </span>
            </div>
          </div>
        </template>

        <template #cell-endpoint="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-stack-cell">
            <code class="nc-mono" :title="row.endpointLabel">{{ row.endpointLabel }}</code>
            <div class="nc-inline-row">
              <DkBadge :tone="securityBadgeTone(row.security)" size="sm">
                {{ securityLabel(row.security) }}
              </DkBadge>
              <DkBadge :tone="row.sniffing ? 'success' : 'neutral'" size="sm">
                {{ row.sniffing ? t('access.inbounds.sniffingOn') : t('access.inbounds.sniffingOff') }}
              </DkBadge>
            </div>
          </div>
          <code
            v-else-if="row.hostEntry"
            class="nc-mono"
            :title="`${row.hostEntry.host.addresses[0] ?? '-'}:${row.hostEntry.host.port}`"
          >
            {{ row.hostEntry.host.addresses[0] ?? '-' }}:{{ row.hostEntry.host.port }}
          </code>
        </template>

        <template #cell-clients="{ row }">
          <DkBadge
            v-if="row.rowType === 'inbound'"
            :tone="row.clientsCount !== null && row.clientsCount > 0 ? 'info' : 'neutral'"
            size="sm"
          >
            {{ row.clientsLabel }}
          </DkBadge>
          <DkBadge v-else-if="row.hostEntry" tone="neutral" size="sm">
            {{ (row.hostEntry.host.weight ?? 1) > 0
              ? t('access.hosts.weightBadge', { weight: row.hostEntry.host.weight ?? 1 })
              : t('access.hosts.manualOnly') }}
          </DkBadge>
        </template>

        <template #cell-traffic="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-traffic-cell">
            <DkTrafficPill :up-bytes="row.upBytes" :down-bytes="row.downBytes" compact />
            <DkIconButton
              size="sm"
              icon="rotate-ccw"
              :label="t('access.inbounds.resetTrafficAction')"
              :disabled="busy || (row.upBytes === 0 && row.downBytes === 0)"
              @click.stop="onResetInboundTraffic(row)"
            />
          </div>
          <div v-else-if="row.hostEntry" class="nc-inline-row">
            <DkBadge
              v-for="fmt in (row.hostEntry.host.formats ?? ['xray', 'mihomo'])"
              :key="fmt"
              tone="neutral"
              size="sm"
            >
              {{ fmt === 'xray' ? 'Xray' : 'Mihomo' }}
            </DkBadge>
          </div>
        </template>

        <template #cell-actions="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-action-cell">
            <DkIconButton
              size="sm"
              icon="sliders"
              :label="t('access.common.edit')"
              @click.stop="openEdit(row)"
            />
            <DkIconButton
              size="sm"
              icon="copy"
              :label="t('access.common.clone')"
              @click.stop="openClone(row)"
            />
            <DkIconButton
              size="sm"
              icon="link"
              :label="t('access.hosts.shareAction')"
              @click.stop="openShareInbound(row.id)"
            />
            <DkIconButton
              size="sm"
              icon="trash"
              :label="t('access.common.delete')"
              @click.stop="requestDelete(row)"
            />
          </div>
          <div v-else-if="row.hostEntry" class="nc-action-cell">
            <DkIconButton
              size="sm"
              icon="link"
              :label="t('access.hosts.shareAction')"
              @click.stop="openShareHost(row.hostEntry)"
            />
            <DkIconButton
              size="sm"
              icon="arrow-right"
              :label="t('access.inbounds.viewHostsAction')"
              @click.stop="router.push(`/access/hosts?inbound=${encodeURIComponent(row.id)}`)"
            />
          </div>
        </template>
      </DkDataTable>

      <DkSettingGroup
        v-if="overview"
        icon="shield-check"
        :title="t('access.inbounds.securityTitle')"
        :description="t('access.inbounds.securityDesc')"
      >
        <DkTonalRow
          :label="t('access.inbounds.vlessEncryptionLabel')"
          :description="overview.vless_encrypted ? t('access.inbounds.vlessEncryptedDesc') : t('access.inbounds.vlessCompatDesc')"
        >
          <DkBadge :tone="overview.vless_encrypted ? 'info' : 'success'" size="sm">
            {{ overview.vless_encrypted ? t('access.inbounds.vlessEncryptedBadge') : t('access.inbounds.vlessCompatBadge') }}
          </DkBadge>
        </DkTonalRow>
        <DkTonalRow
          :label="t('access.inbounds.fingerprintLabel')"
          :description="(capabilities?.reality_fingerprints ?? ['chrome', 'firefox', 'ios']).join(', ')"
        >
          <DkBadge tone="info" size="sm">{{ t('access.inbounds.pqSafeBadge') }}</DkBadge>
        </DkTonalRow>
      </DkSettingGroup>
    </DkAsyncBoundary>

    <InboundEditorDrawer
      v-if="overview"
      :open="drawerOpen"
      :inbound-id="editingInboundId"
      :initial-inbound="editingInbound"
      :is-clone="isCloneMode"
      :overview="overview"
      :capabilities="capabilities"
      @update:open="v => { drawerOpen = v }"
    />

    <HostShareLinksDialog
      :open="shareOpen"
      :inbounds="shareInbounds"
      :host-ids="shareHostIds"
      @update:open="v => { shareOpen = v }"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="t('access.inbounds.deleteTitle')"
      :description="t('access.inbounds.deleteDesc', { remark: deleteTarget?.inbound.remark ?? '' })"
      :confirm-keyword="deleteTarget?.inbound.remark ?? 'delete'"
      :require-reason="false"
      :confirm-label="t('access.common.delete')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { if (!v) deleteTarget = null }"
      @confirm="onConfirmDelete"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-remark-cell,
.nc-subrow-cell {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.nc-subrow-cell {
  padding-inline-start: 18px;
}
.nc-subrow-icon {
  color: var(--md-sys-color-on-surface-variant);
  flex-shrink: 0;
}
.nc-subrow-title {
  font-weight: var(--dk-weight-medium);
  font-size: var(--dk-text-sm);
}
.nc-expand-spacer {
  display: inline-block;
  width: 28px;
  flex-shrink: 0;
}
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  overflow: hidden;
}
.nc-inline-row {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: nowrap;
  min-width: 0;
}
.nc-host-chip {
  cursor: pointer;
  flex-shrink: 0;
}
.nc-ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.nc-traffic-cell {
  display: flex;
  align-items: center;
  gap: 2px;
  min-width: 0;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.nc-muted {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.nc-action-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
  flex-shrink: 0;
}
</style>
