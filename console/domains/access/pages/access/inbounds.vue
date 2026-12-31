<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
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
import type { BuiltinInboundView, Host, Inbound, Security, TrafficCounterDto } from '../../api/accessApi.ts'
import AccessWorkspaceTabs from '../../components/AccessWorkspaceTabs.vue'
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
const { commitEdits, resetStats } = useAccessCatalogueMutations()

const overview = computed(() => overviewQuery.data.value ?? null)
const capabilities = computed(() => capabilitiesQuery.data.value ?? null)
const trafficStats = computed(() => trafficStatsQuery.data.value ?? null)

const busy = ref(false)
const drawerOpen = ref(false)
const editingInboundId = ref<string | null>(null)
const editingInbound = ref<Inbound | null>(null)
const editingBuiltin = ref<BuiltinInboundView | null>(null)

const shareOpen = ref(false)
const shareInbounds = ref<string[]>([])
const shareHostIds = ref<string[]>([])
const deleteTarget = ref<{ id: string; inbound: Inbound } | null>(null)
const expandedIds = ref<string[]>([])

interface MountedHostEntry {
  id: string
  implicit: boolean
  host: Host
}

interface UnifiedInboundTableRow extends Record<string, unknown> {
  rowId: string
  rowType: 'inbound' | 'host'
  // Inbound fields
  id: string
  isCore: boolean
  builtin?: BuiltinInboundView
  inbound?: Inbound
  remark: string
  protocol: string
  transport: string
  security: Security
  listener: string
  endpointLabel: string
  sniffing: boolean
  enabled: boolean
  weightPercent?: number
  trafficTag: string
  upBytes: number
  downBytes: number
  mountedHosts: MountedHostEntry[]
  groupCount: number
  ruleCount: number
  fallbackChildCount: number
  // Child host fields
  hostEntry?: MountedHostEntry
}

function resolveTrafficCounter(
  id: string,
  isCore: boolean,
  remark: string,
): { tag: string; counter: TrafficCounterDto | null } {
  const map = trafficStats.value?.inbounds ?? {}
  if (isCore) {
    const primaryTag = `vless-${id}`
    if (map[primaryTag]) return { tag: primaryTag, counter: map[primaryTag] ?? null }
    if (map[id]) return { tag: id, counter: map[id] ?? null }
    return { tag: primaryTag, counter: null }
  }
  const candidates = [id, `inbound-${id}`, `managed-${id}`, remark]
  for (const tag of candidates) {
    if (map[tag]) return { tag, counter: map[tag] ?? null }
  }
  return { tag: id, counter: null }
}

const totalInboundCount = computed(() => {
  const ov = overview.value
  if (!ov) return undefined
  return ov.builtin_inbounds.length + Object.keys(ov.catalogue.inbounds).length
})

const totalHostCount = computed(() => {
  const ov = overview.value
  if (!ov) return undefined
  return ov.using_implicit_hosts
    ? ov.implicit_hosts.length
    : Object.keys(ov.catalogue.hosts).length
})

const allMountedHostEntries = computed<MountedHostEntry[]>(() => {
  const ov = overview.value
  if (!ov) return []
  if (ov.using_implicit_hosts) {
    return ov.implicit_hosts.map((host, idx) => ({
      id: `implicit-${idx}`,
      implicit: true,
      host,
    }))
  }
  return Object.entries(ov.catalogue.hosts)
    .map(([id, host]) => ({ id, implicit: false, host }))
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

  const coreRows: UnifiedInboundTableRow[] = ov.builtin_inbounds.map((bi) => {
    const traffic = resolveTrafficCounter(bi.id, true, bi.remark)
    const mounted = hostEntries.filter(h => h.host.inbound === bi.id)
    const endpoint = bi.listener === 'shared-https'
      ? `:${bi.port} · ${bi.path || '/'}`
      : `:${bi.port}`
    return {
      rowId: `ib:${bi.id}`,
      rowType: 'inbound',
      id: bi.id,
      isCore: true,
      builtin: bi,
      remark: bi.remark,
      protocol: bi.protocol,
      transport: bi.transport,
      security: bi.security,
      listener: bi.listener,
      endpointLabel: endpoint,
      sniffing: bi.sniffing,
      enabled: true,
      weightPercent: bi.weight_percent,
      trafficTag: traffic.tag,
      upBytes: traffic.counter?.up_bytes ?? 0,
      downBytes: traffic.counter?.down_bytes ?? 0,
      mountedHosts: mounted,
      groupCount: groups.filter(g => g.inbounds.includes(bi.id)).length,
      ruleCount: rules.filter(r => r.inbounds.includes(bi.id)).length,
      fallbackChildCount: 0,
    }
  })

  const customRows: UnifiedInboundTableRow[] = inboundEntries.map(([id, ib]) => {
    const cap = caps.find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security),
    )
    const tr = ib.transport ?? cap?.transport ?? 'raw'
    const sec: Security = ib.security ?? cap?.security ?? 'none'
    const lis = ib.listener ?? cap?.listener ?? 'dedicated'
    const endpoint = lis === 'shared-https'
      ? `:443 · ${ib.path || '/...'}`
      : ib.port > 0
        ? `:${ib.port}`
        : (ib.path || '-')
    const traffic = resolveTrafficCounter(id, false, ib.remark)
    const mounted = hostEntries.filter(h => h.host.inbound === id)

    return {
      rowId: `ib:${id}`,
      rowType: 'inbound',
      id,
      isCore: false,
      inbound: ib,
      remark: ib.remark,
      protocol: ib.protocol,
      transport: tr,
      security: sec,
      listener: lis,
      endpointLabel: endpoint,
      sniffing: ib.sniffing !== false,
      enabled: ib.enabled,
      trafficTag: traffic.tag,
      upBytes: traffic.counter?.up_bytes ?? 0,
      downBytes: traffic.counter?.down_bytes ?? 0,
      mountedHosts: mounted,
      groupCount: groups.filter(g => g.inbounds.includes(id)).length,
      ruleCount: rules.filter(r => r.inbounds.includes(id)).length,
      fallbackChildCount: inboundEntries.filter(([otherId, otherIb]) => otherId !== id && otherIb.fallback_parent === id).length,
    }
  })

  return [...coreRows, ...customRows]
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

const columns = computed<DkTableColumn<UnifiedInboundTableRow>[]>(() => [
  { key: 'remark', label: t('access.inbounds.colRemark'), minWidth: '190px' },
  { key: 'endpoint', label: t('access.inbounds.colEndpoint'), minWidth: '160px' },
  { key: 'security', label: t('access.inbounds.colSecuritySniff'), width: '165px' },
  { key: 'traffic', label: t('access.inbounds.colTraffic'), width: '195px' },
  { key: 'hosts', label: t('access.inbounds.colHosts'), width: '105px' },
  { key: 'enabled', label: t('access.inbounds.colEnabled'), width: '74px' },
  { key: 'actions', label: t('access.inbounds.colActions'), width: '132px', align: 'right' },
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
  editingBuiltin.value = null
  editingInboundId.value = null
  editingInbound.value = null
  drawerOpen.value = true
}

function openEdit(row: UnifiedInboundTableRow) {
  if (row.isCore && row.builtin) {
    editingBuiltin.value = row.builtin
    editingInboundId.value = null
    editingInbound.value = null
    drawerOpen.value = true
    return
  }
  if (row.inbound) {
    editingBuiltin.value = null
    editingInboundId.value = row.id
    editingInbound.value = row.inbound
    drawerOpen.value = true
  }
}

function openShareInbound(inboundId: string) {
  shareHostIds.value = []
  shareInbounds.value = [inboundId]
  shareOpen.value = true
}

function openShareHost(entry: MountedHostEntry) {
  shareInbounds.value = []
  shareHostIds.value = entry.implicit ? [] : [entry.id]
  if (entry.implicit) {
    shareInbounds.value = [entry.host.inbound]
  }
  shareOpen.value = true
}

async function refreshAll() {
  await Promise.all([overviewQuery.refetch(), trafficStatsQuery.refetch()])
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
  if (!overview.value || row.isCore || !row.inbound) return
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
  if (row.isCore || !row.inbound) return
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

    <AccessWorkspaceTabs
      workspace="network"
      active-tab="inbounds"
      :inbounds-count="totalInboundCount"
      :hosts-count="totalHostCount"
    />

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
                <strong>{{ row.remark }}</strong>
                <DkBadge v-if="row.isCore" tone="primary" size="sm">
                  {{ t('access.inbounds.coreBadge') }}
                </DkBadge>
                <DkBadge tone="info" size="sm">{{ row.protocol.toUpperCase() }}</DkBadge>
              </div>
              <span class="nc-muted">
                {{ row.transport }} · {{ row.listener }}
                <template v-if="row.weightPercent !== undefined"> · {{ row.weightPercent }}%</template>
              </span>
            </div>
          </div>
          <div v-else-if="row.hostEntry" class="nc-subrow-cell">
            <DkIcon name="corner-down-right" :size="14" class="nc-subrow-icon" />
            <div class="nc-stack-cell">
              <div class="nc-inline-row">
                <span class="nc-subrow-title">{{ row.hostEntry.host.remark }}</span>
                <DkBadge v-if="row.hostEntry.implicit" tone="info" size="sm">
                  {{ t('access.hosts.implicitBadge') }}
                </DkBadge>
                <DkBadge v-if="row.hostEntry.host.hidden" tone="warning" size="sm">
                  {{ t('access.hosts.hiddenBadge') }}
                </DkBadge>
              </div>
              <span class="nc-muted">
                {{ row.hostEntry.host.sni || row.builtin?.sni || overview.domain }}
              </span>
            </div>
          </div>
        </template>

        <template #cell-endpoint="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-stack-cell">
            <code class="nc-mono">{{ row.endpointLabel }}</code>
            <span v-if="row.builtin?.sni" class="nc-muted">{{ row.builtin.sni }}</span>
          </div>
          <code v-else-if="row.hostEntry" class="nc-mono">
            {{ row.hostEntry.host.addresses[0] ?? '-' }}:{{ row.hostEntry.host.port }}
          </code>
        </template>

        <template #cell-security="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-inline-row">
            <DkBadge :tone="securityBadgeTone(row.security)" size="sm">
              {{ securityLabel(row.security) }}
            </DkBadge>
            <DkBadge :tone="row.sniffing ? 'success' : 'neutral'" size="sm">
              {{ row.sniffing ? t('access.inbounds.sniffingOn') : t('access.inbounds.sniffingOff') }}
            </DkBadge>
          </div>
          <div v-else-if="row.hostEntry" class="nc-inline-row">
            <DkBadge tone="neutral" size="sm">
              {{ row.hostEntry.host.security ?? 'same' }}
            </DkBadge>
            <DkBadge v-if="row.hostEntry.host.fingerprint" tone="neutral" size="sm">
              {{ row.hostEntry.host.fingerprint }}
            </DkBadge>
          </div>
        </template>

        <template #cell-traffic="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-traffic-cell">
            <DkTrafficPill :up-bytes="row.upBytes" :down-bytes="row.downBytes" compact />
            <DkIconButton
              icon="rotate-ccw"
              :label="t('access.inbounds.resetTrafficAction')"
              :disabled="busy || (row.upBytes === 0 && row.downBytes === 0)"
              @click.stop="onResetInboundTraffic(row)"
            />
          </div>
          <div v-else-if="row.hostEntry" class="nc-inline-row">
            <DkBadge tone="neutral" size="sm">
              {{ (row.hostEntry.host.weight ?? 1) > 0
                ? t('access.hosts.weightBadge', { weight: row.hostEntry.host.weight ?? 1 })
                : t('access.hosts.manualOnly') }}
            </DkBadge>
          </div>
        </template>

        <template #cell-hosts="{ row }">
          <DkButton
            v-if="row.rowType === 'inbound'"
            variant="text"
            size="sm"
            @click.stop="row.mountedHosts.length > 0 ? toggleExpand(row.id) : router.push(`/access/hosts?inbound=${encodeURIComponent(row.id)}`)"
          >
            <DkBadge :tone="row.mountedHosts.length > 0 ? 'info' : 'neutral'" size="sm">
              {{ t('access.inbounds.hostsCount', { count: row.mountedHosts.length }) }}
            </DkBadge>
          </DkButton>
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

        <template #cell-enabled="{ row }">
          <template v-if="row.rowType === 'inbound'">
            <DkBadge v-if="row.isCore" tone="success" size="sm">
              {{ t('access.common.enabled') }}
            </DkBadge>
            <DkSwitch
              v-else
              :model-value="row.enabled"
              :disabled="busy"
              :aria-label="row.remark"
              @update:model-value="val => onToggleEnabled(row, val)"
            />
          </template>
          <DkBadge
            v-else-if="row.hostEntry"
            :tone="row.hostEntry.host.enabled !== false ? 'success' : 'neutral'"
            size="sm"
          >
            {{ row.hostEntry.host.enabled !== false ? t('access.common.enabled') : t('access.common.disabled') }}
          </DkBadge>
        </template>

        <template #cell-actions="{ row }">
          <div v-if="row.rowType === 'inbound'" class="nc-action-cell">
            <DkIconButton
              icon="link"
              :label="t('access.hosts.shareAction')"
              @click.stop="openShareInbound(row.id)"
            />
            <DkIconButton
              icon="sliders"
              :label="t('access.common.edit')"
              @click.stop="openEdit(row)"
            />
            <DkIconButton
              v-if="!row.isCore"
              icon="trash"
              :label="t('access.common.delete')"
              @click.stop="requestDelete(row)"
            />
          </div>
          <div v-else-if="row.hostEntry" class="nc-action-cell">
            <DkButton
              variant="tonal"
              size="sm"
              icon="link"
              @click.stop="openShareHost(row.hostEntry)"
            >
              {{ t('access.hosts.shareAction') }}
            </DkButton>
            <DkIconButton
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
      :builtin-inbound="editingBuiltin"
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
}
.nc-inline-row {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}
.nc-traffic-cell {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nc-muted {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nc-action-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
}
</style>
