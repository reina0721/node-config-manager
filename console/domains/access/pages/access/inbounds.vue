<script setup lang="ts">
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkActionMenu,
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkBatchTaskBar,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkDialog,
  DkField,
  DkIcon,
  DkIconButton,
  DkPopover,
  DkSegmentedControl,
  DkSelect,
  DkSettingGroup,
  DkStickyActionBar,
  DkSwitch,
  DkTonalRow,
  DkTrafficPill,
  DkWorkPage,
  useToast,
  type DkBatchTaskSummary,
  type DkSegmentOption,
  type DkSelectOption,
  type DkTableColumn,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  fetchProxyAccess,
  type CatalogueEdit,
  type Group,
  type Host,
  type Inbound,
  type ProxyAccountSummary,
  type ProxyDeviceSummary,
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

// Search, filter & multi-select batch actions state
const search = ref('')
const protocolFilter = ref('')
const statusFilter = ref('')
const selectedRowIds = ref<string[]>([])
const batchDeleteOpen = ref(false)
const batchTask = ref<DkBatchTaskSummary | null>(null)

// JSON import/export state
type InboundImportMode = 'create_new_auto_port' | 'overwrite_by_id'
const importModalOpen = ref(false)
const importJsonText = ref('')
const importMode = ref<InboundImportMode>('create_new_auto_port')
const importingInbounds = ref(false)
const importFileInputRef = ref<HTMLInputElement | null>(null)

const importModeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'create_new_auto_port', label: t('access.inbounds.importModeCreateAutoPort') },
  { value: 'overwrite_by_id', label: t('access.inbounds.importModeOverwriteById') },
])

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
  eligibleClients: LinkedClientPreview[]
  trafficTag: string
  upBytes: number
  downBytes: number
  mountedHosts: MountedHostEntry[]
  groupCount: number
  ruleCount: number
  fallbackChildCount: number
  hostEntry?: MountedHostEntry
}

interface LinkedClientPreview {
  id: string
  username: string
  deviceLabel: string
  online: boolean
}

const MULTI_USER_PROTOCOLS = new Set([
  'vless',
  'vmess',
  'trojan',
  'shadowsocks',
  'shadowsocks-2022',
  'hysteria2',
  'tuic',
])

function isAccountEligible(acct: ProxyAccountSummary): boolean {
  if (acct.disabled) return false
  const eff = acct.effective_status
  if (eff) {
    return eff === 'active'
  }
  const nowSec = Math.floor(Date.now() / 1000)
  if (acct.expires_at && acct.expires_at <= nowSec) return false
  const used = (acct.used_up_bytes ?? 0) + (acct.used_down_bytes ?? 0)
  if (acct.quota_bytes && acct.quota_bytes > 0 && used >= acct.quota_bytes) return false
  return true
}

function accountAllowsInbound(
  acct: ProxyAccountSummary,
  inboundId: string,
  groupsMap: Record<string, Group>,
  hostsMap: Record<string, Host>,
): boolean {
  const allowedInbounds = acct.inbounds ?? []
  const allowedGroups = acct.groups ?? []
  if (allowedInbounds.length === 0 && allowedGroups.length === 0) {
    return true
  }
  if (allowedInbounds.includes(inboundId)) {
    return true
  }
  for (const gid of allowedGroups) {
    const grp = groupsMap[gid]
    if (!grp || grp.enabled === false) continue
    if (grp.inbounds.includes(inboundId)) return true
    for (const hid of grp.hosts) {
      const host = hostsMap[hid]
      if (host && host.enabled !== false && host.inbound === inboundId) {
        return true
      }
    }
  }
  return false
}

const activeDevicesByAccount = computed(() => {
  const map = new Map<string, ProxyDeviceSummary[]>()
  const devices = proxyAccessQuery.data.value?.data.devices ?? []
  for (const dev of devices) {
    if (!dev.active) continue
    const list = map.get(dev.account_id)
    if (list) list.push(dev)
    else map.set(dev.account_id, [dev])
  }
  return map
})

function computeEligibleClientsForInbound(
  inboundId: string,
  groupsMap: Record<string, Group>,
  hostsMap: Record<string, Host>,
): LinkedClientPreview[] {
  const accounts = proxyAccessQuery.data.value?.data.accounts ?? []
  const out: LinkedClientPreview[] = []
  for (const acct of accounts) {
    if (!isAccountEligible(acct)) continue
    if (!accountAllowsInbound(acct, inboundId, groupsMap, hostsMap)) continue
    if ((acct.auth_mode ?? 'direct') === 'direct') {
      out.push({
        id: `direct:${acct.id}`,
        username: acct.username,
        deviceLabel: t('access.clients.editor.authModeDirect'),
        online: (acct.online_devices ?? 0) > 0,
      })
    } else {
      const activeDevs = activeDevicesByAccount.value.get(acct.id) ?? []
      for (const dev of activeDevs) {
        out.push({
          id: dev.id,
          username: acct.username,
          deviceLabel: dev.label || dev.id.slice(0, 8),
          online: Boolean(dev.online),
        })
      }
    }
  }
  return out
}

function inboundMoreItems() {
  return [
    { id: 'clone', label: t('access.common.clone'), icon: 'copy' },
    { id: 'reset-traffic', label: t('access.inbounds.resetTrafficAction'), icon: 'rotate-ccw' },
    { id: 'export', label: t('access.inbounds.exportLinksAction'), icon: 'link' },
    { id: 'delete', label: t('access.common.delete'), icon: 'trash' },
  ]
}

function onInboundMoreAction(row: UnifiedInboundTableRow, actionId: string) {
  if (actionId === 'clone') openClone(row)
  else if (actionId === 'reset-traffic') void onResetInboundTraffic(row)
  else if (actionId === 'export') openShareInbound(row.id)
  else if (actionId === 'delete') requestDelete(row)
}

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
        : ib.uds_socket
          ? `${ib.uds_socket}${ib.path ? ` · ${ib.path}` : ''}`
          : (ib.path || '-')
    const traffic = resolveTrafficCounter(id, ib)
    const mounted = hostEntries.filter(h => h.host.inbound === id)
    const isMultiUser = MULTI_USER_PROTOCOLS.has(ib.protocol)
    const eligibleClients = isMultiUser
      ? computeEligibleClientsForInbound(id, ov.catalogue.groups, ov.catalogue.hosts)
      : []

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
      clientsLabel: isMultiUser
        ? t('access.inbounds.clientsEligible', { count: eligibleClients.length })
        : t('access.inbounds.clientsSingle'),
      clientsCount: isMultiUser ? eligibleClients.length : null,
      eligibleClients,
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

const parentRowMap = computed(() => {
  const map = new Map<string, UnifiedInboundTableRow>()
  for (const row of parentRows.value) {
    map.set(row.rowId, row)
  }
  return map
})

watch(parentRows, () => {
  const valid = selectedRowIds.value.filter(id => parentRowMap.value.has(id))
  if (valid.length !== selectedRowIds.value.length) {
    selectedRowIds.value = valid
  }
})

const selectedParentRows = computed<UnifiedInboundTableRow[]>(() =>
  selectedRowIds.value
    .map(id => parentRowMap.value.get(id))
    .filter((row): row is UnifiedInboundTableRow => Boolean(row)),
)

function onUpdateSelectedRowIds(keys: string[]) {
  selectedRowIds.value = keys.filter(id => parentRowMap.value.has(id))
}

function clearSelection() {
  selectedRowIds.value = []
}

const protocolFilterOptions = computed<DkSelectOption[]>(() => {
  const seen = new Set<string>()
  const opts: DkSelectOption[] = [{ value: '', label: t('access.inbounds.filterProtocol') }]
  for (const row of parentRows.value) {
    if (seen.has(row.protocol)) continue
    seen.add(row.protocol)
    opts.push({ value: row.protocol, label: row.protocol.toUpperCase() })
  }
  return opts
})

const statusFilterOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.inbounds.filterStatus') },
  { value: 'enabled', label: t('access.common.enabled') },
  { value: 'disabled', label: t('access.common.disabled') },
])

const hasFilters = computed(() => Boolean(search.value.trim() || protocolFilter.value || statusFilter.value))

function clearFilters() {
  search.value = ''
  protocolFilter.value = ''
  statusFilter.value = ''
}

const filteredParentRows = computed<UnifiedInboundTableRow[]>(() => {
  const q = search.value.trim().toLowerCase()
  return parentRows.value.filter((row) => {
    if (protocolFilter.value && row.protocol !== protocolFilter.value) return false
    if (statusFilter.value === 'enabled' && !row.enabled) return false
    if (statusFilter.value === 'disabled' && row.enabled) return false
    if (!q) return true
    const haystack = [
      row.remark,
      row.protocol,
      row.transport,
      row.listener,
      row.endpointLabel,
      row.inbound.tag ?? '',
      ...row.mountedHosts.map(h => `${h.host.remark} ${h.host.sni ?? ''}`),
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(q)
  })
})

const tableRows = computed<UnifiedInboundTableRow[]>(() => {
  const expanded = new Set(expandedIds.value)
  const out: UnifiedInboundTableRow[] = []
  for (const parent of filteredParentRows.value) {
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

// Compact responsive columns so Enable & Actions never clip at 1015px-1440px
const columns = computed<DkTableColumn<UnifiedInboundTableRow>[]>(() => [
  { key: 'enabled', label: t('access.inbounds.colEnabled'), width: '52px', align: 'center' },
  { key: 'remark', label: t('access.inbounds.colRemark'), minWidth: '140px' },
  { key: 'endpoint', label: t('access.inbounds.colEndpoint'), minWidth: '116px' },
  { key: 'clients', label: t('access.inbounds.colClients'), width: '74px' },
  { key: 'traffic', label: t('access.inbounds.colTraffic'), width: '164px', minWidth: '148px' },
  { key: 'actions', label: t('access.inbounds.colActions'), width: '76px', align: 'right', sticky: 'right' },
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

function openBatchShareInbounds() {
  if (selectedParentRows.value.length === 0) return
  shareHostIds.value = []
  shareInbounds.value = selectedParentRows.value.map(r => r.id)
  shareOpen.value = true
}

function openShareHost(entry: MountedHostEntry) {
  shareInbounds.value = []
  shareHostIds.value = [entry.id]
  shareOpen.value = true
}

function listenerShortLabel(lis: string): string {
  if (lis === 'shared-https') return t('access.inbounds.listenerShortSharedHttps')
  if (lis === 'fallback') return t('access.inbounds.listenerShortFallback')
  if (lis === 'namespace') return t('access.inbounds.listenerShortNamespace')
  return t('access.inbounds.listenerShortDedicated')
}

async function onBatchSetEnabled(nextEnabled: boolean) {
  if (!overview.value || selectedParentRows.value.length === 0) return
  const targets = [...selectedParentRows.value]
  const edits: CatalogueEdit[] = targets.map(row => ({
    kind: 'inbound',
    id: row.id,
    value: { ...row.inbound, enabled: nextEnabled },
  }))
  const taskId = `inbounds-batch-${nextEnabled ? 'enable' : 'disable'}-${Date.now()}`
  const taskLabel = nextEnabled
    ? t('access.inbounds.batchEnableTaskLabel', { count: edits.length })
    : t('access.inbounds.batchDisableTaskLabel', { count: edits.length })
  batchTask.value = {
    id: taskId,
    label: taskLabel,
    total: edits.length,
    succeeded: 0,
    failed: 0,
    status: 'running',
  }
  busy.value = true
  try {
    await commitEdits(edits, { baseRevision: overview.value.revision })
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: edits.length,
      succeeded: edits.length,
      failed: 0,
      status: 'completed',
    }
    selectedRowIds.value = []
    toast.success(
      nextEnabled
        ? t('access.inbounds.batchEnabledToast', { count: edits.length })
        : t('access.inbounds.batchDisabledToast', { count: edits.length }),
    )
  } catch (err) {
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: edits.length,
      succeeded: 0,
      failed: edits.length,
      status: 'completed',
    }
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

function requestBatchDelete() {
  if (selectedParentRows.value.length === 0) return
  const blockedCount = selectedParentRows.value.filter(
    row => row.mountedHosts.length + row.groupCount + row.ruleCount + row.fallbackChildCount > 0,
  ).length
  if (blockedCount > 0) {
    toast.warning(t('access.inbounds.batchDeleteBlockedRef', { count: blockedCount }))
    return
  }
  batchDeleteOpen.value = true
}

async function onConfirmBatchDelete() {
  if (!overview.value || selectedParentRows.value.length === 0) return
  const targets = [...selectedParentRows.value]
  const edits: CatalogueEdit[] = targets.map(row => ({
    kind: 'inbound',
    id: row.id,
    value: null,
  }))
  const taskId = `inbounds-batch-delete-${Date.now()}`
  const taskLabel = t('access.inbounds.batchDeleteTaskLabel', { count: edits.length })
  batchTask.value = {
    id: taskId,
    label: taskLabel,
    total: edits.length,
    succeeded: 0,
    failed: 0,
    status: 'running',
  }
  busy.value = true
  try {
    await commitEdits(edits, { baseRevision: overview.value.revision })
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: edits.length,
      succeeded: edits.length,
      failed: 0,
      status: 'completed',
    }
    batchDeleteOpen.value = false
    selectedRowIds.value = []
    toast.success(t('access.inbounds.batchDeletedToast', { count: edits.length }))
  } catch (err) {
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: edits.length,
      succeeded: 0,
      failed: edits.length,
      status: 'completed',
    }
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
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
  if (sec === 'reality') return t('access.inbounds.securityOptionReality')
  if (sec === 'tls') return t('access.inbounds.securityOptionTls')
  return t('access.inbounds.securityOptionNone')
}

function resolveHostEffectiveSecurity(host: Host, row: UnifiedInboundTableRow): Security {
  if (!host.security || host.security === 'same') {
    return row.listener === 'shared-https' ? 'tls' : row.security
  }
  return host.security
}

function resolveHostSniDisplay(host: Host, row: UnifiedInboundTableRow): string {
  const effSec = resolveHostEffectiveSecurity(host, row)
  if (effSec === 'none') return ''
  if (host.sni?.trim()) return host.sni.trim()
  if (effSec === 'reality') {
    return row.inbound.reality_server_names?.[0]
      || overview.value?.reality_domain
      || ''
  }
  return row.inbound.security_settings?.tls_server_name?.trim()
    || overview.value?.domain
    || ''
}

const RESERVED_DEDICATED_PORTS = new Set([22, 80, 443, 9080, 9443])
const MAX_IMPORT_INBOUNDS = 128
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function exportInboundsJson(entries: ReadonlyArray<{ id: string; inbound: Inbound }>) {
  if (entries.length === 0) return
  const doc = {
    version: 1,
    inbounds: entries.map(({ id, inbound }) => ({
      id,
      ...inbound,
    })),
  }
  const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const link = document.createElement('a')
  link.href = url
  link.download = `nodectl-inbounds-${stamp}.json`
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  toast.success(t('access.inbounds.exportJsonToast', { count: entries.length }))
}

function onExportAllInboundsJson() {
  exportInboundsJson(parentRows.value.map(row => ({ id: row.id, inbound: row.inbound })))
}

function onExportSelectedInboundsJson() {
  exportInboundsJson(selectedParentRows.value.map(row => ({ id: row.id, inbound: row.inbound })))
}

function openImportInboundsModal() {
  importJsonText.value = ''
  importMode.value = 'create_new_auto_port'
  importModalOpen.value = true
}

function onImportFileSelected(event: Event) {
  const input = event.target as HTMLInputElement | null
  const file = input?.files?.[0]
  if (!file) return
  const reader = new FileReader()
  reader.addEventListener('load', () => {
    if (typeof reader.result === 'string') {
      importJsonText.value = reader.result
    }
  })
  reader.readAsText(file)
  if (input) input.value = ''
}

interface ParsedInboundImportPlan {
  entries: Array<{ id: string | null; inbound: Inbound }>
  adjustedPortCount: number
  error: string | null
}

const parsedImportPlan = computed<ParsedInboundImportPlan>(() => {
  const raw = importJsonText.value.trim()
  if (!raw) return { entries: [], adjustedPortCount: 0, error: null }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return { entries: [], adjustedPortCount: 0, error: t('access.inbounds.importInvalidJson') }
  }

  let list: unknown
  if (Array.isArray(parsed)) {
    list = parsed
  } else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).inbounds)) {
    list = (parsed as Record<string, unknown>).inbounds
  } else {
    return { entries: [], adjustedPortCount: 0, error: t('access.inbounds.importInvalidJson') }
  }

  if (!Array.isArray(list) || list.length === 0) {
    return { entries: [], adjustedPortCount: 0, error: t('access.inbounds.importEmptyError') }
  }
  if (list.length > MAX_IMPORT_INBOUNDS) {
    return {
      entries: [],
      adjustedPortCount: 0,
      error: t('access.inbounds.importBatchLimitError', { max: MAX_IMPORT_INBOUNDS }),
    }
  }

  const existingInbounds = overview.value?.catalogue.inbounds ?? {}
  const usedPorts = new Set<number>(RESERVED_DEDICATED_PORTS)
  for (const ib of Object.values(existingInbounds)) {
    if (ib.port > 0) usedPorts.add(ib.port)
  }

  const entries: Array<{ id: string | null; inbound: Inbound }> = []
  let adjustedPortCount = 0

  for (let i = 0; i < list.length; i += 1) {
    const rawItem = list[i]
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      return { entries: [], adjustedPortCount: 0, error: t('access.inbounds.importItemInvalid', { index: i + 1 }) }
    }
    const record = rawItem as Record<string, unknown>
    const rawId = typeof record.id === 'string' ? record.id.trim() : ''
    let inboundObj: Record<string, unknown>
    if (record.inbound && typeof record.inbound === 'object' && !Array.isArray(record.inbound)) {
      inboundObj = { ...(record.inbound as Record<string, unknown>) }
    } else {
      const { id: _strippedId, ...rest } = record
      inboundObj = rest
    }

    const remark = typeof inboundObj.remark === 'string' ? inboundObj.remark.trim() : ''
    const protocol = typeof inboundObj.protocol === 'string' ? inboundObj.protocol.trim() : ''
    if (!remark || !protocol) {
      return { entries: [], adjustedPortCount: 0, error: t('access.inbounds.importItemInvalid', { index: i + 1 }) }
    }

    const inbound = inboundObj as unknown as Inbound

    if (importMode.value === 'overwrite_by_id') {
      let targetId: string | null = null
      if (rawId) {
        if (!UUID_RE.test(rawId)) {
          return {
            entries: [],
            adjustedPortCount: 0,
            error: t('access.inbounds.importInvalidId', { index: i + 1, id: rawId }),
          }
        }
        targetId = rawId
      }
      entries.push({ id: targetId, inbound })
    } else {
      const cloned: Inbound = {
        ...inbound,
        tag: null,
        uds_socket: null,
      }
      const listener = cloned.listener ?? 'dedicated'
      if (listener === 'dedicated' && typeof cloned.port === 'number' && cloned.port > 0) {
        let nextPort = cloned.port
        if (usedPorts.has(nextPort)) {
          while (usedPorts.has(nextPort) && nextPort < 65535) {
            nextPort += 1
          }
          if (usedPorts.has(nextPort) || nextPort > 65535) {
            return { entries: [], adjustedPortCount: 0, error: t('access.inbounds.importPortExhausted') }
          }
          cloned.port = nextPort
          adjustedPortCount += 1
        }
        usedPorts.add(cloned.port)
      }
      entries.push({ id: null, inbound: cloned })
    }
  }

  return { entries, adjustedPortCount, error: null }
})

async function onSubmitImportInbounds() {
  if (!overview.value || parsedImportPlan.value.entries.length === 0 || parsedImportPlan.value.error) return
  importingInbounds.value = true
  try {
    const edits: CatalogueEdit[] = parsedImportPlan.value.entries.map(({ id, inbound }) => ({
      kind: 'inbound',
      id,
      value: inbound,
    }))
    await commitEdits(edits, { baseRevision: overview.value.revision })
    const count = edits.length
    importModalOpen.value = false
    importJsonText.value = ''
    toast.success(t('access.inbounds.importSuccessToast', { count }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    importingInbounds.value = false
  }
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
        icon="upload"
        :disabled="busy || !overview"
        @click="openImportInboundsModal"
      >
        {{ t('access.inbounds.importJsonAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="download"
        :disabled="busy || parentRows.length === 0"
        @click="onExportAllInboundsJson"
      >
        {{ t('access.inbounds.exportJsonAction') }}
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
      :loading="overviewQuery.isPending.value || overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      show-progress
      @retry="refreshAll"
    >
      <div v-if="overview" class="nc-filter-toolbar">
        <DkField
          v-model="search"
          type="search"
          class="nc-filter-toolbar__search"
          :placeholder="t('access.inbounds.searchPlaceholder')"
          :aria-label="t('access.inbounds.searchPlaceholder')"
        />
        <div class="nc-filter-toolbar__controls">
          <DkSelect v-model="protocolFilter" :options="protocolFilterOptions" />
          <DkSelect v-model="statusFilter" :options="statusFilterOptions" />
        </div>
        <DkButton v-if="hasFilters" variant="text" size="sm" icon="rotate-ccw" @click="clearFilters">
          {{ t('access.common.resetFilters') }}
        </DkButton>
      </div>

      <DkDataTable
        v-if="overview"
        :rows="tableRows"
        :columns="columns"
        row-key="rowId"
        selectable
        :row-selectable="row => row.rowType === 'inbound'"
        :selected-keys="selectedRowIds"
        :select-all-label="t('access.inbounds.selectAllLabel')"
        :select-row-label="t('access.inbounds.selectRowLabel')"
        :row-height="66"
        :loading="overviewQuery.isFetching.value"
        :filtered="hasFilters"
        :empty-title="t('access.inbounds.emptyManagedTitle')"
        :empty-description="t('access.inbounds.emptyManagedDesc')"
        @update:selected-keys="onUpdateSelectedRowIds"
        @clear-filters="clearFilters"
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
              <strong class="nc-remark-title nc-ellipsis" :title="row.remark">{{ row.remark }}</strong>
              <div class="nc-inline-row nc-inline-row--wrap">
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
                <span
                  class="nc-muted nc-ellipsis"
                  :title="`${row.transport} · ${listenerShortLabel(row.listener)}${row.inbound.tag ? ` · ${row.inbound.tag}` : ''}`"
                >
                  {{ row.transport }} · {{ listenerShortLabel(row.listener) }}
                </span>
              </div>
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
              <code
                v-if="resolveHostSniDisplay(row.hostEntry.host, row)"
                class="nc-subrow-domain nc-ellipsis"
                :title="resolveHostSniDisplay(row.hostEntry.host, row)"
              >
                {{ resolveHostSniDisplay(row.hostEntry.host, row) }}
              </code>
              <span v-else class="nc-muted">
                {{ securityLabel(resolveHostEffectiveSecurity(row.hostEntry.host, row)) }}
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
          <div v-else-if="row.hostEntry" class="nc-inline-row">
            <code
              class="nc-mono"
              :title="`${row.hostEntry.host.addresses[0] ?? '-'}:${row.hostEntry.host.port}`"
            >
              {{ row.hostEntry.host.addresses[0] ?? '-' }}:{{ row.hostEntry.host.port }}
            </code>
            <DkBadge
              v-if="row.hostEntry.host.addresses.length > 1"
              tone="neutral"
              size="sm"
              class="nc-host-chip"
              :title="row.hostEntry.host.addresses.join(', ')"
            >
              {{ t('access.hosts.extraAddresses', { count: row.hostEntry.host.addresses.length - 1 }) }}
            </DkBadge>
          </div>
        </template>

        <template #cell-clients="{ row }">
          <DkPopover v-if="row.rowType === 'inbound' && row.clientsCount !== null" side="bottom" align="start">
            <template #trigger>
              <DkButton variant="text" size="sm" class="nc-client-trigger">
                <DkBadge
                  :tone="row.clientsCount > 0 ? 'info' : 'neutral'"
                  size="sm"
                >
                  {{ row.clientsLabel }}
                </DkBadge>
              </DkButton>
            </template>
            <div class="nc-client-popover">
              <div class="nc-client-popover__head">
                <strong>{{ t('access.inbounds.clientsPopoverTitle') }}</strong>
                <DkBadge tone="info" size="sm">{{ row.eligibleClients.length }}</DkBadge>
              </div>
              <div v-if="row.eligibleClients.length > 0" class="nc-client-popover__list">
                <div v-for="client in row.eligibleClients" :key="client.id" class="nc-client-popover__item">
                  <span
                    class="nc-dot"
                    :class="client.online ? 'nc-dot--on' : 'nc-dot--off'"
                  />
                  <span class="nc-ellipsis">{{ client.username }} · {{ client.deviceLabel }}</span>
                </div>
              </div>
              <p v-else class="nc-muted">{{ t('access.inbounds.clientsPopoverEmpty') }}</p>
              <DkButton variant="text" size="sm" icon="users" @click="router.push('/access/clients')">
                {{ t('access.inbounds.manageClientsAction') }}
              </DkButton>
            </div>
          </DkPopover>
          <DkBadge
            v-else-if="row.rowType === 'inbound'"
            tone="neutral"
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
            <DkActionMenu
              :label="t('access.inbounds.moreActionsLabel')"
              :items="inboundMoreItems()"
              @select="id => onInboundMoreAction(row, id)"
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
      <DkStickyActionBar
        :visible="selectedParentRows.length > 0"
        :summary="t('access.inbounds.batchSelectedSummary', { count: selectedParentRows.length })"
      >
        <template #actions>
          <DkButton
            variant="tonal"
            size="sm"
            icon="link"
            :disabled="busy"
            @click="openBatchShareInbounds"
          >
            {{ t('access.inbounds.batchShareAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="download"
            :disabled="busy"
            @click="onExportSelectedInboundsJson"
          >
            {{ t('access.inbounds.exportJsonAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="check"
            :disabled="busy"
            @click="onBatchSetEnabled(true)"
          >
            {{ t('access.inbounds.batchEnableAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="pause"
            :disabled="busy"
            @click="onBatchSetEnabled(false)"
          >
            {{ t('access.inbounds.batchDisableAction') }}
          </DkButton>
          <DkButton
            variant="danger"
            size="sm"
            icon="trash"
            :disabled="busy"
            @click="requestBatchDelete"
          >
            {{ t('access.inbounds.batchDeleteAction') }}
          </DkButton>
          <DkButton
            variant="text"
            size="sm"
            :disabled="busy"
            @click="clearSelection"
          >
            {{ t('access.inbounds.batchClearSelection') }}
          </DkButton>
        </template>
      </DkStickyActionBar>
    </DkAsyncBoundary>

    <DkBatchTaskBar
      :task="batchTask"
      :dismiss-label="t('access.common.close')"
      @dismiss="batchTask = null"
    />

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

    <DkDialog
      :open="importModalOpen"
      :title="t('access.inbounds.importModalTitle')"
      size="lg"
      @update:open="v => { importModalOpen = v }"
    >
      <div class="nc-import-dialog">
        <div class="nc-import-toolbar">
          <input
            ref="importFileInputRef"
            type="file"
            accept=".json,application/json"
            class="nc-hidden-file"
            @change="onImportFileSelected"
          >
          <DkButton
            variant="tonal"
            size="sm"
            icon="upload"
            :disabled="importingInbounds"
            @click="importFileInputRef?.click()"
          >
            {{ t('access.inbounds.importLoadFileAction') }}
          </DkButton>
          <div class="nc-import-badges">
            <DkBadge
              v-if="parsedImportPlan.entries.length > 0 && !parsedImportPlan.error"
              tone="success"
              size="sm"
            >
              {{ t('access.inbounds.importParsedCount', { count: parsedImportPlan.entries.length }) }}
            </DkBadge>
            <DkBadge
              v-if="parsedImportPlan.adjustedPortCount > 0 && !parsedImportPlan.error"
              tone="info"
              size="sm"
            >
              {{ t('access.inbounds.importPortsAdjustedBadge', { count: parsedImportPlan.adjustedPortCount }) }}
            </DkBadge>
          </div>
        </div>

        <DkSegmentedControl
          :model-value="importMode"
          :label="t('access.inbounds.importModeLabel')"
          :options="importModeOptions"
          @update:model-value="v => { importMode = v as InboundImportMode }"
        />

        <DkBanner
          v-if="parsedImportPlan.error"
          tone="danger"
          :title="parsedImportPlan.error"
        />

        <DkField
          v-model="importJsonText"
          type="textarea"
          :rows="10"
          :label="t('access.inbounds.importJsonLabel')"
          :placeholder="t('access.inbounds.importJsonPlaceholder')"
          :supporting-text="t('access.inbounds.importJsonHint')"
        />
      </div>
      <template #footer>
        <DkButton variant="text" :disabled="importingInbounds" @click="importModalOpen = false">
          {{ t('access.common.cancel') }}
        </DkButton>
        <DkButton
          variant="filled"
          icon="upload"
          :loading="importingInbounds"
          :disabled="parsedImportPlan.entries.length === 0 || Boolean(parsedImportPlan.error)"
          @click="onSubmitImportInbounds"
        >
          {{ t('access.inbounds.importSubmitAction', { count: parsedImportPlan.entries.length }) }}
        </DkButton>
      </template>
    </DkDialog>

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

    <DkConfirmDangerDialog
      :open="batchDeleteOpen"
      :title="t('access.inbounds.batchDeleteTitle')"
      :description="t('access.inbounds.batchDeleteDesc', { count: selectedParentRows.length })"
      confirm-keyword="delete"
      :require-reason="false"
      :confirm-label="t('access.inbounds.batchDeleteAction')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { batchDeleteOpen = v }"
      @confirm="onConfirmBatchDelete"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-filter-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  min-width: 0;
  padding: 10px 14px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
}
.nc-filter-toolbar__search {
  flex: 1 1 220px;
  min-width: min(100%, 11rem);
  max-width: 340px;
}
.nc-filter-toolbar__controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.nc-remark-cell,
.nc-subrow-cell {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
}
.nc-subrow-cell {
  padding-inline-start: 18px;
}
.nc-subrow-icon {
  color: var(--md-sys-color-on-surface-variant);
  flex-shrink: 0;
}
.nc-remark-title {
  font-size: var(--dk-text-sm);
  line-height: 1.3;
}
.nc-subrow-title {
  font-weight: var(--dk-weight-medium);
  font-size: var(--dk-text-sm);
}
.nc-subrow-domain {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-expand-spacer {
  display: inline-block;
  width: 28px;
  flex-shrink: 0;
}
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  overflow: hidden;
}
.nc-inline-row {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: nowrap;
  min-width: 0;
}
.nc-inline-row--wrap {
  flex-wrap: wrap;
}
.nc-host-chip {
  cursor: pointer;
  flex-shrink: 0;
}
.nc-client-trigger {
  border: 0;
  background: transparent;
  padding: 0;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
}
.nc-client-popover {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-client-popover__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: var(--dk-text-xs);
}
.nc-client-popover__list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-block-size: 180px;
  overflow-y: auto;
}
.nc-client-popover__item {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: var(--dk-text-xs);
  min-width: 0;
}
.nc-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  flex-shrink: 0;
}
.nc-dot--on {
  background: var(--dk-color-success, #22c55e);
}
.nc-dot--off {
  background: var(--md-sys-color-outline);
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
  justify-content: space-between;
  gap: 4px;
  width: 100%;
  min-width: 0;
  white-space: nowrap;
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
.nc-import-dialog {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.nc-import-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-import-badges {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.nc-hidden-file {
  display: none;
}
</style>
