<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkBatchTaskBar,
  DkButton,
  DkConfirmDangerDialog,
  DkCopyable,
  DkDataTable,
  DkDialog,
  DkField,
  DkIcon,
  DkIconButton,
  DkQrCode,
  DkSection,
  DkSelect,
  DkSettingRow,
  DkSpinner,
  DkStickyActionBar,
  DkSwitch,
  DkTrafficPill,
  DkWorkPage,
  useToast,
  type DkBatchTaskSummary,
  type DkSelectOption,
  type DkTableColumn,
} from '~/ui'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  fetchDeviceLinks,
  fetchDeviceProfile,
  fetchProxyAccess,
  fetchProxyAccessExport,
  fetchShareLinks,
  runProxyAccessAction,
  type DeviceLinksResponse,
  type ProxyAccountSummary,
  type ProxyDeviceSummary,
  type ShareLinksResponse,
} from '../../api/accessApi.ts'
import ClientBulkAddDialog from '../../components/ClientBulkAddDialog.vue'
import ClientDetailModal from '../../components/ClientDetailModal.vue'
import ClientEditorDrawer, { type ClientEditorSubmitPayload } from '../../components/ClientEditorDrawer.vue'
import {
  useAccessCatalogueMutations,
  useCatalogueOverviewQuery,
} from '../../composables/useAccessCatalogue.ts'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const queryClient = useQueryClient()
const { resetStats } = useAccessCatalogueMutations()

const query = useScopedQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: fetchProxyAccess,
})

const catalogueQuery = useCatalogueOverviewQuery()

const payload = computed(() => query.data.value?.data)
const accounts = computed<ProxyAccountSummary[]>(() => payload.value?.accounts ?? [])
const devices = computed<ProxyDeviceSummary[]>(() => payload.value?.devices ?? [])
const availableInbounds = computed(() =>
  Object.entries(catalogueQuery.data.value?.catalogue.inbounds ?? {}).map(([id, inbound]) => ({ id, inbound })),
)
const availableGroups = computed(() =>
  Object.entries(catalogueQuery.data.value?.catalogue.groups ?? {}).map(([id, group]) => ({ id, group })),
)

const devicesByAccount = computed(() => {
  const map = new Map<string, ProxyDeviceSummary[]>()
  for (const dev of devices.value) {
    const list = map.get(dev.account_id)
    if (list) list.push(dev)
    else map.set(dev.account_id, [dev])
  }
  return map
})

const search = ref('')
type ClientStatusPill = '' | 'active' | 'disabled' | 'quota_exceeded' | 'soon'
type ClientSortKey = 'newest' | 'alpha' | 'traffic' | 'devices' | 'expiring'
const statusFilter = ref<ClientStatusPill>('')
const sortBy = ref<ClientSortKey>('newest')
const expandedAccountIds = ref<string[]>([])
const detailModalAccount = ref<ProxyAccountSummary | null>(null)
const selectedRowIds = ref<string[]>([])
const batchDeleteOpen = ref(false)
const batchTask = ref<DkBatchTaskSummary | null>(null)
const bulkAddOpen = ref(false)

// Import JSON modal state
const importModalOpen = ref(false)
const importJsonText = ref('')
const importingAccounts = ref(false)
const importFileInputRef = ref<HTMLInputElement | null>(null)

const SOON_WINDOW_SECS = 7 * 86_400

function isExpiringSoon(acct: ProxyAccountSummary): boolean {
  if (!acct.expires_at) return false
  const diff = acct.expires_at - Math.floor(Date.now() / 1000)
  return diff <= SOON_WINDOW_SECS
}

const statusCounts = computed(() => {
  let active = 0
  let disabled = 0
  let quotaExceeded = 0
  let soon = 0
  for (const acct of accounts.value) {
    const eff = resolveEffectiveStatus(acct)
    if (eff === 'active') active += 1
    else if (eff === 'disabled') disabled += 1
    else if (eff === 'quota_exceeded') quotaExceeded += 1
    if (eff === 'expired' || isExpiringSoon(acct)) soon += 1
  }
  return {
    all: accounts.value.length,
    active,
    disabled,
    quota_exceeded: quotaExceeded,
    soon,
  }
})

const statusPills = computed<Array<{ value: ClientStatusPill; label: string; count: number }>>(() => [
  { value: '', label: t('access.clients.filterStatusAll'), count: statusCounts.value.all },
  { value: 'active', label: t('access.clients.filterStatusEnabled'), count: statusCounts.value.active },
  { value: 'disabled', label: t('access.clients.filterStatusDisabled'), count: statusCounts.value.disabled },
  { value: 'quota_exceeded', label: t('access.clients.filterStatusDepleted'), count: statusCounts.value.quota_exceeded },
  { value: 'soon', label: t('access.clients.filterStatusSoon'), count: statusCounts.value.soon },
])

const sortOptions = computed<DkSelectOption[]>(() => [
  { value: 'newest', label: t('access.clients.sortNewest') },
  { value: 'alpha', label: t('access.clients.sortAlpha') },
  { value: 'traffic', label: t('access.clients.sortTraffic') },
  { value: 'devices', label: t('access.clients.sortDevices') },
  { value: 'expiring', label: t('access.clients.sortExpiring') },
])

const hasFilters = computed(() => Boolean(search.value.trim() || statusFilter.value))

function clearFilters() {
  search.value = ''
  statusFilter.value = ''
}

interface ClientTableRow extends Record<string, unknown> {
  rowId: string
  rowType: 'account' | 'device'
  account: ProxyAccountSummary
  accountDevices: ProxyDeviceSummary[]
  device?: ProxyDeviceSummary
}

const filteredAccounts = computed<ProxyAccountSummary[]>(() => {
  const q = search.value.trim().toLowerCase()
  const filtered = accounts.value.filter((acct) => {
    const eff = resolveEffectiveStatus(acct)
    if (statusFilter.value === 'soon') {
      if (eff !== 'expired' && !isExpiringSoon(acct)) return false
    } else if (statusFilter.value && eff !== statusFilter.value) {
      return false
    }
    if (!q) return true
    const acctDevs = devicesByAccount.value.get(acct.id) ?? []
    const groupNames = (acct.groups ?? [])
      .map(gid => catalogueQuery.data.value?.catalogue.groups[gid]?.name ?? '')
      .join(' ')
    const haystack = [
      acct.username,
      acct.uuid ?? '',
      acct.sub_id ?? '',
      groupNames,
      ...acctDevs.map(d => `${d.label} ${d.id}`),
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(q)
  })

  return filtered.toSorted((a, b) => {
    if (sortBy.value === 'alpha') {
      return a.username.localeCompare(b.username)
    }
    if (sortBy.value === 'traffic') {
      const ta = (a.used_up_bytes ?? 0) + (a.used_down_bytes ?? 0)
      const tb = (b.used_up_bytes ?? 0) + (b.used_down_bytes ?? 0)
      return tb - ta
    }
    if (sortBy.value === 'devices') {
      return (b.device_count ?? 0) - (a.device_count ?? 0)
    }
    if (sortBy.value === 'expiring') {
      const ea = a.expires_at ?? Number.MAX_SAFE_INTEGER
      const eb = b.expires_at ?? Number.MAX_SAFE_INTEGER
      return ea - eb
    }
    return 0
  })
})

const tableRows = computed<ClientTableRow[]>(() => {
  const expanded = new Set(expandedAccountIds.value)
  const out: ClientTableRow[] = []
  for (const acct of filteredAccounts.value) {
    const acctDevs = devicesByAccount.value.get(acct.id) ?? []
    out.push({
      rowId: `acct:${acct.id}`,
      rowType: 'account',
      account: acct,
      accountDevices: acctDevs,
    })
    if (expanded.has(acct.id)) {
      for (const dev of acctDevs) {
        out.push({
          rowId: `dev:${dev.id}`,
          rowType: 'device',
          account: acct,
          accountDevices: acctDevs,
          device: dev,
        })
      }
    }
  }
  return out
})

const accountRowMap = computed(() => {
  const map = new Map<string, ProxyAccountSummary>()
  for (const acct of accounts.value) {
    map.set(`acct:${acct.id}`, acct)
  }
  return map
})

watch(accounts, () => {
  const valid = selectedRowIds.value.filter(id => accountRowMap.value.has(id))
  if (valid.length !== selectedRowIds.value.length) {
    selectedRowIds.value = valid
  }
})

const selectedAccounts = computed<ProxyAccountSummary[]>(() =>
  selectedRowIds.value
    .map(id => accountRowMap.value.get(id))
    .filter((acct): acct is ProxyAccountSummary => Boolean(acct)),
)

function onUpdateSelectedRowIds(keys: string[]) {
  selectedRowIds.value = keys.filter(id => accountRowMap.value.has(id))
}

function clearSelection() {
  selectedRowIds.value = []
}

const parsedImportState = computed<{
  accounts: Record<string, unknown>[]
  error: string | null
}>(() => {
  const raw = importJsonText.value.trim()
  if (!raw) return { accounts: [], error: null }
  try {
    const parsed: unknown = JSON.parse(raw)
    let list: unknown
    if (Array.isArray(parsed)) {
      list = parsed
    } else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).accounts)) {
      list = (parsed as Record<string, unknown>).accounts
    } else {
      return { accounts: [], error: t('access.clients.importInvalidJson') }
    }
    if (!Array.isArray(list) || list.some(item => !item || typeof item !== 'object' || Array.isArray(item))) {
      return { accounts: [], error: t('access.clients.importInvalidJson') }
    }
    if (list.length === 0 || list.length > 50) {
      return { accounts: [], error: t('access.clients.importRangeError', { count: list.length }) }
    }
    return { accounts: list as Record<string, unknown>[], error: null }
  } catch {
    return { accounts: [], error: t('access.clients.importInvalidJson') }
  }
})

// Responsive column fit: hide secondary `devices` column on narrow desktop (<=1180px)
// and pin `actions` sticky-right so `启用` and `操作` are never clipped at 1015px–1440px.
const isCompactViewport = ref(
  typeof window !== 'undefined' ? window.matchMedia('(max-width: 1180px)').matches : false,
)
let compactMql: MediaQueryList | null = null
function onCompactMediaChange(ev: MediaQueryListEvent) {
  isCompactViewport.value = ev.matches
}
onMounted(() => {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
  compactMql = window.matchMedia('(max-width: 1180px)')
  isCompactViewport.value = compactMql.matches
  compactMql.addEventListener('change', onCompactMediaChange)
})
onBeforeUnmount(() => {
  compactMql?.removeEventListener('change', onCompactMediaChange)
})

const columns = computed<DkTableColumn<ClientTableRow>[]>(() => {
  const cols: DkTableColumn<ClientTableRow>[] = [
    { key: 'enabled', label: t('access.clients.colEnabled'), width: '52px', align: 'center' },
    { key: 'account', label: t('access.clients.colAccount'), minWidth: '136px' },
    { key: 'status', label: t('access.clients.colStatus'), width: '76px' },
    { key: 'traffic', label: t('access.clients.colTrafficQuota'), width: '148px' },
    { key: 'expiry', label: t('access.clients.colExpiry'), width: '84px' },
  ]
  if (!isCompactViewport.value) {
    cols.push({ key: 'devices', label: t('access.clients.colDevices'), width: '104px' })
  }
  cols.push({ key: 'actions', label: t('access.clients.colActions'), width: '148px', align: 'right', sticky: 'right' })
  return cols
})

const hasActiveClients = computed(() =>
  accounts.value.length > 0 || devices.value.some(d => d.active),
)

const portalBadgeTone = computed<'success' | 'neutral'>(() =>
  payload.value?.enabled ? 'success' : 'neutral',
)

const portalBadgeLabel = computed(() =>
  payload.value?.enabled
    ? t('access.clients.portalRunningBadge')
    : t('access.clients.portalOptionalOffBadge'),
)

function formatHumanTtl(seconds?: number | null): string {
  const s = seconds ?? 604800
  if (s >= 86_400 && s % 86_400 === 0) {
    return t('access.clients.ttlShortDays', { count: Math.round(s / 86_400) })
  }
  if (s >= 3_600 && s % 3_600 === 0) {
    return t('access.clients.ttlShortHours', { count: Math.round(s / 3_600) })
  }
  if (s >= 60 && s % 60 === 0) {
    return t('access.clients.ttlShortMinutes', { count: Math.round(s / 60) })
  }
  return t('access.clients.ttlShortSeconds', { count: s })
}

const busy = ref(false)
const togglingAccountId = ref<string | null>(null)
const exportingAccounts = ref(false)

// Account create/edit drawer state
const accountDrawerOpen = ref(false)
const editingAccount = ref<ProxyAccountSummary | null>(null)

const deviceDialogAccount = ref<ProxyAccountSummary | null>(null)
const newDeviceLabel = ref('')

const linksDialogData = ref<DeviceLinksResponse['data'] | null>(null)
const deviceShareLinks = ref<ShareLinksResponse | null>(null)
const deviceShareLoading = ref(false)

const deleteAccountTarget = ref<ProxyAccountSummary | null>(null)
const revokeDeviceTarget = ref<ProxyDeviceSummary | null>(null)

function resolveEffectiveStatus(acct: ProxyAccountSummary): string {
  if (acct.effective_status) {
    return acct.effective_status === 'over_quota' ? 'quota_exceeded' : acct.effective_status
  }
  if (acct.disabled) return 'disabled'
  const nowSec = Math.floor(Date.now() / 1000)
  if (acct.expires_at && acct.expires_at <= nowSec) return 'expired'
  const used = (acct.used_up_bytes ?? 0) + (acct.used_down_bytes ?? 0)
  if (acct.quota_bytes && acct.quota_bytes > 0 && used >= acct.quota_bytes) return 'quota_exceeded'
  return 'active'
}

function statusBadgeTone(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'active') return 'success'
  if (status === 'expired') return 'warning'
  if (status === 'quota_exceeded' || status === 'over_quota') return 'danger'
  return 'neutral'
}

function statusLabel(status: string): string {
  if (status === 'active') return t('access.clients.statusActive')
  if (status === 'expired') return t('access.clients.statusExpired')
  if (status === 'quota_exceeded' || status === 'over_quota') return t('access.clients.statusOverQuota')
  return t('access.clients.statusDisabled')
}

function formatExpiryCountdown(expiresAt?: number | null): { text: string; tone: 'neutral' | 'warning' | 'danger' } {
  if (!expiresAt) return { text: t('access.clients.expiryNever'), tone: 'neutral' }
  const diffSec = expiresAt - Math.floor(Date.now() / 1000)
  if (diffSec <= 0) return { text: t('access.clients.statusExpired'), tone: 'danger' }
  const days = Math.floor(diffSec / 86_400)
  const hours = Math.floor((diffSec % 86_400) / 3_600)
  if (days >= 7) return { text: t('access.clients.expiryDaysLeft', { days }), tone: 'neutral' }
  if (days >= 1) return { text: t('access.clients.expiryDaysLeft', { days }), tone: 'warning' }
  return { text: t('access.clients.expiryHoursLeft', { hours: Math.max(1, hours) }), tone: 'warning' }
}

function formatLastActive(ts?: number | null): string {
  if (!ts) return t('access.clients.lastActiveNever')
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000) - ts)
  if (diffSec < 60) return t('access.clients.lastActiveJustNow')
  if (diffSec < 3_600) return t('access.clients.lastActiveMinutes', { count: Math.floor(diffSec / 60) })
  if (diffSec < 86_400) return t('access.clients.lastActiveHours', { count: Math.floor(diffSec / 3_600) })
  return t('access.clients.lastActiveDays', { count: Math.floor(diffSec / 86_400) })
}

function isExpanded(accountId: string): boolean {
  return expandedAccountIds.value.includes(accountId)
}

function toggleExpand(accountId: string) {
  if (expandedAccountIds.value.includes(accountId)) {
    expandedAccountIds.value = expandedAccountIds.value.filter(id => id !== accountId)
  } else {
    expandedAccountIds.value = [...expandedAccountIds.value, accountId]
  }
}

async function refresh() {
  await queryClient.invalidateQueries({ queryKey: ['nodectl', 'proxy-access'] })
}

function openCreateAccount() {
  editingAccount.value = null
  accountDrawerOpen.value = true
}

function openEditAccount(acct: ProxyAccountSummary) {
  editingAccount.value = acct
  accountDrawerOpen.value = true
}

async function onExportAccountsJson() {
  exportingAccounts.value = true
  try {
    const res = await fetchProxyAccessExport()
    const payloadJson = JSON.stringify(res.data, null, 2)
    const blob = new Blob([payloadJson], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const stamp = new Date().toISOString().replace(/[:.]/g, '-')
    const link = document.createElement('a')
    link.href = url
    link.download = `nodectl-accounts-${stamp}.json`
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    toast.success(t('access.clients.exportAccountsToast', { count: res.data.accounts.length }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    exportingAccounts.value = false
  }
}

async function toggleGateway() {
  if (!payload.value) return
  busy.value = true
  try {
    const nextAction = payload.value.enabled ? 'disable' : 'enable'
    await runProxyAccessAction({ action: nextAction, payload: {} })
    toast.success(t('access.clients.gatewayToggledToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onSaveAccount(form: ClientEditorSubmitPayload) {
  busy.value = true
  try {
    if (form.isEdit && form.id) {
      const updatePayload: Record<string, unknown> = {
        id: form.id,
        username: form.username,
        auth_mode: form.auth_mode,
        disabled: form.disabled,
        device_limit: form.device_limit,
        uuid: form.uuid,
        flow: form.flow,
        clear_flow: Boolean(form.clear_flow),
        limit_ip: form.limit_ip,
        start_after_first_use: form.start_after_first_use,
        reset_cycle: form.reset_cycle,
        quota_bytes: form.quota_bytes,
        expires_at: form.expires_at,
        clear_expires_at: Boolean(form.clear_expires_at),
        inbounds: form.inbounds,
        groups: form.groups,
        external_links: form.external_links,
      }
      if (form.password) {
        updatePayload.password = form.password
      }
      if (form.rotate_sub_id) {
        updatePayload.rotate_sub_id = true
      } else if (form.sub_id) {
        updatePayload.sub_id = form.sub_id
      }
      await runProxyAccessAction({
        action: 'update_account',
        payload: updatePayload,
      })
      toast.success(t('access.clients.accountUpdatedToast', { username: form.username }))
    } else {
      const createPayload: Record<string, unknown> = {
        username: form.username,
        auth_mode: form.auth_mode,
        device_limit: form.device_limit,
        uuid: form.uuid,
        flow: form.flow,
        limit_ip: form.limit_ip,
        start_after_first_use: form.start_after_first_use,
        reset_cycle: form.reset_cycle,
        quota_bytes: form.quota_bytes,
        expires_at: form.expires_at,
        inbounds: form.inbounds,
        groups: form.groups,
        external_links: form.external_links,
      }
      if (form.password) {
        createPayload.password = form.password
      }
      if (form.protocol_password) {
        createPayload.protocol_password = form.protocol_password
      }
      if (form.sub_id) {
        createPayload.sub_id = form.sub_id
      }
      await runProxyAccessAction({
        action: 'create_account',
        payload: createPayload,
      })
      toast.success(t('access.clients.accountCreatedToast'))
    }
    accountDrawerOpen.value = false
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onToggleAccountEnabled(acct: ProxyAccountSummary, nextEnabled: boolean) {
  if (togglingAccountId.value || busy.value) return
  togglingAccountId.value = acct.id
  try {
    await runProxyAccessAction({
      action: 'update_account',
      payload: {
        id: acct.id,
        disabled: !nextEnabled,
      },
    })
    toast.success(
      nextEnabled
        ? t('access.clients.accountEnabledToast', { username: acct.username })
        : t('access.clients.accountDisabledToast', { username: acct.username }),
    )
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    togglingAccountId.value = null
  }
}

async function onResetAccountTraffic(acct: ProxyAccountSummary) {
  const acctDevs = devicesByAccount.value.get(acct.id) ?? []
  const resetKeys = [...acctDevs.map(d => d.id), ...(acct.uuid ? [`client:${acct.uuid}`] : [])]
  if (resetKeys.length === 0) {
    toast.info(t('access.clients.resetTrafficNoDevices'))
    return
  }
  busy.value = true
  try {
    await resetStats({ account_devices: resetKeys })
    toast.success(t('access.clients.accountTrafficResetToast', { username: acct.username }))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onRegisterDevice() {
  if (!deviceDialogAccount.value) return
  busy.value = true
  try {
    const accountId = deviceDialogAccount.value.id
    await runProxyAccessAction({
      action: 'register_device',
      payload: {
        account_id: accountId,
        label: newDeviceLabel.value.trim(),
      },
    })
    deviceDialogAccount.value = null
    newDeviceLabel.value = ''
    if (!expandedAccountIds.value.includes(accountId)) {
      expandedAccountIds.value = [...expandedAccountIds.value, accountId]
    }
    toast.success(t('access.clients.deviceRegisteredToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onCopyDeviceSubUrl(deviceId: string) {
  busy.value = true
  try {
    const res = await fetchDeviceLinks(deviceId)
    const subUrl = res.data.mihomo_weighted_url || res.data.url
    await navigator.clipboard.writeText(subUrl)
    toast.success(t('access.clients.subUrlCopiedToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onShowDeviceLinks(deviceId: string) {
  busy.value = true
  deviceShareLinks.value = null
  deviceShareLoading.value = true
  try {
    const res = await fetchDeviceLinks(deviceId)
    linksDialogData.value = res.data
    try {
      deviceShareLinks.value = await fetchShareLinks({
        device_id: deviceId,
        include_qr: false,
      })
    } catch {
      deviceShareLinks.value = null
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
    deviceShareLoading.value = false
  }
}

async function copyDeviceBundle() {
  const bundle = deviceShareLinks.value?.bundle_base64
  if (!bundle) return
  try {
    await navigator.clipboard.writeText(bundle)
    toast.success(t('access.shareLinks.bundleCopiedToast', { count: deviceShareLinks.value?.links.length ?? 0 }))
  } catch (err) {
    reportApiErrorToast(err)
  }
}

async function onDownloadDeviceProfile(deviceId: string, format: 'mihomo-weighted' | 'xray') {
  busy.value = true
  try {
    const res = await fetchDeviceProfile(deviceId, format)
    const blob = new Blob([res.data.content], { type: res.data.content_type })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = res.data.filename
    a.click()
    URL.revokeObjectURL(url)
    toast.success(t('access.export.exportedToast', { filename: res.data.filename }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmDeleteAccount() {
  if (!deleteAccountTarget.value) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'delete_account',
      payload: { id: deleteAccountTarget.value.id },
    })
    deleteAccountTarget.value = null
    toast.success(t('access.clients.accountDeletedToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmRevokeDevice() {
  if (!revokeDeviceTarget.value) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'revoke_device',
      payload: { device_id: revokeDeviceTarget.value.id },
    })
    revokeDeviceTarget.value = null
    toast.success(t('access.clients.deviceRevokedToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

let batchAlive = true
onBeforeUnmount(() => {
  batchAlive = false
})

function isAuthOrStepUpAbort(err: unknown): boolean {
  const status = (err as { status?: number; statusCode?: number; response?: { status?: number } })
  const code = status?.status ?? status?.statusCode ?? status?.response?.status
  return code === 401 || code === 403
}

async function onBatchSetEnabled(nextEnabled: boolean) {
  const targets = [...selectedAccounts.value]
  if (targets.length === 0) return
  const taskId = `clients-batch-${nextEnabled ? 'enable' : 'disable'}-${Date.now()}`
  const taskLabel = nextEnabled
    ? t('access.clients.batchEnableTaskLabel', { count: targets.length })
    : t('access.clients.batchDisableTaskLabel', { count: targets.length })
  batchTask.value = {
    id: taskId,
    label: taskLabel,
    total: targets.length,
    succeeded: 0,
    failed: 0,
    status: 'running',
  }
  busy.value = true
  let succeeded = 0
  let failed = 0
  const failedIds: string[] = []
  try {
    for (const acct of targets) {
      if (!batchAlive) break
      try {
        await runProxyAccessAction({
          action: 'update_account',
          payload: { id: acct.id, disabled: !nextEnabled },
        })
        succeeded += 1
      } catch (err) {
        failed += 1
        failedIds.push(acct.id)
        reportApiErrorToast(err)
        if (isAuthOrStepUpAbort(err)) break
      }
      if (!batchAlive) break
      batchTask.value = {
        id: taskId,
        label: taskLabel,
        total: targets.length,
        succeeded,
        failed,
        status: 'running',
      }
    }
    if (!batchAlive) return
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: targets.length,
      succeeded,
      failed,
      status: 'completed',
    }
    if (succeeded > 0) {
      toast.success(
        nextEnabled
          ? t('access.clients.batchEnabledToast', { count: succeeded })
          : t('access.clients.batchDisabledToast', { count: succeeded }),
      )
      selectedRowIds.value = failedIds
      await refresh()
    }
  } finally {
    if (batchAlive) busy.value = false
  }
}

async function onBatchResetTraffic() {
  const targets = [...selectedAccounts.value]
  if (targets.length === 0) return
  const resetKeys: string[] = []
  for (const acct of targets) {
    const acctDevs = devicesByAccount.value.get(acct.id) ?? []
    for (const dev of acctDevs) {
      resetKeys.push(dev.id)
    }
    if (acct.uuid) {
      resetKeys.push(`client:${acct.uuid}`)
    }
  }
  if (resetKeys.length === 0) {
    toast.info(t('access.clients.resetTrafficNoDevices'))
    return
  }
  const taskId = `clients-batch-reset-${Date.now()}`
  const taskLabel = t('access.clients.batchResetTrafficTaskLabel', { count: targets.length })
  batchTask.value = {
    id: taskId,
    label: taskLabel,
    total: targets.length,
    succeeded: 0,
    failed: 0,
    status: 'running',
  }
  busy.value = true
  try {
    await resetStats({ account_devices: resetKeys })
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: targets.length,
      succeeded: targets.length,
      failed: 0,
      status: 'completed',
    }
    selectedRowIds.value = []
    toast.success(t('access.clients.batchTrafficResetToast', { count: targets.length }))
    await refresh()
  } catch (err) {
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: targets.length,
      succeeded: 0,
      failed: targets.length,
      status: 'completed',
    }
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmBatchDelete() {
  const targets = [...selectedAccounts.value]
  if (targets.length === 0) return
  const taskId = `clients-batch-delete-${Date.now()}`
  const taskLabel = t('access.clients.batchDeleteTaskLabel', { count: targets.length })
  batchTask.value = {
    id: taskId,
    label: taskLabel,
    total: targets.length,
    succeeded: 0,
    failed: 0,
    status: 'running',
  }
  busy.value = true
  let succeeded = 0
  let failed = 0
  const failedIds: string[] = []
  try {
    for (const acct of targets) {
      if (!batchAlive) break
      try {
        await runProxyAccessAction({
          action: 'delete_account',
          payload: { id: acct.id },
        })
        succeeded += 1
      } catch (err) {
        failed += 1
        failedIds.push(acct.id)
        reportApiErrorToast(err)
        if (isAuthOrStepUpAbort(err)) break
      }
      if (!batchAlive) break
      batchTask.value = {
        id: taskId,
        label: taskLabel,
        total: targets.length,
        succeeded,
        failed,
        status: 'running',
      }
    }
    if (!batchAlive) return
    batchTask.value = {
      id: taskId,
      label: taskLabel,
      total: targets.length,
      succeeded,
      failed,
      status: 'completed',
    }
    batchDeleteOpen.value = false
    if (succeeded > 0) {
      selectedRowIds.value = failedIds
      toast.success(t('access.clients.batchDeletedToast', { count: succeeded }))
      await refresh()
    }
  } finally {
    if (batchAlive) busy.value = false
  }
}

function openImportModal() {
  importJsonText.value = ''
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

async function onSubmitImportJson() {
  if (parsedImportState.value.accounts.length === 0 || parsedImportState.value.error) return
  importingAccounts.value = true
  try {
    const res = await runProxyAccessAction({
      action: 'batch_import',
      payload: {
        accounts: parsedImportState.value.accounts,
      },
    })
    const count = res.data.created_count ?? parsedImportState.value.accounts.length
    importModalOpen.value = false
    importJsonText.value = ''
    toast.success(t('access.clients.importSuccessToast', { count }))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    importingAccounts.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('access.clients.title')" :description="t('access.clients.description')" wide>
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreateAccount">
        {{ t('access.clients.createAccountAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="users"
        :disabled="busy"
        @click="bulkAddOpen = true"
      >
        {{ t('access.clients.bulk.openAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="upload"
        :disabled="busy"
        @click="openImportModal"
      >
        {{ t('access.clients.importAccountsAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="download"
        :loading="exportingAccounts"
        :disabled="busy"
        @click="onExportAccountsJson"
      >
        {{ t('access.clients.exportAccountsAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <div class="nc-status-pills" role="group" :aria-label="t('access.clients.colStatus')">
        <DkButton
          v-for="pill in statusPills"
          :key="pill.value || 'all'"
          :variant="statusFilter === pill.value ? 'tonal' : 'text'"
          size="sm"
          :aria-pressed="statusFilter === pill.value"
          @click="statusFilter = pill.value"
        >
          <span>{{ pill.label }}</span>
          <DkBadge :tone="statusFilter === pill.value ? 'info' : 'neutral'" size="sm" class="dk-tabular">
            {{ pill.count }}
          </DkBadge>
        </DkButton>
      </div>

      <div class="nc-filter-toolbar">
        <DkField
          v-model="search"
          type="search"
          class="nc-filter-toolbar__search"
          :placeholder="t('access.clients.searchPlaceholder')"
          :aria-label="t('access.clients.searchPlaceholder')"
        />
        <DkSelect
          v-model="sortBy"
          :options="sortOptions"
          :label="t('access.clients.sortLabel')"
          inline
        />
        <DkButton v-if="hasFilters" variant="text" size="sm" icon="rotate-ccw" @click="clearFilters">
          {{ t('access.common.resetFilters') }}
        </DkButton>
      </div>

      <DkDataTable
        :rows="tableRows"
        :columns="columns"
        row-key="rowId"
        selectable
        :row-selectable="row => row.rowType === 'account'"
        :selected-keys="selectedRowIds"
        :select-all-label="t('access.clients.selectAllLabel')"
        :select-row-label="t('access.clients.selectRowLabel')"
        :row-height="60"
        :loading="query.isFetching.value"
        :filtered="hasFilters"
        :empty-title="t('access.clients.emptyTitle')"
        :empty-description="t('access.clients.emptyDesc')"
        @update:selected-keys="onUpdateSelectedRowIds"
        @clear-filters="clearFilters"
      >
        <template #cell-enabled="{ row }">
          <DkSwitch
            v-if="row.rowType === 'account'"
            :model-value="!row.account.disabled"
            :disabled="busy || togglingAccountId === row.account.id"
            :aria-label="row.account.username"
            @update:model-value="val => onToggleAccountEnabled(row.account, val)"
          />
          <span v-else class="nc-muted">—</span>
        </template>

        <template #cell-account="{ row }">
          <div v-if="row.rowType === 'account'" class="nc-account-cell">
            <DkIconButton
              v-if="row.accountDevices.length > 0"
              :icon="isExpanded(row.account.id) ? 'chevron-down' : 'chevron-right'"
              :label="t('access.clients.toggleDevicesExpand')"
              @click.stop="toggleExpand(row.account.id)"
            />
            <span v-else class="nc-expand-spacer" aria-hidden="true" />
            <span
              class="nc-online-dot"
              :class="(row.account.online_devices ?? 0) > 0 ? 'nc-online-dot--on' : 'nc-online-dot--off'"
              :title="(row.account.online_devices ?? 0) > 0 ? t('access.clients.onlineLabel') : t('access.clients.offlineLabel')"
            />
            <div class="nc-stack-cell">
              <strong class="nc-ellipsis" :title="row.account.username">{{ row.account.username }}</strong>
              <div v-if="row.account.groups?.length" class="nc-inline-row">
                <DkBadge
                  v-for="gid in row.account.groups"
                  :key="gid"
                  tone="info"
                  size="sm"
                >
                  {{ catalogueQuery.data.value?.catalogue.groups[gid]?.name ?? gid.slice(0, 8) }}
                </DkBadge>
              </div>
            </div>
          </div>
          <div v-else-if="row.device" class="nc-subrow-cell">
            <DkIcon name="corner-down-right" :size="14" class="nc-subrow-icon" />
            <span
              class="nc-online-dot"
              :class="row.device.online ? 'nc-online-dot--on' : 'nc-online-dot--off'"
            />
            <div class="nc-stack-cell">
              <div class="nc-inline-row">
                <span class="nc-subrow-title nc-ellipsis" :title="row.device.label || row.device.id">{{ row.device.label || row.device.id.slice(0, 8) }}</span>
                <DkBadge :tone="row.device.active ? 'info' : 'danger'" size="sm">
                  {{ row.device.active ? t('access.clients.deviceActive') : t('access.clients.deviceRevoked') }}
                </DkBadge>
              </div>
              <code class="nc-mono nc-muted">{{ row.device.id.slice(0, 8) }}</code>
            </div>
          </div>
        </template>

        <template #cell-status="{ row }">
          <DkBadge
            v-if="row.rowType === 'account'"
            :tone="statusBadgeTone(resolveEffectiveStatus(row.account))"
            size="sm"
          >
            {{ statusLabel(resolveEffectiveStatus(row.account)) }}
          </DkBadge>
          <span v-else-if="row.device" class="nc-muted">
            {{ formatLastActive(row.device.last_active_at) }}
          </span>
        </template>

        <template #cell-traffic="{ row }">
          <DkTrafficPill
            v-if="row.rowType === 'account'"
            :up-bytes="row.account.used_up_bytes ?? 0"
            :down-bytes="row.account.used_down_bytes ?? 0"
            :quota-bytes="row.account.quota_bytes ?? null"
            :online="(row.account.online_devices ?? 0) > 0"
            compact
          />
          <DkTrafficPill
            v-else-if="row.device"
            :up-bytes="row.device.used_up_bytes ?? 0"
            :down-bytes="row.device.used_down_bytes ?? 0"
            :online="Boolean(row.device.online)"
            compact
          />
        </template>

        <template #cell-expiry="{ row }">
          <template v-if="row.rowType === 'account'">
            <DkBadge
              v-if="formatExpiryCountdown(row.account.expires_at).tone !== 'neutral'"
              :tone="formatExpiryCountdown(row.account.expires_at).tone"
              size="sm"
            >
              {{ formatExpiryCountdown(row.account.expires_at).text }}
            </DkBadge>
            <span v-else class="nc-muted">{{ formatExpiryCountdown(row.account.expires_at).text }}</span>
          </template>
          <span v-else class="nc-muted">—</span>
        </template>

        <template #cell-devices="{ row }">
          <div v-if="row.rowType === 'account'" class="nc-devices-row">
            <DkBadge
              v-if="(row.account.auth_mode ?? 'direct') === 'direct'"
              tone="info"
              size="sm"
            >
              {{ t('access.clients.editor.authModeDirect') }}
            </DkBadge>
            <DkBadge v-else tone="neutral" size="sm">
              {{ row.account.device_count }} / {{ row.account.device_limit }}
            </DkBadge>
            <DkBadge v-if="(row.account.online_devices ?? 0) > 0" tone="success" size="sm">
              {{ row.account.online_devices }} {{ t('access.clients.onlineShort') }}
            </DkBadge>
          </div>
          <span v-else class="nc-muted">
            {{ row.device?.online ? t('access.clients.onlineLabel') : t('access.clients.offlineLabel') }}
          </span>
        </template>

        <template #cell-actions="{ row }">
          <div v-if="row.rowType === 'account'" class="nc-action-cell">
            <DkIconButton
              size="sm"
              icon="qr-code"
              :label="t('access.clients.qrInfoAction')"
              @click.stop="detailModalAccount = row.account"
            />
            <DkIconButton
              v-if="(row.account.auth_mode ?? 'direct') === 'device_claim'"
              size="sm"
              icon="plus"
              :label="t('access.clients.addDeviceAction')"
              @click.stop="deviceDialogAccount = row.account"
            />
            <DkIconButton
              size="sm"
              icon="sliders"
              :label="t('access.common.edit')"
              @click.stop="openEditAccount(row.account)"
            />
            <DkIconButton
              size="sm"
              icon="rotate-ccw"
              :label="t('access.clients.resetTrafficAction')"
              :disabled="busy || (row.accountDevices.length === 0 && !row.account.uuid)"
              @click.stop="onResetAccountTraffic(row.account)"
            />
            <DkIconButton
              size="sm"
              icon="trash"
              :label="t('access.clients.deleteAction')"
              @click.stop="deleteAccountTarget = row.account"
            />
          </div>
          <div v-else-if="row.device" class="nc-action-cell">
            <DkIconButton
              v-if="row.device.active"
              size="sm"
              icon="copy"
              :label="t('access.clients.copySubUrlAction')"
              :disabled="busy"
              @click.stop="onCopyDeviceSubUrl(row.device.id)"
            />
            <DkIconButton
              v-if="row.device.active"
              size="sm"
              icon="link"
              :label="t('access.clients.linksAction')"
              :disabled="busy"
              @click.stop="onShowDeviceLinks(row.device.id)"
            />
            <DkIconButton
              v-if="row.device.active"
              size="sm"
              icon="download"
              :label="t('access.clients.downloadMihomoAction')"
              :disabled="busy"
              @click.stop="onDownloadDeviceProfile(row.device.id, 'mihomo-weighted')"
            />
            <DkIconButton
              v-if="row.device.active"
              size="sm"
              icon="x"
              :label="t('access.clients.revokeAction')"
              @click.stop="revokeDeviceTarget = row.device"
            />
          </div>
        </template>
      </DkDataTable>

      <details class="nc-legacy-disclosure">
        <summary class="nc-legacy-disclosure__summary">
          <div class="nc-gateway-strip__info">
            <span
              class="nc-online-dot"
              :class="payload?.enabled || hasActiveClients ? 'nc-online-dot--on' : 'nc-online-dot--off'"
            />
            <span class="nc-legacy-disclosure__title">{{ t('access.clients.legacyToolsSummary') }}</span>
            <DkBadge :tone="portalBadgeTone" size="sm">
              {{ portalBadgeLabel }}
            </DkBadge>
            <span class="nc-gateway-strip__sep" aria-hidden="true">·</span>
            <span class="nc-gateway-strip__metric dk-tabular">
              {{ t('access.clients.sessionsCountLabel') }}: <strong>{{ payload?.active_session_count ?? 0 }}</strong>
            </span>
          </div>
          <DkIcon name="chevron-down" :size="15" class="nc-legacy-disclosure__chevron" />
        </summary>
        <div class="nc-legacy-disclosure__body">
          <div class="nc-gateway-strip__info">
            <DkBadge :tone="hasActiveClients ? 'success' : 'info'" size="sm">
              {{ t('access.clients.directReadyBadge') }}
            </DkBadge>
            <span class="nc-gateway-strip__metric">
              {{ t('access.clients.ttlLabel') }}: <strong>{{ formatHumanTtl(payload?.ttl_seconds) }}</strong>
            </span>
            <span class="nc-gateway-strip__sep" aria-hidden="true">·</span>
            <span class="nc-gateway-strip__metric dk-tabular">
              {{ t('access.clients.usersCountLabel') }}: <strong>{{ accounts.length }}</strong>
            </span>
          </div>
          <div class="nc-gateway-strip__links">
            <DkButton variant="tonal" size="sm" icon="zap" :loading="busy" @click="toggleGateway">
              {{ payload?.enabled ? t('access.clients.disableAction') : t('access.clients.enableAction') }}
            </DkButton>
            <DkButton variant="text" size="sm" icon="share-2" @click="router.push('/access/share')">
              {{ t('access.clients.quickShareAction') }}
            </DkButton>
            <DkButton variant="text" size="sm" icon="download" @click="router.push('/access/clients-export')">
              {{ t('access.clients.quickExportAction') }}
            </DkButton>
          </div>
        </div>
      </details>

      <DkStickyActionBar
        :visible="selectedAccounts.length > 0"
        :summary="t('access.clients.batchSelectedSummary', { count: selectedAccounts.length })"
      >
        <template #actions>
          <DkButton
            variant="tonal"
            size="sm"
            icon="check"
            :disabled="busy"
            @click="onBatchSetEnabled(true)"
          >
            {{ t('access.clients.batchEnableAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="pause"
            :disabled="busy"
            @click="onBatchSetEnabled(false)"
          >
            {{ t('access.clients.batchDisableAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="rotate-ccw"
            :disabled="busy"
            @click="onBatchResetTraffic"
          >
            {{ t('access.clients.batchResetTrafficAction') }}
          </DkButton>
          <DkButton
            variant="danger"
            size="sm"
            icon="trash"
            :disabled="busy"
            @click="batchDeleteOpen = true"
          >
            {{ t('access.clients.batchDeleteAction') }}
          </DkButton>
          <DkButton
            variant="text"
            size="sm"
            :disabled="busy"
            @click="clearSelection"
          >
            {{ t('access.clients.batchClearSelection') }}
          </DkButton>
        </template>
      </DkStickyActionBar>
    </DkAsyncBoundary>

    <DkBatchTaskBar
      :task="batchTask"
      :dismiss-label="t('access.common.close')"
      @dismiss="batchTask = null"
    />

    <ClientEditorDrawer
      :open="accountDrawerOpen"
      :account="editingAccount"
      :busy="busy"
      :domain="catalogueQuery.data.value?.domain ?? ''"
      :available-inbounds="availableInbounds"
      :available-groups="availableGroups"
      @update:open="v => { accountDrawerOpen = v }"
      @submit="onSaveAccount"
    />

    <ClientBulkAddDialog
      :open="bulkAddOpen"
      :domain="catalogueQuery.data.value?.domain ?? ''"
      :existing-usernames="accounts.map(a => a.username)"
      :available-inbounds="availableInbounds"
      :available-groups="availableGroups"
      @update:open="v => { bulkAddOpen = v }"
      @created="() => { void refresh() }"
    />

    <DkDialog
      :open="Boolean(deviceDialogAccount)"
      :title="t('access.clients.addDeviceTitle')"
      @update:open="v => { if (!v) deviceDialogAccount = null }"
    >
      <div class="nc-dialog-form">
        <DkSettingRow :title="t('access.clients.deviceLabelInput')">
          <DkField v-model="newDeviceLabel" placeholder="MacBook Pro" />
        </DkSettingRow>
      </div>
      <template #footer>
        <DkButton variant="text" @click="deviceDialogAccount = null">{{ t('access.clients.cancelAction') }}</DkButton>
        <DkButton variant="filled" :loading="busy" @click="onRegisterDevice">
          {{ t('access.clients.addDeviceAction') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkDialog
      :open="Boolean(linksDialogData)"
      :title="t('access.clients.linksDialogTitle')"
      size="lg"
      @update:open="v => { if (!v) { linksDialogData = null; deviceShareLinks = null } }"
    >
      <div v-if="linksDialogData" class="nc-dialog-form">
        <DkSection :title="t('access.clients.subscriptionUrlsSection')">
          <div class="nc-sub-qr-row">
            <DkQrCode
              v-if="linksDialogData.url || linksDialogData.mihomo_weighted_url || linksDialogData.xray_url"
              :value="linksDialogData.url || linksDialogData.mihomo_weighted_url || linksDialogData.xray_url"
              :size="112"
              :label="t('access.clients.subQrLabel')"
            />
            <div class="nc-sub-qr-links">
              <DkCopyable v-if="linksDialogData.url" :value="linksDialogData.url" mono />
              <DkCopyable v-if="linksDialogData.mihomo_weighted_url" :value="linksDialogData.mihomo_weighted_url" mono />
              <DkCopyable v-if="linksDialogData.singbox_url" :value="linksDialogData.singbox_url" mono />
              <DkCopyable v-if="linksDialogData.xray_url" :value="linksDialogData.xray_url" mono />
              <DkCopyable v-if="linksDialogData.base64_url" :value="linksDialogData.base64_url" mono />
              <DkCopyable v-if="linksDialogData.html_url" :value="linksDialogData.html_url" mono />
            </div>
          </div>
        </DkSection>

        <DkSection :title="t('access.clients.directUriQrSection')">
          <div v-if="deviceShareLoading" class="nc-share-loading">
            <DkSpinner />
            <span class="nc-muted">{{ t('access.clients.directUriLoading') }}</span>
          </div>
          <template v-else-if="deviceShareLinks && deviceShareLinks.links.length > 0">
            <div class="nc-bundle-row">
              <DkBadge tone="info" size="sm">
                {{ t('access.shareLinks.linksCount', { count: deviceShareLinks.links.length }) }}
              </DkBadge>
              <DkButton variant="tonal" size="sm" icon="copy" @click="copyDeviceBundle">
                {{ t('access.shareLinks.copyBundleAction') }}
              </DkButton>
            </div>
            <div class="nc-qr-list">
              <div
                v-for="(item, idx) in deviceShareLinks.links"
                :key="`${item.remark}-${item.address}-${idx}`"
                class="nc-qr-card"
              >
                <DkQrCode
                  :value="item.uri"
                  :size="128"
                  :label="t('access.shareLinks.qrAlt', { remark: item.remark })"
                />
                <div class="nc-qr-meta">
                  <div class="nc-inline-row">
                    <strong>{{ item.remark }}</strong>
                    <DkBadge tone="info" size="sm">{{ item.scheme }}</DkBadge>
                    <DkBadge tone="neutral" size="sm">{{ item.security }}</DkBadge>
                  </div>
                  <DkCopyable :value="item.uri" mono />
                </div>
              </div>
            </div>
          </template>
          <p v-else class="nc-muted">{{ t('access.shareLinks.emptyDesc') }}</p>
        </DkSection>
      </div>
    </DkDialog>

    <ClientDetailModal
      :open="Boolean(detailModalAccount)"
      :account="detailModalAccount"
      :devices="detailModalAccount ? (devicesByAccount.get(detailModalAccount.id) ?? []) : []"
      :group-names="(detailModalAccount?.groups ?? []).map(gid => catalogueQuery.data.value?.catalogue.groups[gid]?.name ?? gid.slice(0, 8))"
      :status-label="detailModalAccount ? statusLabel(resolveEffectiveStatus(detailModalAccount)) : ''"
      :status-tone="detailModalAccount ? statusBadgeTone(resolveEffectiveStatus(detailModalAccount)) : 'neutral'"
      :expiry-text="detailModalAccount ? formatExpiryCountdown(detailModalAccount.expires_at).text : ''"
      @update:open="v => { if (!v) detailModalAccount = null }"
      @register-device="acct => { deviceDialogAccount = acct }"
    />

    <DkDialog
      :open="importModalOpen"
      :title="t('access.clients.importModalTitle')"
      size="lg"
      @update:open="v => { importModalOpen = v }"
    >
      <div class="nc-dialog-form">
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
            :disabled="importingAccounts"
            @click="importFileInputRef?.click()"
          >
            {{ t('access.clients.importLoadFileAction') }}
          </DkButton>
          <DkBadge
            v-if="parsedImportState.accounts.length > 0 && !parsedImportState.error"
            tone="success"
            size="sm"
          >
            {{ t('access.clients.importParsedCount', { count: parsedImportState.accounts.length }) }}
          </DkBadge>
        </div>
        <DkBanner
          v-if="parsedImportState.error"
          tone="danger"
          :title="parsedImportState.error"
        />
        <DkField
          v-model="importJsonText"
          type="textarea"
          :rows="10"
          :label="t('access.clients.importJsonLabel')"
          :placeholder="t('access.clients.importJsonPlaceholder')"
          :supporting-text="t('access.clients.importJsonHint')"
        />
      </div>
      <template #footer>
        <DkButton variant="text" :disabled="importingAccounts" @click="importModalOpen = false">
          {{ t('access.clients.cancelAction') }}
        </DkButton>
        <DkButton
          variant="filled"
          icon="upload"
          :loading="importingAccounts"
          :disabled="parsedImportState.accounts.length === 0 || Boolean(parsedImportState.error)"
          @click="onSubmitImportJson"
        >
          {{ t('access.clients.importSubmitAction', { count: parsedImportState.accounts.length }) }}
        </DkButton>
      </template>
    </DkDialog>

    <DkConfirmDangerDialog
      :open="batchDeleteOpen"
      :title="t('access.clients.batchDeleteTitle')"
      :description="t('access.clients.batchDeleteDesc', { count: selectedAccounts.length })"
      confirm-keyword="delete"
      :require-reason="false"
      :confirm-label="t('access.clients.batchDeleteAction')"
      :cancel-label="t('access.clients.cancelAction')"
      :loading="busy"
      @update:open="v => { batchDeleteOpen = v }"
      @confirm="onConfirmBatchDelete"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteAccountTarget)"
      :title="t('access.clients.deleteAccountTitle')"
      :description="t('access.clients.deleteAccountDesc', { username: deleteAccountTarget?.username ?? '' })"
      :confirm-keyword="deleteAccountTarget?.username ?? 'delete'"
      :require-reason="false"
      :confirm-label="t('access.clients.deleteAction')"
      :cancel-label="t('access.clients.cancelAction')"
      :loading="busy"
      @update:open="v => { if (!v) deleteAccountTarget = null }"
      @confirm="onConfirmDeleteAccount"
    />

    <DkConfirmDangerDialog
      :open="Boolean(revokeDeviceTarget)"
      :title="t('access.clients.revokeDeviceTitle')"
      :description="t('access.clients.revokeDeviceDesc', { label: revokeDeviceTarget?.label || revokeDeviceTarget?.id || '' })"
      :confirm-keyword="revokeDeviceTarget?.label || 'revoke'"
      :require-reason="false"
      :confirm-label="t('access.clients.revokeAction')"
      :cancel-label="t('access.clients.cancelAction')"
      :loading="busy"
      @update:open="v => { if (!v) revokeDeviceTarget = null }"
      @confirm="onConfirmRevokeDevice"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-legacy-disclosure {
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  border: 1px solid var(--md-sys-color-outline-variant);
}
.nc-legacy-disclosure__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 14px;
  cursor: pointer;
  list-style: none;
  user-select: none;
}
.nc-legacy-disclosure__summary::-webkit-details-marker {
  display: none;
}
.nc-legacy-disclosure__title {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-legacy-disclosure__chevron {
  color: var(--md-sys-color-on-surface-variant);
  transition: transform 0.16s ease;
  flex-shrink: 0;
}
.nc-legacy-disclosure[open] .nc-legacy-disclosure__chevron {
  transform: rotate(180deg);
}
.nc-legacy-disclosure__body {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 14px;
  padding: 10px 14px 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}
.nc-import-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-hidden-file {
  display: none;
}
.nc-status-pills {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.nc-gateway-strip__info {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.nc-gateway-strip__title {
  font-size: var(--dk-text-sm);
  font-weight: var(--dk-weight-semibold);
}
.nc-gateway-strip__metric {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-gateway-strip__metric strong {
  color: var(--md-sys-color-on-surface);
  font-weight: var(--dk-weight-semibold);
}
.nc-gateway-strip__sep {
  color: var(--md-sys-color-outline);
}
.nc-gateway-strip__links {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-inline-start: auto;
}
.nc-filter-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
}
.nc-filter-toolbar__search {
  flex: 1 1 220px;
  min-width: min(100%, 12rem);
  max-width: 340px;
}
.nc-account-cell,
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
.nc-subrow-title {
  font-weight: var(--dk-weight-medium);
  font-size: var(--dk-text-sm);
}
.nc-expand-spacer {
  display: inline-block;
  width: 28px;
  flex-shrink: 0;
}
.nc-online-dot {
  flex: none;
  width: 8px;
  height: 8px;
  border-radius: 50%;
}
.nc-online-dot--on {
  background: var(--dk-color-success);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--dk-color-success) 24%, transparent);
}
.nc-online-dot--off {
  background: var(--md-sys-color-outline-variant);
}
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  overflow: hidden;
}
.nc-ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.nc-inline-row {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}
.nc-devices-row {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-wrap: nowrap;
  white-space: nowrap;
}
.nc-action-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
  flex-shrink: 0;
  white-space: nowrap;
}
.nc-drawer-form,
.nc-dialog-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
}
.nc-group-checks {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}
.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-share-loading {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 0;
}
.nc-bundle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.nc-qr-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  max-height: 45vh;
  overflow-y: auto;
}
.nc-qr-card {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
  flex-wrap: wrap;
}
.nc-sub-qr-row {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}
.nc-sub-qr-links {
  display: flex;
  flex-direction: column;
  gap: 8px;
  flex: 1 1 240px;
  min-width: 0;
}
.nc-qr-meta {
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1 1 220px;
  min-width: 0;
}
</style>
