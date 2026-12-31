<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBatchTaskBar,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkField,
  DkIconButton,
  DkSelect,
  DkStickyActionBar,
  DkSwitch,
  DkWorkPage,
  useToast,
  type DkBatchTaskSummary,
  type DkSelectOption,
  type DkTableColumn,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import type { CatalogueEdit, Host, HostSecurity, Security, SubSortMode } from '../../api/accessApi.ts'
import HostEditorDrawer from '../../components/HostEditorDrawer.vue'
import HostShareLinksDialog from '../../components/HostShareLinksDialog.vue'
import {
  useAccessCatalogueMutations,
  useCatalogueCapabilitiesQuery,
  useCatalogueOverviewQuery,
} from '../../composables/useAccessCatalogue.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const route = useRoute()

const overviewQuery = useCatalogueOverviewQuery()
const capabilitiesQuery = useCatalogueCapabilitiesQuery()
const { commitEdits, seedDefaults } = useAccessCatalogueMutations()

const overview = computed(() => overviewQuery.data.value ?? null)
const capabilities = computed(() => capabilitiesQuery.data.value ?? null)

// Filters
const search = ref('')
const inboundFilter = ref('')
const securityFilter = ref('')
const statusFilter = ref('')

watch(
  () => route.query.inbound,
  (val) => {
    if (typeof val === 'string') {
      inboundFilter.value = val
    }
  },
  { immediate: true },
)

const busy = ref(false)
const drawerOpen = ref(false)
const editingHostId = ref<string | null>(null)
const editingHost = ref<Host | null>(null)

const shareOpen = ref(false)
const shareHostIds = ref<string[]>([])
const deleteTarget = ref<{ id: string; host: Host } | null>(null)
const resetSeededOpen = ref(false)

// Multi-select batch actions state
const selectedIds = ref<string[]>([])
const batchDeleteOpen = ref(false)
const batchTask = ref<DkBatchTaskSummary | null>(null)

interface HostRow extends Record<string, unknown> {
  id: string
  host: Host
  inboundLabel: string
  inboundPort: number
  primaryEndpoint: string
  effectiveSecurity: Security
  swrrSharePct: number
}

const currentSortMode = computed<SubSortMode>(() => overview.value?.catalogue.sub_sort_mode ?? 'host-order')

const subSortModeOptions = computed<DkSelectOption[]>(() => [
  { value: 'host-order', label: t('access.hosts.sortModeHostOrder') },
  { value: 'inbound-grouped', label: t('access.hosts.sortModeInboundGrouped') },
])

function resolveInboundMeta(inboundRef: string): { label: string; security: Security; port: number } {
  const ov = overview.value
  if (!ov) return { label: inboundRef, security: 'none', port: 0 }
  const custom = ov.catalogue.inbounds[inboundRef]
  if (custom) {
    const cap = capabilities.value?.combinations.find(
      c => c.protocol === custom.protocol
        && (!custom.transport || c.transport === custom.transport)
        && (!custom.listener || c.listener === custom.listener),
    )
    const sec: Security = custom.listener === 'shared-https'
      ? 'tls'
      : (custom.security ?? cap?.security ?? 'none')
    const port = custom.listener === 'shared-https' ? 443 : (custom.port || 0)
    return {
      label: custom.remark,
      security: sec,
      port,
    }
  }
  return { label: inboundRef, security: 'none', port: 0 }
}

function formatEndpoint(addr: string | undefined, hostPort: number, inboundPort: number): string {
  if (!addr) return '-'
  const trimmed = addr.trim()
  if (!trimmed) return '-'
  const effectivePort = hostPort > 0 ? hostPort : inboundPort
  if (/^\[[^\]]+\]:\d+$/.test(trimmed)) return trimmed
  if (/^\[[^\]]+\]$/.test(trimmed)) {
    return effectivePort > 0 ? `${trimmed}:${effectivePort}` : trimmed
  }
  const firstColon = trimmed.indexOf(':')
  const lastColon = trimmed.lastIndexOf(':')
  if (firstColon !== -1 && firstColon !== lastColon) {
    return effectivePort > 0 ? `[${trimmed}]:${effectivePort}` : trimmed
  }
  if (firstColon !== -1) {
    return trimmed
  }
  return effectivePort > 0 ? `${trimmed}:${effectivePort}` : trimmed
}

function resolveEffectiveSecurity(host: Host, inboundSec: Security): Security {
  const hs: HostSecurity = host.security ?? 'same'
  if (hs === 'same') return inboundSec
  return hs
}

const allRows = computed<HostRow[]>(() => {
  const ov = overview.value
  if (!ov) return []
  const swrrMap = new Map(ov.swrr_schedule.map(s => [s.name, s.share_bps / 100]))

  return Object.entries(ov.catalogue.hosts)
    .map(([id, host]) => {
      const meta = resolveInboundMeta(host.inbound)
      const share = swrrMap.get(host.remark) ?? swrrMap.get(`${host.remark}-1`) ?? 0
      return {
        id,
        host,
        inboundLabel: meta.label,
        inboundPort: meta.port,
        primaryEndpoint: formatEndpoint(host.addresses[0], host.port ?? 0, meta.port),
        effectiveSecurity: resolveEffectiveSecurity(host, meta.security),
        swrrSharePct: share,
      }
    })
    .toSorted((a, b) => (a.host.order ?? 0) - (b.host.order ?? 0) || a.id.localeCompare(b.id))
})

const rowMap = computed(() => {
  const map = new Map<string, HostRow>()
  for (const row of allRows.value) {
    map.set(row.id, row)
  }
  return map
})

watch(allRows, () => {
  const valid = selectedIds.value.filter(id => rowMap.value.has(id))
  if (valid.length !== selectedIds.value.length) {
    selectedIds.value = valid
  }
})

const selectedRows = computed<HostRow[]>(() =>
  selectedIds.value
    .map(id => rowMap.value.get(id))
    .filter((row): row is HostRow => Boolean(row)),
)

function onUpdateSelectedIds(keys: string[]) {
  selectedIds.value = keys.filter(id => rowMap.value.has(id))
}

function clearSelection() {
  selectedIds.value = []
}

const filteredRows = computed<HostRow[]>(() => {
  const q = search.value.trim().toLowerCase()
  return allRows.value.filter((row) => {
    if (inboundFilter.value && row.host.inbound !== inboundFilter.value) return false
    if (securityFilter.value && row.effectiveSecurity !== securityFilter.value) return false
    if (statusFilter.value === 'enabled' && row.host.enabled === false) return false
    if (statusFilter.value === 'disabled' && row.host.enabled !== false) return false
    if (!q) return true
    const haystack = [
      row.host.remark,
      row.host.description ?? '',
      row.host.sni ?? '',
      ...row.host.addresses,
      ...(row.host.tags ?? []),
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(q)
  })
})

const inboundFilterOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [{ value: '', label: t('access.hosts.filterInbound') }]
  const ov = overview.value
  if (!ov) return opts
  for (const [id, ib] of Object.entries(ov.catalogue.inbounds)) {
    opts.push({ value: id, label: `${ib.remark} (${ib.protocol})` })
  }
  return opts
})

const securityFilterOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.hosts.filterSecurity') },
  { value: 'tls', label: t('access.hosts.securityTls') },
  { value: 'reality', label: t('access.hosts.securityReality') },
  { value: 'none', label: t('access.hosts.securityNone') },
])

const statusFilterOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.hosts.filterStatus') },
  { value: 'enabled', label: t('access.common.enabled') },
  { value: 'disabled', label: t('access.common.disabled') },
])

const hasFilters = computed(() => Boolean(search.value || inboundFilter.value || securityFilter.value || statusFilter.value))

function clearFilters() {
  search.value = ''
  inboundFilter.value = ''
  securityFilter.value = ''
  statusFilter.value = ''
}

// Crisp 3x-ui aligned columns sized so Enabled & Actions never clip or overlap at 1015px–1440px
const columns = computed<DkTableColumn<HostRow>[]>(() => [
  { key: 'order', label: t('access.hosts.colOrder'), width: '68px' },
  { key: 'remark', label: t('access.hosts.colRemark'), minWidth: '92px' },
  { key: 'endpoint', label: t('access.hosts.colEndpointSni'), minWidth: '120px' },
  { key: 'stack', label: t('access.hosts.colStackWeight'), minWidth: '124px' },
  { key: 'enabled', label: t('access.hosts.colEnabled'), width: '52px', align: 'center' },
  { key: 'actions', label: t('access.hosts.colActions'), width: '118px', align: 'right', sticky: 'right' },
])

function openCreate() {
  editingHostId.value = null
  editingHost.value = null
  drawerOpen.value = true
}

function openEdit(row: HostRow) {
  editingHostId.value = row.id
  editingHost.value = row.host
  drawerOpen.value = true
}

function openClone(row: HostRow) {
  editingHostId.value = null
  editingHost.value = {
    ...row.host,
    remark: `${row.host.remark}-copy`,
    order: (row.host.order ?? 10) + 5,
  }
  drawerOpen.value = true
}

function openShare(ids: string[]) {
  shareHostIds.value = ids
  shareOpen.value = true
}

async function onResetSeededDefaults() {
  if (!overview.value) return
  busy.value = true
  try {
    await seedDefaults({
      base_revision: overview.value.revision,
      overwrite: true,
      commit: true,
    })
    resetSeededOpen.value = false
    toast.success(t('access.hosts.resetSeededToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onToggleEnabled(row: HostRow, nextEnabled: boolean) {
  if (!overview.value) return
  busy.value = true
  try {
    await commitEdits(
      [{ kind: 'host', id: row.id, value: { ...row.host, enabled: nextEnabled } }],
      { baseRevision: overview.value.revision },
    )
    toast.success(t('access.hosts.toggledToast', { remark: row.host.remark }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onReorder(row: HostRow, delta: -1 | 1) {
  if (!overview.value) return
  const ids = allRows.value.map(r => r.id)
  const idx = ids.indexOf(row.id)
  const swapIdx = idx + delta
  if (idx < 0 || swapIdx < 0 || swapIdx >= ids.length) return

  const nextOrder = [...ids]
  const moving = nextOrder[idx]!
  nextOrder[idx] = nextOrder[swapIdx]!
  nextOrder[swapIdx] = moving

  busy.value = true
  try {
    await commitEdits(
      [{ kind: 'reorder_hosts', order: nextOrder }],
      { baseRevision: overview.value.revision },
    )
    toast.success(t('access.hosts.reorderedToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onChangeSortMode(nextMode: string) {
  if (!overview.value) return
  const mode = nextMode as SubSortMode
  if (mode === currentSortMode.value) return
  busy.value = true
  try {
    await commitEdits(
      [{ kind: 'sub_sort_mode', mode }],
      { baseRevision: overview.value.revision },
    )
    toast.success(t('access.hosts.sortModeSavedToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

function countHostGroupRefs(hostId: string): number {
  const groups = overview.value?.catalogue.groups
  if (!groups) return 0
  return Object.values(groups).filter(g => g.hosts.includes(hostId)).length
}

function requestDelete(row: HostRow) {
  const groupRefs = countHostGroupRefs(row.id)
  if (groupRefs > 0) {
    toast.warning(t('access.hosts.deleteBlockedRef', { count: groupRefs }))
    return
  }
  deleteTarget.value = { id: row.id, host: row.host }
}

async function onConfirmDelete() {
  if (!overview.value || !deleteTarget.value) return
  busy.value = true
  try {
    const target = deleteTarget.value
    await commitEdits(
      [{ kind: 'host', id: target.id, value: null }],
      { baseRevision: overview.value.revision },
    )
    deleteTarget.value = null
    toast.success(t('access.hosts.deletedToast', { remark: target.host.remark }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onBatchSetEnabled(nextEnabled: boolean) {
  if (!overview.value || selectedRows.value.length === 0) return
  const targets = [...selectedRows.value]
  const edits: CatalogueEdit[] = targets.map(row => ({
    kind: 'host',
    id: row.id,
    value: { ...row.host, enabled: nextEnabled },
  }))
  const taskId = `hosts-batch-${nextEnabled ? 'enable' : 'disable'}-${Date.now()}`
  const taskLabel = nextEnabled
    ? t('access.hosts.batchEnableTaskLabel', { count: edits.length })
    : t('access.hosts.batchDisableTaskLabel', { count: edits.length })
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
    selectedIds.value = []
    toast.success(
      nextEnabled
        ? t('access.hosts.batchEnabledToast', { count: edits.length })
        : t('access.hosts.batchDisabledToast', { count: edits.length }),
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
  if (selectedRows.value.length === 0) return
  const blockedCount = selectedRows.value.filter(row => countHostGroupRefs(row.id) > 0).length
  if (blockedCount > 0) {
    toast.warning(t('access.hosts.batchDeleteBlockedRef', { count: blockedCount }))
    return
  }
  batchDeleteOpen.value = true
}

async function onConfirmBatchDelete() {
  if (!overview.value || selectedRows.value.length === 0) return
  const targets = [...selectedRows.value]
  const edits: CatalogueEdit[] = targets.map(row => ({
    kind: 'host',
    id: row.id,
    value: null,
  }))
  const taskId = `hosts-batch-delete-${Date.now()}`
  const taskLabel = t('access.hosts.batchDeleteTaskLabel', { count: edits.length })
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
    selectedIds.value = []
    toast.success(t('access.hosts.batchDeletedToast', { count: edits.length }))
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
  <DkWorkPage :title="t('access.hosts.title')" :description="t('access.hosts.description')" wide>
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('access.hosts.newAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="link" @click="openShare(selectedIds.length ? [...selectedIds] : [])">
        {{ t('access.hosts.batchShareAction') }}
      </DkButton>
      <DkButton
        v-if="overview"
        variant="tonal"
        icon="rotate-ccw"
        :loading="busy"
        @click="resetSeededOpen = true"
      >
        {{ t('access.hosts.resetSeededAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh" :loading="overviewQuery.isFetching.value" @click="overviewQuery.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="overviewQuery.isPending.value || overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      show-progress
      @retry="overviewQuery.refetch()"
    >
      <div class="nc-filter-toolbar">
        <DkField
          v-model="search"
          type="search"
          class="nc-filter-toolbar__search"
          :placeholder="t('access.common.searchPlaceholder')"
          :aria-label="t('access.common.searchPlaceholder')"
        />
        <div class="nc-filter-toolbar__controls">
          <DkSelect v-model="inboundFilter" :options="inboundFilterOptions" />
          <DkSelect v-model="securityFilter" :options="securityFilterOptions" />
          <DkSelect v-model="statusFilter" :options="statusFilterOptions" />
        </div>
        <div class="nc-filter-toolbar__right">
          <DkSelect
            :model-value="currentSortMode"
            :options="subSortModeOptions"
            :disabled="busy"
            @update:model-value="onChangeSortMode"
          />
          <DkButton v-if="hasFilters" variant="text" size="sm" icon="rotate-ccw" @click="clearFilters">
            {{ t('access.common.resetFilters') }}
          </DkButton>
        </div>
      </div>

      <DkDataTable
        :rows="filteredRows"
        :columns="columns"
        row-key="id"
        selectable
        :selected-keys="selectedIds"
        :select-all-label="t('access.hosts.selectAllLabel')"
        :select-row-label="t('access.hosts.selectRowLabel')"
        :loading="overviewQuery.isFetching.value"
        :filtered="hasFilters"
        :row-height="70"
        :empty-title="t('access.hosts.emptyTitle')"
        :empty-description="t('access.hosts.emptyDesc')"
        @update:selected-keys="onUpdateSelectedIds"
        @clear-filters="clearFilters"
      >
        <template #cell-order="{ row, index }">
          <div class="nc-order-cell">
            <span class="nc-mono nc-order-num">#{{ row.host.order ?? (index + 1) * 10 }}</span>
            <div class="nc-order-btns">
              <DkIconButton
                size="sm"
                icon="chevron-up"
                :label="t('access.hosts.moveUp')"
                :disabled="busy || index === 0 || hasFilters"
                @click.stop="onReorder(row, -1)"
              />
              <DkIconButton
                size="sm"
                icon="chevron-down"
                :label="t('access.hosts.moveDown')"
                :disabled="busy || index === filteredRows.length - 1 || hasFilters"
                @click.stop="onReorder(row, 1)"
              />
            </div>
          </div>
        </template>

        <template #cell-remark="{ row }">
          <div class="nc-stack-cell">
            <div class="nc-inline-row">
              <strong class="nc-ellipsis" :title="row.host.remark">{{ row.host.remark }}</strong>
              <DkBadge v-if="row.host.hidden" tone="warning" size="sm">{{ t('access.hosts.hiddenBadge') }}</DkBadge>
            </div>
            <div v-if="row.host.tags?.length" class="nc-inline-row">
              <DkBadge v-for="tag in row.host.tags.slice(0, 2)" :key="tag" tone="neutral" size="sm">
                {{ tag }}
              </DkBadge>
            </div>
          </div>
        </template>

        <template #cell-endpoint="{ row }">
          <div class="nc-stack-cell">
            <div class="nc-inline-row">
              <code class="nc-mono" :title="row.primaryEndpoint">
                {{ row.primaryEndpoint }}
              </code>
              <DkBadge v-if="row.host.addresses.length > 1" tone="info" size="sm">
                {{ t('access.hosts.extraAddresses', { count: row.host.addresses.length - 1 }) }}
              </DkBadge>
            </div>
            <span v-if="row.host.sni" class="nc-muted" :title="row.host.sni">SNI: {{ row.host.sni }}</span>
          </div>
        </template>

        <template #cell-stack="{ row }">
          <div class="nc-stack-cell">
            <div class="nc-badge-wrap">
              <DkBadge tone="neutral" size="sm" class="nc-inbound-badge" :title="row.inboundLabel">
                <span class="nc-ellipsis">{{ row.inboundLabel }}</span>
              </DkBadge>
              <DkBadge :tone="securityBadgeTone(row.effectiveSecurity)" size="sm">
                {{ securityLabel(row.effectiveSecurity) }}
              </DkBadge>
              <DkBadge v-if="row.host.fingerprint" tone="neutral" size="sm">
                {{ row.host.fingerprint }}
              </DkBadge>
            </div>
            <span class="nc-muted">
              <template v-if="(row.host.weight ?? 1) > 0">
                {{ t('access.hosts.weightShare', { weight: row.host.weight ?? 1, share: row.swrrSharePct.toFixed(1) }) }}
              </template>
              <template v-else>{{ t('access.hosts.manualOnly') }}</template>
            </span>
          </div>
        </template>

        <template #cell-enabled="{ row }">
          <DkSwitch
            :model-value="row.host.enabled !== false"
            :disabled="busy"
            :aria-label="row.host.remark"
            @update:model-value="val => onToggleEnabled(row, val)"
          />
        </template>

        <template #cell-actions="{ row }">
          <div class="nc-action-cell">
            <DkIconButton
              size="sm"
              icon="qr-code"
              :label="t('access.hosts.shareAction')"
              @click.stop="openShare([row.id])"
            />
            <DkIconButton
              size="sm"
              icon="copy"
              :label="t('access.common.clone')"
              @click.stop="openClone(row)"
            />
            <DkIconButton
              size="sm"
              icon="pencil"
              :label="t('access.common.edit')"
              @click.stop="openEdit(row)"
            />
            <DkIconButton
              size="sm"
              icon="trash"
              :label="t('access.common.delete')"
              @click.stop="requestDelete(row)"
            />
          </div>
        </template>
      </DkDataTable>

      <DkStickyActionBar
        :visible="selectedRows.length > 0"
        :summary="t('access.hosts.batchSelectedSummary', { count: selectedRows.length })"
      >
        <template #actions>
          <DkButton
            variant="tonal"
            size="sm"
            icon="link"
            :disabled="busy"
            @click="openShare([...selectedIds])"
          >
            {{ t('access.hosts.batchShareSelectedAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="check"
            :disabled="busy"
            @click="onBatchSetEnabled(true)"
          >
            {{ t('access.hosts.batchEnableAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="pause"
            :disabled="busy"
            @click="onBatchSetEnabled(false)"
          >
            {{ t('access.hosts.batchDisableAction') }}
          </DkButton>
          <DkButton
            variant="danger"
            size="sm"
            icon="trash"
            :disabled="busy"
            @click="requestBatchDelete"
          >
            {{ t('access.hosts.batchDeleteAction') }}
          </DkButton>
          <DkButton
            variant="text"
            size="sm"
            :disabled="busy"
            @click="clearSelection"
          >
            {{ t('access.hosts.batchClearSelection') }}
          </DkButton>
        </template>
      </DkStickyActionBar>
    </DkAsyncBoundary>

    <DkBatchTaskBar
      :task="batchTask"
      :dismiss-label="t('access.common.close')"
      @dismiss="batchTask = null"
    />

    <HostEditorDrawer
      v-if="overview"
      :open="drawerOpen"
      :host-id="editingHostId"
      :initial-host="editingHost"
      :overview="overview"
      :capabilities="capabilities"
      @update:open="v => { drawerOpen = v }"
    />

    <HostShareLinksDialog
      :open="shareOpen"
      :host-ids="shareHostIds"
      @update:open="v => { shareOpen = v }"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="t('access.hosts.deleteTitle')"
      :description="t('access.hosts.deleteDesc', { remark: deleteTarget?.host.remark ?? '' })"
      :confirm-keyword="deleteTarget?.host.remark ?? 'delete'"
      :require-reason="false"
      :confirm-label="t('access.common.delete')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { if (!v) deleteTarget = null }"
      @confirm="onConfirmDelete"
    />

    <DkConfirmDangerDialog
      :open="batchDeleteOpen"
      :title="t('access.hosts.batchDeleteTitle')"
      :description="t('access.hosts.batchDeleteDesc', { count: selectedRows.length })"
      confirm-keyword="delete"
      :require-reason="false"
      :confirm-label="t('access.hosts.batchDeleteAction')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { batchDeleteOpen = v }"
      @confirm="onConfirmBatchDelete"
    />

    <DkConfirmDangerDialog
      :open="resetSeededOpen"
      :title="t('access.hosts.resetSeededTitle')"
      :description="t('access.hosts.resetSeededDesc')"
      confirm-keyword="reset"
      :require-reason="false"
      :confirm-label="t('access.hosts.resetSeededAction')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { resetSeededOpen = v }"
      @confirm="onResetSeededDefaults"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-filter-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
  padding: 8px 12px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
}
.nc-filter-toolbar__search {
  flex: 1 1 180px;
  min-width: 150px;
  max-width: 260px;
}
.nc-filter-toolbar__controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  flex: 1 1 auto;
  min-width: 0;
}
.nc-filter-toolbar__controls > * {
  flex: 0 1 auto;
  min-width: 120px;
}
.nc-filter-toolbar__right {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  margin-inline-start: auto;
}
@media (max-width: 699px) {
  .nc-filter-toolbar__search {
    flex: 1 1 100%;
    max-width: none;
  }
  .nc-filter-toolbar__right {
    margin-inline-start: 0;
  }
}
.nc-order-cell {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  white-space: nowrap;
}
.nc-order-num {
  min-width: 24px;
  flex-shrink: 0;
}
.nc-order-btns {
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
}
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
}
.nc-inline-row {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: nowrap;
  min-width: 0;
}
.nc-badge-wrap {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  min-width: 0;
  max-width: 100%;
}
.nc-inbound-badge {
  max-width: 100%;
  overflow: hidden;
}
.nc-ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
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
