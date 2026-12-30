<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkFilterBar,
  DkIconButton,
  DkMeter,
  DkSelect,
  DkSwitch,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTableColumn,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import type { Host, HostSecurity, Security } from '../../api/accessApi.ts'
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

interface HostRow extends Record<string, unknown> {
  id: string
  implicit: boolean
  host: Host
  inboundLabel: string
  effectiveSecurity: Security
  swrrSharePct: number
}

function resolveInboundMeta(inboundRef: string): { label: string; security: Security } {
  const ov = overview.value
  if (!ov) return { label: inboundRef, security: 'tls' }
  const builtin = ov.builtin_inbounds.find(b => b.id === inboundRef)
  if (builtin) {
    return {
      label: `${builtin.remark} (${builtin.transport})`,
      security: builtin.security,
    }
  }
  const custom = ov.catalogue.inbounds[inboundRef]
  if (custom) {
    return {
      label: `${custom.remark} (${custom.protocol})`,
      security: custom.security ?? 'tls',
    }
  }
  return { label: inboundRef, security: 'tls' }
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

  if (ov.using_implicit_hosts) {
    return ov.implicit_hosts.map((host, idx) => {
      const meta = resolveInboundMeta(host.inbound)
      return {
        id: `implicit-${idx}`,
        implicit: true,
        host,
        inboundLabel: meta.label,
        effectiveSecurity: resolveEffectiveSecurity(host, meta.security),
        swrrSharePct: swrrMap.get(host.remark) ?? 0,
      }
    })
  }

  return Object.entries(ov.catalogue.hosts)
    .map(([id, host]) => {
      const meta = resolveInboundMeta(host.inbound)
      const share = swrrMap.get(host.remark) ?? swrrMap.get(`${host.remark}-1`) ?? 0
      return {
        id,
        implicit: false,
        host,
        inboundLabel: meta.label,
        effectiveSecurity: resolveEffectiveSecurity(host, meta.security),
        swrrSharePct: share,
      }
    })
    .toSorted((a, b) => (a.host.order ?? 0) - (b.host.order ?? 0) || a.id.localeCompare(b.id))
})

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
  for (const bi of ov.builtin_inbounds) {
    opts.push({ value: bi.id, label: bi.remark })
  }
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

const columns = computed<DkTableColumn<HostRow>[]>(() => [
  { key: 'order', label: t('access.hosts.colOrder'), width: '96px' },
  { key: 'remark', label: t('access.hosts.colRemark'), minWidth: '170px' },
  { key: 'endpoint', label: t('access.hosts.colEndpoint'), minWidth: '210px' },
  { key: 'inbound', label: t('access.hosts.colInbound'), width: '150px' },
  { key: 'security', label: t('access.hosts.colSecurity'), width: '170px' },
  { key: 'weight', label: t('access.hosts.colWeight'), width: '148px' },
  { key: 'formats', label: t('access.hosts.colFormats'), width: '115px' },
  { key: 'enabled', label: t('access.hosts.colEnabled'), width: '82px' },
  { key: 'actions', label: t('access.hosts.colActions'), width: '164px', align: 'right' },
])

function openCreate() {
  editingHostId.value = null
  editingHost.value = null
  drawerOpen.value = true
}

function openEdit(row: HostRow) {
  editingHostId.value = row.implicit ? null : row.id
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

async function onMaterializeDefaults(overwrite: boolean) {
  if (!overview.value) return
  busy.value = true
  try {
    const res = await seedDefaults({
      base_revision: overview.value.revision,
      overwrite,
      commit: true,
    })
    resetSeededOpen.value = false
    if (overwrite) {
      toast.success(t('access.hosts.resetSeededToast'))
    } else if (res.already_seeded && res.created_ids.length === 0) {
      toast.info(t('access.hosts.alreadySeededToast'))
    } else {
      toast.success(t('access.hosts.materializedToast', { count: res.created_ids.length }))
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onToggleEnabled(row: HostRow, nextEnabled: boolean) {
  if (!overview.value || row.implicit) return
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
  if (!overview.value || row.implicit) return
  const explicit = allRows.value.filter(r => !r.implicit)
  const idx = explicit.findIndex(r => r.id === row.id)
  const swapIdx = idx + delta
  if (idx < 0 || swapIdx < 0 || swapIdx >= explicit.length) return
  const other = explicit[swapIdx]!
  const orderA = row.host.order ?? (idx + 1) * 10
  const orderB = other.host.order ?? (swapIdx + 1) * 10
  const nextOrderA = orderB === orderA ? (delta < 0 ? Math.max(0, orderA - 1) : orderA + 1) : orderB
  const nextOrderB = orderA

  busy.value = true
  try {
    await commitEdits(
      [
        { kind: 'host', id: row.id, value: { ...row.host, order: nextOrderA } },
        { kind: 'host', id: other.id, value: { ...other.host, order: nextOrderB } },
      ],
      { baseRevision: overview.value.revision },
    )
    toast.success(t('access.hosts.reorderedToast'))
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
  <DkWorkPage :title="t('access.hosts.title')" :description="t('access.hosts.description')">
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('access.hosts.newAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="link" @click="openShare([])">
        {{ t('access.hosts.batchShareAction') }}
      </DkButton>
      <DkButton
        v-if="overview && !overview.using_implicit_hosts"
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
      :loading="overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      show-progress
      @retry="overviewQuery.refetch()"
    >
      <DkBanner
        v-if="overview?.using_implicit_hosts"
        tone="info"
        icon="sparkles"
        :title="t('access.hosts.implicitBannerTitle')"
        :description="t('access.hosts.implicitBannerDesc', { count: overview.implicit_hosts.length })"
      >
        <template #actions>
          <DkButton variant="filled" size="sm" icon="sparkles" :loading="busy" @click="onMaterializeDefaults(false)">
            {{ t('access.hosts.materializeAction') }}
          </DkButton>
        </template>
      </DkBanner>

      <DkFilterBar
        v-model:search="search"
        :search-placeholder="t('access.common.searchPlaceholder')"
        :show-reset="hasFilters"
        :loading="overviewQuery.isFetching.value"
        @reset="clearFilters"
        @refresh="overviewQuery.refetch()"
      >
        <DkSelect v-model="inboundFilter" :options="inboundFilterOptions" />
        <DkSelect v-model="securityFilter" :options="securityFilterOptions" />
        <DkSelect v-model="statusFilter" :options="statusFilterOptions" />
      </DkFilterBar>

      <DkDataTable
        :rows="filteredRows"
        :columns="columns"
        row-key="id"
        :loading="overviewQuery.isFetching.value"
        :filtered="hasFilters"
        :row-height="64"
        :empty-title="t('access.hosts.emptyTitle')"
        :empty-description="t('access.hosts.emptyDesc')"
        @clear-filters="clearFilters"
      >
        <template #cell-order="{ row, index }">
          <div class="nc-order-cell">
            <span class="nc-mono">#{{ row.host.order ?? (index + 1) * 10 }}</span>
            <div v-if="!row.implicit" class="nc-order-btns">
              <DkIconButton
                icon="chevron-left"
                :label="t('access.hosts.moveUp')"
                :disabled="busy || index === 0"
                @click.stop="onReorder(row, -1)"
              />
              <DkIconButton
                icon="chevron-right"
                :label="t('access.hosts.moveDown')"
                :disabled="busy || index === filteredRows.length - 1"
                @click.stop="onReorder(row, 1)"
              />
            </div>
          </div>
        </template>

        <template #cell-remark="{ row }">
          <div class="nc-stack-cell">
            <div class="nc-inline-row">
              <strong>{{ row.host.remark }}</strong>
              <DkBadge v-if="row.implicit" tone="info" size="sm">{{ t('access.hosts.implicitBadge') }}</DkBadge>
            </div>
            <div v-if="row.host.tags?.length" class="nc-inline-row">
              <DkBadge v-for="tag in row.host.tags.slice(0, 3)" :key="tag" tone="neutral" size="sm">
                {{ tag }}
              </DkBadge>
            </div>
          </div>
        </template>

        <template #cell-endpoint="{ row }">
          <div class="nc-stack-cell">
            <code class="nc-mono">{{ row.host.addresses[0] ?? '-' }}:{{ row.host.port }}</code>
            <DkBadge v-if="row.host.addresses.length > 1" tone="info" size="sm">
              {{ t('access.hosts.extraAddresses', { count: row.host.addresses.length - 1 }) }}
            </DkBadge>
          </div>
        </template>

        <template #cell-inbound="{ row }">
          <DkBadge tone="neutral" size="sm">{{ row.inboundLabel }}</DkBadge>
        </template>

        <template #cell-security="{ row }">
          <div class="nc-inline-row">
            <DkBadge :tone="securityBadgeTone(row.effectiveSecurity)" size="sm">
              {{ securityLabel(row.effectiveSecurity) }}
            </DkBadge>
            <DkBadge v-if="row.host.fingerprint" tone="neutral" size="sm">
              {{ row.host.fingerprint }}
            </DkBadge>
            <DkBadge v-if="row.host.alpn?.length" tone="neutral" size="sm">
              {{ row.host.alpn.join(',') }}
            </DkBadge>
          </div>
        </template>

        <template #cell-weight="{ row }">
          <div v-if="(row.host.weight ?? 1) > 0" class="nc-weight-cell">
            <DkMeter
              :value="row.swrrSharePct"
              :max="100"
              :label="t('access.hosts.weightShare', { weight: row.host.weight ?? 1, share: row.swrrSharePct.toFixed(1) })"
              :value-text="`${row.swrrSharePct.toFixed(1)}%`"
            />
          </div>
          <DkBadge v-else tone="neutral" size="sm">{{ t('access.hosts.manualOnly') }}</DkBadge>
        </template>

        <template #cell-formats="{ row }">
          <div class="nc-inline-row">
            <DkBadge v-for="fmt in (row.host.formats ?? ['xray', 'mihomo'])" :key="fmt" tone="neutral" size="sm">
              {{ fmt === 'xray' ? 'Xray' : 'Mihomo' }}
            </DkBadge>
          </div>
        </template>

        <template #cell-enabled="{ row }">
          <DkSwitch
            :model-value="row.host.enabled !== false"
            :disabled="busy || row.implicit"
            :aria-label="row.host.remark"
            @update:model-value="val => onToggleEnabled(row, val)"
          />
        </template>

        <template #cell-actions="{ row }">
          <div class="nc-action-cell">
            <DkIconButton
              icon="link"
              :label="t('access.hosts.shareAction')"
              @click.stop="openShare(row.implicit ? [] : [row.id])"
            />
            <DkIconButton
              icon="copy"
              :label="t('access.common.clone')"
              @click.stop="openClone(row)"
            />
            <DkIconButton
              icon="sliders"
              :label="t('access.common.edit')"
              @click.stop="openEdit(row)"
            />
            <DkIconButton
              v-if="!row.implicit"
              icon="trash"
              :label="t('access.common.delete')"
              @click.stop="requestDelete(row)"
            />
          </div>
        </template>
      </DkDataTable>
    </DkAsyncBoundary>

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
      :open="resetSeededOpen"
      :title="t('access.hosts.resetSeededTitle')"
      :description="t('access.hosts.resetSeededDesc')"
      confirm-keyword="reset"
      :require-reason="false"
      :confirm-label="t('access.hosts.resetSeededAction')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { resetSeededOpen = v }"
      @confirm="onMaterializeDefaults(true)"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-order-cell {
  display: flex;
  align-items: center;
  gap: 4px;
}
.nc-order-btns {
  display: inline-flex;
  align-items: center;
}
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.nc-inline-row {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}
.nc-weight-cell {
  width: 100%;
  min-width: 110px;
}
.nc-action-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
}
</style>
