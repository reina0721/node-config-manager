<script setup lang="ts">
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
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
import { fetchProxyAccess, type CatalogueEdit, type Group } from '../../api/accessApi.ts'
import GroupEditorDrawer from '../../components/GroupEditorDrawer.vue'
import HostShareLinksDialog from '../../components/HostShareLinksDialog.vue'
import {
  useAccessCatalogueMutations,
  useCatalogueOverviewQuery,
} from '../../composables/useAccessCatalogue.ts'

const { t } = useConsoleI18n()
const toast = useToast()

const overviewQuery = useCatalogueOverviewQuery()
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
const { commitEdits } = useAccessCatalogueMutations()

const overview = computed(() => overviewQuery.data.value ?? null)

const busy = ref(false)
const drawerOpen = ref(false)
const editingGroupId = ref<string | null>(null)
const editingGroup = ref<Group | null>(null)

const shareOpen = ref(false)
const shareGroupId = ref<string | null>(null)
const deleteTarget = ref<{ id: string; group: Group; accountRefCount: number } | null>(null)

// Search, filter & multi-select batch actions state
const search = ref('')
const statusFilter = ref('')
const selectedIds = ref<string[]>([])
const batchDeleteOpen = ref(false)
const batchTask = ref<DkBatchTaskSummary | null>(null)

interface GroupRow extends Record<string, unknown> {
  id: string
  group: Group
  accountRefCount: number
}

const rows = computed<GroupRow[]>(() => {
  const ov = overview.value
  if (!ov) return []
  const accounts = proxyAccessQuery.data.value?.data.accounts ?? []
  return Object.entries(ov.catalogue.groups).map(([id, group]) => ({
    id,
    group,
    accountRefCount: accounts.filter(a => (a.groups ?? []).includes(id)).length,
  }))
})

const rowMap = computed(() => {
  const map = new Map<string, GroupRow>()
  for (const row of rows.value) {
    map.set(row.id, row)
  }
  return map
})

watch(rows, () => {
  const valid = selectedIds.value.filter(id => rowMap.value.has(id))
  if (valid.length !== selectedIds.value.length) {
    selectedIds.value = valid
  }
})

const selectedRows = computed<GroupRow[]>(() =>
  selectedIds.value
    .map(id => rowMap.value.get(id))
    .filter((row): row is GroupRow => Boolean(row)),
)

function onUpdateSelectedIds(keys: string[]) {
  selectedIds.value = keys.filter(id => rowMap.value.has(id))
}

function clearSelection() {
  selectedIds.value = []
}

const statusFilterOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.groups.filterStatus') },
  { value: 'enabled', label: t('access.common.enabled') },
  { value: 'disabled', label: t('access.common.disabled') },
])

const hasFilters = computed(() => Boolean(search.value.trim() || statusFilter.value))

function clearFilters() {
  search.value = ''
  statusFilter.value = ''
}

const filteredRows = computed<GroupRow[]>(() => {
  const q = search.value.trim().toLowerCase()
  return rows.value.filter((row) => {
    if (statusFilter.value === 'enabled' && !row.group.enabled) return false
    if (statusFilter.value === 'disabled' && row.group.enabled) return false
    if (!q) return true
    const haystack = `${row.group.name} ${row.group.description ?? ''}`.toLowerCase()
    return haystack.includes(q)
  })
})

const columns = computed<DkTableColumn<GroupRow>[]>(() => [
  { key: 'name', label: t('access.groups.colName'), minWidth: '180px' },
  { key: 'hosts', label: t('access.groups.colHosts'), width: '120px' },
  { key: 'inbounds', label: t('access.groups.colInbounds'), width: '120px' },
  { key: 'enabled', label: t('access.groups.colEnabled'), width: '80px' },
  { key: 'actions', label: t('access.groups.colActions'), width: '140px', align: 'right' },
])

function openCreate() {
  editingGroupId.value = null
  editingGroup.value = null
  drawerOpen.value = true
}

function openEdit(row: GroupRow) {
  editingGroupId.value = row.id
  editingGroup.value = row.group
  drawerOpen.value = true
}

function openShare(groupId: string) {
  shareGroupId.value = groupId
  shareOpen.value = true
}

async function onToggleEnabled(row: GroupRow, nextEnabled: boolean) {
  if (!overview.value) return
  busy.value = true
  try {
    await commitEdits(
      [{ kind: 'group', id: row.id, value: { ...row.group, enabled: nextEnabled } }],
      { baseRevision: overview.value.revision },
    )
    toast.success(t('access.groups.toggledToast', { name: row.group.name }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmDelete() {
  if (!overview.value || !deleteTarget.value) return
  busy.value = true
  try {
    const target = deleteTarget.value
    await commitEdits(
      [{ kind: 'group', id: target.id, value: null }],
      { baseRevision: overview.value.revision },
    )
    deleteTarget.value = null
    toast.success(t('access.groups.deletedToast', { name: target.group.name }))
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
    kind: 'group',
    id: row.id,
    value: { ...row.group, enabled: nextEnabled },
  }))
  const taskId = `groups-batch-${nextEnabled ? 'enable' : 'disable'}-${Date.now()}`
  const taskLabel = nextEnabled
    ? t('access.groups.batchEnableTaskLabel', { count: edits.length })
    : t('access.groups.batchDisableTaskLabel', { count: edits.length })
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
        ? t('access.groups.batchEnabledToast', { count: edits.length })
        : t('access.groups.batchDisabledToast', { count: edits.length }),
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

async function onConfirmBatchDelete() {
  if (!overview.value || selectedRows.value.length === 0) return
  const targets = [...selectedRows.value]
  const edits: CatalogueEdit[] = targets.map(row => ({
    kind: 'group',
    id: row.id,
    value: null,
  }))
  const taskId = `groups-batch-delete-${Date.now()}`
  const taskLabel = t('access.groups.batchDeleteTaskLabel', { count: edits.length })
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
    toast.success(t('access.groups.batchDeletedToast', { count: edits.length }))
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
</script>

<template>
  <DkWorkPage :title="t('access.groups.title')" :description="t('access.groups.description')" wide>
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('access.groups.newAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh" :loading="overviewQuery.isFetching.value" @click="overviewQuery.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <div class="nc-filter-toolbar">
      <DkField
        v-model="search"
        type="search"
        class="nc-filter-toolbar__search"
        :placeholder="t('access.groups.searchPlaceholder')"
        :aria-label="t('access.groups.searchPlaceholder')"
      />
      <DkSelect v-model="statusFilter" :options="statusFilterOptions" />
      <DkButton v-if="hasFilters" variant="text" size="sm" icon="rotate-ccw" @click="clearFilters">
        {{ t('access.common.resetFilters') }}
      </DkButton>
    </div>

    <DkAsyncBoundary
      :loading="overviewQuery.isPending.value || overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      show-progress
      @retry="overviewQuery.refetch()"
    >
      <DkDataTable
        :rows="filteredRows"
        :columns="columns"
        row-key="id"
        selectable
        :selected-keys="selectedIds"
        :select-all-label="t('access.groups.selectAllLabel')"
        :select-row-label="t('access.groups.selectRowLabel')"
        :loading="overviewQuery.isFetching.value"
        :filtered="hasFilters"
        :empty-title="t('access.groups.emptyTitle')"
        :empty-description="t('access.groups.emptyDesc')"
        @update:selected-keys="onUpdateSelectedIds"
        @clear-filters="clearFilters"
      >
        <template #cell-name="{ row }">
          <div class="nc-stack-cell">
            <strong class="nc-ellipsis" :title="row.group.name">{{ row.group.name }}</strong>
            <span v-if="row.group.description" class="nc-muted nc-ellipsis" :title="row.group.description">{{ row.group.description }}</span>
          </div>
        </template>

        <template #cell-hosts="{ row }">
          <DkBadge tone="info" size="sm">
            {{ t('access.groups.hostsCount', { count: row.group.hosts.length }) }}
          </DkBadge>
        </template>

        <template #cell-inbounds="{ row }">
          <DkBadge tone="neutral" size="sm">
            {{ t('access.groups.inboundsCount', { count: row.group.inbounds.length }) }}
          </DkBadge>
        </template>

        <template #cell-enabled="{ row }">
          <DkSwitch
            :model-value="row.group.enabled"
            :disabled="busy"
            :aria-label="row.group.name"
            @update:model-value="val => onToggleEnabled(row, val)"
          />
        </template>

        <template #cell-actions="{ row }">
          <div class="nc-action-cell">
            <DkIconButton
              icon="link"
              :label="t('access.groups.shareAction')"
              @click.stop="openShare(row.id)"
            />
            <DkIconButton
              icon="sliders"
              :label="t('access.common.edit')"
              @click.stop="openEdit(row)"
            />
            <DkIconButton
              icon="trash"
              :label="t('access.common.delete')"
              @click.stop="deleteTarget = { id: row.id, group: row.group, accountRefCount: row.accountRefCount }"
            />
          </div>
        </template>
      </DkDataTable>
      <DkStickyActionBar
        :visible="selectedRows.length > 0"
        :summary="t('access.groups.batchSelectedSummary', { count: selectedRows.length })"
      >
        <template #actions>
          <DkButton
            variant="tonal"
            size="sm"
            icon="check"
            :disabled="busy"
            @click="onBatchSetEnabled(true)"
          >
            {{ t('access.groups.batchEnableAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="pause"
            :disabled="busy"
            @click="onBatchSetEnabled(false)"
          >
            {{ t('access.groups.batchDisableAction') }}
          </DkButton>
          <DkButton
            variant="danger"
            size="sm"
            icon="trash"
            :disabled="busy"
            @click="batchDeleteOpen = true"
          >
            {{ t('access.groups.batchDeleteAction') }}
          </DkButton>
          <DkButton
            variant="text"
            size="sm"
            :disabled="busy"
            @click="clearSelection"
          >
            {{ t('access.groups.batchClearSelection') }}
          </DkButton>
        </template>
      </DkStickyActionBar>
    </DkAsyncBoundary>

    <DkBatchTaskBar
      :task="batchTask"
      :dismiss-label="t('access.common.close')"
      @dismiss="batchTask = null"
    />

    <GroupEditorDrawer
      v-if="overview"
      :open="drawerOpen"
      :group-id="editingGroupId"
      :initial-group="editingGroup"
      :overview="overview"
      @update:open="v => { drawerOpen = v }"
    />

    <HostShareLinksDialog
      :open="shareOpen"
      :group-id="shareGroupId"
      @update:open="v => { shareOpen = v }"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="t('access.groups.deleteTitle')"
      :description="deleteTarget && deleteTarget.accountRefCount > 0
        ? `${t('access.groups.deleteDesc', { name: deleteTarget.group.name })} ${t('access.groups.deleteRefWarning', { count: deleteTarget.accountRefCount })}`
        : t('access.groups.deleteDesc', { name: deleteTarget?.group.name ?? '' })"
      :confirm-keyword="deleteTarget?.group.name ?? 'delete'"
      :require-reason="false"
      :confirm-label="t('access.common.delete')"
      :cancel-label="t('access.common.cancel')"
      :loading="busy"
      @update:open="v => { if (!v) deleteTarget = null }"
      @confirm="onConfirmDelete"
    />

    <DkConfirmDangerDialog
      :open="batchDeleteOpen"
      :title="t('access.groups.batchDeleteTitle')"
      :description="t('access.groups.batchDeleteDesc', { count: selectedRows.length })"
      confirm-keyword="delete"
      :require-reason="false"
      :confirm-label="t('access.groups.batchDeleteAction')"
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
  flex-wrap: nowrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
  padding: 8px 12px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
}
.nc-filter-toolbar__search {
  flex: 1 1 200px;
  min-width: 140px;
  max-width: 340px;
}
@media (max-width: 699px) {
  .nc-filter-toolbar {
    flex-wrap: wrap;
  }
  .nc-filter-toolbar__search {
    flex: 1 1 100%;
    max-width: none;
  }
}
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
}
.nc-ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.nc-muted {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-action-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
}
</style>
