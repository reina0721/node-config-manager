<script setup lang="ts">
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkIconButton,
  DkSwitch,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, ref } from 'vue'
import { fetchProxyAccess, type Group } from '../../api/accessApi.ts'
import AccessWorkspaceTabs from '../../components/AccessWorkspaceTabs.vue'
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

const columns = computed<DkTableColumn<GroupRow>[]>(() => [
  { key: 'name', label: t('access.groups.colName'), minWidth: '200px' },
  { key: 'hosts', label: t('access.groups.colHosts'), width: '130px' },
  { key: 'inbounds', label: t('access.groups.colInbounds'), width: '130px' },
  { key: 'enabled', label: t('access.groups.colEnabled'), width: '90px' },
  { key: 'actions', label: t('access.groups.colActions'), width: '150px', align: 'right' },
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
</script>

<template>
  <DkWorkPage :title="t('access.groups.title')" :description="t('access.groups.description')">
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('access.groups.newAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh" :loading="overviewQuery.isFetching.value" @click="overviewQuery.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <AccessWorkspaceTabs
      workspace="clients"
      active-tab="groups"
      :clients-count="proxyAccessQuery.data.value?.data.accounts.length || undefined"
      :groups-count="rows.length || undefined"
    />

    <DkAsyncBoundary
      :loading="overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      show-progress
      @retry="overviewQuery.refetch()"
    >
      <DkDataTable
        :rows="rows"
        :columns="columns"
        row-key="id"
        :loading="overviewQuery.isFetching.value"
        :empty-title="t('access.groups.emptyTitle')"
        :empty-description="t('access.groups.emptyDesc')"
      >
        <template #cell-name="{ row }">
          <div class="nc-stack-cell">
            <strong>{{ row.group.name }}</strong>
            <span v-if="row.group.description" class="nc-muted">{{ row.group.description }}</span>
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
    </DkAsyncBoundary>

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
  </DkWorkPage>
</template>

<style scoped>
.nc-stack-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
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
