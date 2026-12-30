<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkGrid,
  DkIconButton,
  DkKeyValue,
  DkMeter,
  DkSettingGroup,
  DkSwitch,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { Inbound } from '../../api/accessApi.ts'
import HostShareLinksDialog from '../../components/HostShareLinksDialog.vue'
import InboundEditorDrawer from '../../components/InboundEditorDrawer.vue'
import {
  useAccessCatalogueMutations,
  useCatalogueCapabilitiesQuery,
  useCatalogueOverviewQuery,
} from '../../composables/useAccessCatalogue.ts'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()

const overviewQuery = useCatalogueOverviewQuery()
const capabilitiesQuery = useCatalogueCapabilitiesQuery()
const { commitEdits } = useAccessCatalogueMutations()

const overview = computed(() => overviewQuery.data.value ?? null)
const capabilities = computed(() => capabilitiesQuery.data.value ?? null)

const busy = ref(false)
const drawerOpen = ref(false)
const editingInboundId = ref<string | null>(null)
const editingInbound = ref<Inbound | null>(null)

const shareOpen = ref(false)
const shareInbounds = ref<string[]>([])
const deleteTarget = ref<{ id: string; inbound: Inbound; refs: { hosts: number; groups: number; rules: number } } | null>(null)

interface ManagedInboundRow extends Record<string, unknown> {
  id: string
  inbound: Inbound
  stackLabel: string
  endpointLabel: string
  runtime: string
  hostCount: number
  groupCount: number
  ruleCount: number
}

const managedRows = computed<ManagedInboundRow[]>(() => {
  const ov = overview.value
  if (!ov) return []
  const hosts = Object.values(ov.catalogue.hosts)
  const groups = Object.values(ov.catalogue.groups)
  const rules = Object.values(ov.catalogue.rules)
  const caps = capabilities.value?.combinations ?? []

  return Object.entries(ov.catalogue.inbounds).map(([id, ib]) => {
    const cap = caps.find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security),
    )
    const tr = ib.transport ?? cap?.transport ?? 'raw'
    const sec = ib.security ?? cap?.security ?? 'none'
    const lis = ib.listener ?? cap?.listener ?? 'dedicated'
    const endpoint = lis === 'shared-https'
      ? (ib.path || '/...')
      : ib.port > 0
        ? `:${ib.port}`
        : (ib.path || '-')
    return {
      id,
      inbound: ib,
      stackLabel: `${tr} · ${sec} · ${lis}`,
      endpointLabel: endpoint,
      runtime: cap?.runtime ?? 'xray',
      hostCount: hosts.filter(h => h.inbound === id).length,
      groupCount: groups.filter(g => g.inbounds.includes(id)).length,
      ruleCount: rules.filter(r => r.inbounds.includes(id)).length,
    }
  })
})

const columns = computed<DkTableColumn<ManagedInboundRow>[]>(() => [
  { key: 'remark', label: t('access.inbounds.colRemark'), minWidth: '150px' },
  { key: 'protocol', label: t('access.inbounds.colProtocol'), width: '130px' },
  { key: 'stack', label: t('access.inbounds.colStack'), minWidth: '180px' },
  { key: 'endpoint', label: t('access.inbounds.colEndpoint'), minWidth: '130px' },
  { key: 'runtime', label: t('access.inbounds.colRuntime'), width: '120px' },
  { key: 'hosts', label: t('access.inbounds.colHosts'), width: '110px' },
  { key: 'enabled', label: t('access.inbounds.colEnabled'), width: '80px' },
  { key: 'actions', label: t('access.inbounds.colActions'), width: '140px', align: 'right' },
])

function openCreate() {
  editingInboundId.value = null
  editingInbound.value = null
  drawerOpen.value = true
}

function openEdit(row: ManagedInboundRow) {
  editingInboundId.value = row.id
  editingInbound.value = row.inbound
  drawerOpen.value = true
}

function openShare(inboundId: string) {
  shareInbounds.value = [inboundId]
  shareOpen.value = true
}

async function onToggleEnabled(row: ManagedInboundRow, nextEnabled: boolean) {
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

function requestDelete(row: ManagedInboundRow) {
  deleteTarget.value = {
    id: row.id,
    inbound: row.inbound,
    refs: { hosts: row.hostCount, groups: row.groupCount, rules: row.ruleCount },
  }
}

async function onConfirmDelete() {
  if (!overview.value || !deleteTarget.value) return
  const target = deleteTarget.value
  if (target.refs.hosts + target.refs.groups + target.refs.rules > 0) {
    toast.warning(t('access.inbounds.deleteBlockedDesc', target.refs))
    return
  }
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
</script>

<template>
  <DkWorkPage :title="t('access.inbounds.title')" :description="t('access.inbounds.description')">
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('access.inbounds.addManagedAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="sliders" @click="router.push('/config/node?section=transport')">
        {{ t('access.inbounds.editAction') }}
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
      <DkSettingGroup
        v-if="overview"
        icon="server"
        :title="t('access.inbounds.coreSectionTitle')"
        :description="t('access.inbounds.coreSectionDesc')"
      >
        <DkGrid :cols="3" gap="md">
          <DkSettingGroup
            v-for="item in overview.builtin_inbounds"
            :key="item.id"
            icon="globe"
            :title="item.remark"
            :description="`${item.protocol.toUpperCase()} · ${item.transport} · ${item.security}`"
          >
            <template #badge>
              <DkBadge tone="success" size="sm">:{{ item.port }}</DkBadge>
            </template>
            <DkKeyValue
              :items="[
                { key: 'host', label: t('access.inbounds.hostLabel'), value: item.sni },
                { key: 'path', label: t('access.inbounds.pathLabel'), value: item.path },
                { key: 'weight', label: t('access.inbounds.weightLabel'), value: `${item.weight_percent}%` },
              ]"
            />
            <DkMeter
              :label="t('access.inbounds.trafficShareLabel', { weight: item.weight_percent })"
              :value="item.weight_percent"
              :value-text="`${item.weight_percent}%`"
              :max="100"
            />
            <div class="nc-core-actions">
              <DkButton
                variant="tonal"
                size="sm"
                icon="arrow-right"
                @click="router.push(`/access/hosts?inbound=${encodeURIComponent(item.id)}`)"
              >
                {{ t('access.inbounds.viewHostsAction') }}
              </DkButton>
              <DkIconButton
                icon="link"
                :label="t('access.hosts.shareAction')"
                @click="openShare(item.id)"
              />
            </div>
          </DkSettingGroup>
        </DkGrid>
      </DkSettingGroup>

      <DkSettingGroup
        v-if="overview"
        icon="layers"
        :title="t('access.inbounds.managedSectionTitle')"
        :description="t('access.inbounds.managedSectionDesc')"
      >
        <DkDataTable
          :rows="managedRows"
          :columns="columns"
          row-key="id"
          :loading="overviewQuery.isFetching.value"
          :empty-title="t('access.inbounds.emptyManagedTitle')"
          :empty-description="t('access.inbounds.emptyManagedDesc')"
        >
          <template #cell-remark="{ row }">
            <strong>{{ row.inbound.remark }}</strong>
          </template>

          <template #cell-protocol="{ row }">
            <DkBadge tone="info" size="sm">{{ row.inbound.protocol }}</DkBadge>
          </template>

          <template #cell-stack="{ row }">
            <span class="nc-mono">{{ row.stackLabel }}</span>
          </template>

          <template #cell-endpoint="{ row }">
            <code class="nc-mono">{{ row.endpointLabel }}</code>
          </template>

          <template #cell-runtime="{ row }">
            <DkBadge tone="neutral" size="sm">{{ row.runtime }}</DkBadge>
          </template>

          <template #cell-hosts="{ row }">
            <DkButton
              variant="text"
              size="sm"
              @click.stop="router.push(`/access/hosts?inbound=${encodeURIComponent(row.id)}`)"
            >
              {{ t('access.inbounds.hostsCount', { count: row.hostCount }) }}
            </DkButton>
          </template>

          <template #cell-enabled="{ row }">
            <DkSwitch
              :model-value="row.inbound.enabled"
              :disabled="busy"
              :aria-label="row.inbound.remark"
              @update:model-value="val => onToggleEnabled(row, val)"
            />
          </template>

          <template #cell-actions="{ row }">
            <div class="nc-action-cell">
              <DkIconButton icon="link" :label="t('access.hosts.shareAction')" @click.stop="openShare(row.id)" />
              <DkIconButton icon="sliders" :label="t('access.common.edit')" @click.stop="openEdit(row)" />
              <DkIconButton icon="trash" :label="t('access.common.delete')" @click.stop="requestDelete(row)" />
            </div>
          </template>
        </DkDataTable>
      </DkSettingGroup>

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
      :overview="overview"
      :capabilities="capabilities"
      @update:open="v => { drawerOpen = v }"
    />

    <HostShareLinksDialog
      :open="shareOpen"
      :inbounds="shareInbounds"
      @update:open="v => { shareOpen = v }"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="deleteTarget && (deleteTarget.refs.hosts + deleteTarget.refs.groups + deleteTarget.refs.rules) > 0
        ? t('access.inbounds.deleteBlockedTitle')
        : t('access.inbounds.deleteTitle')"
      :description="deleteTarget && (deleteTarget.refs.hosts + deleteTarget.refs.groups + deleteTarget.refs.rules) > 0
        ? t('access.inbounds.deleteBlockedDesc', deleteTarget.refs)
        : t('access.inbounds.deleteDesc', { remark: deleteTarget?.inbound.remark ?? '' })"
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
.nc-core-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 8px;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}
.nc-action-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
}
</style>
