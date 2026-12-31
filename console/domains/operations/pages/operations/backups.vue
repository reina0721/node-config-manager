<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { HighSecSessionBanner } from '~/platform/auth'
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCodeBlock,
  DkConfirmDangerDialog,
  DkDialog,
  DkEmptyState,
  DkField,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import {
  createBackupSnapshot,
  fetchBackups,
  previewBackupSnapshot,
  restoreBackupSnapshot,
  rollbackRelease,
  runOperation,
  triggerRecovery,
  type BackupSnapshotItem,
  type ConfigPreviewResponse,
} from '../../api/operationsApi.ts'
import OperationsWorkspaceTabs from '../../components/OperationsWorkspaceTabs.vue'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const renderBusy = ref(false)
const rollbackOpen = ref(false)
const rollbackBusy = ref(false)

const createOpen = ref(false)
const createReason = ref('manual-backup')
const createBusy = ref(false)

const previewTarget = ref<BackupSnapshotItem | null>(null)
const previewData = ref<ConfigPreviewResponse | null>(null)
const previewBusy = ref(false)

const restoreTarget = ref<BackupSnapshotItem | null>(null)
const restoreBusy = ref(false)
const downloadingId = ref<string | null>(null)

const recoveryOpen = ref(false)
const recoveryBusy = ref(false)

const backupsQuery = useScopedQuery({
  queryKey: ['nodectl', 'backups'],
  queryFn: fetchBackups,
})

const payload = computed(() => backupsQuery.data.value)
const snapshots = computed<BackupSnapshotItem[]>(() => payload.value?.snapshots ?? [])

async function onRenderSnapshot() {
  renderBusy.value = true
  try {
    const task = await runOperation({ operation: 'render', confirm: 'render' })
    void jobTracker.pollJob(task.job)
    toast.success(t('operations.backups.renderSubmitted'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'backups'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    renderBusy.value = false
  }
}

async function onCreateSnapshot() {
  createBusy.value = true
  try {
    const res = await createBackupSnapshot(createReason.value.trim() || 'manual-backup')
    createOpen.value = false
    createReason.value = 'manual-backup'
    toast.success(t('operations.backups.createSnapshotToast', { id: res.snapshot.id }))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'backups'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    createBusy.value = false
  }
}

async function onPreviewSnapshot(item: BackupSnapshotItem) {
  previewTarget.value = item
  previewData.value = null
  previewBusy.value = true
  try {
    previewData.value = await previewBackupSnapshot(item.id)
  } catch (err) {
    reportApiErrorToast(err)
    previewTarget.value = null
  } finally {
    previewBusy.value = false
  }
}

async function onDownloadSnapshot(item: BackupSnapshotItem) {
  downloadingId.value = item.id
  try {
    const preview = await previewBackupSnapshot(item.id)
    const exportPayload = JSON.stringify(
      {
        snapshot: item,
        changes: preview.changes,
        diff: preview.diff,
      },
      null,
      2,
    )
    const filename = `nodectl-snapshot-${item.id}.json`
    const blob = new Blob([exportPayload], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    toast.success(t('operations.backups.downloadSuccessToast', { id: item.id }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    downloadingId.value = null
  }
}

async function onConfirmRestore() {
  if (!restoreTarget.value) return
  restoreBusy.value = true
  try {
    const id = restoreTarget.value.id
    const task = await restoreBackupSnapshot(id, id)
    restoreTarget.value = null
    void jobTracker.pollJob(task.job)
    toast.success(t('operations.backups.restoreSubmitted', { id }))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'backups'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    restoreBusy.value = false
  }
}

async function onConfirmRecovery() {
  recoveryBusy.value = true
  try {
    await triggerRecovery()
    recoveryOpen.value = false
    toast.success(t('operations.backups.recoverySuccessToast'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'backups'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    recoveryBusy.value = false
  }
}

async function onConfirmRollback() {
  const prev = payload.value?.previous_release
  if (!prev) return
  rollbackBusy.value = true
  try {
    const task = await rollbackRelease({ release: prev, confirm: prev })
    rollbackOpen.value = false
    void jobTracker.pollJob(task.job)
    toast.success(t('operations.backups.rollbackSubmitted', { release: prev }))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'backups'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    rollbackBusy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('operations.backups.title')" :description="t('operations.backups.description')">
    <template #actions>
      <DkButton
        variant="tonal"
        icon="shield-alert"
        :loading="recoveryBusy"
        @click="recoveryOpen = true"
      >
        {{ t('operations.backups.recoveryAction') }}
      </DkButton>
      <DkButton
        v-if="payload?.previous_release"
        variant="tonal"
        icon="rotate-ccw"
        @click="rollbackOpen = true"
      >
        {{ t('operations.backups.rollbackAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="plus" @click="createOpen = true">
        {{ t('operations.backups.createSnapshotAction') }}
      </DkButton>
      <DkButton variant="filled" icon="archive" :loading="renderBusy" @click="onRenderSnapshot">
        {{ t('operations.backups.renderAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="backupsQuery.isFetching.value" @click="backupsQuery.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <OperationsWorkspaceTabs active="backups" />

    <HighSecSessionBanner />

    <DkAsyncBoundary
      :loading="backupsQuery.isPending.value || backupsQuery.isFetching.value"
      :has-data="Boolean(backupsQuery.data.value)"
      :resolved="backupsQuery.isSuccess.value"
      :error="backupsQuery.error.value"
      skeleton-variant="detail"
      show-progress
      @retry="backupsQuery.refetch()"
    >
      <DkSettingGroup
        icon="archive"
        :title="t('operations.backups.releasesTitle')"
        :description="t('operations.backups.releasesDesc')"
      >
        <template #badge>
          <DkBadge :tone="payload?.current_release ? 'success' : 'warning'" size="sm">
            {{ payload?.current_release ? t('operations.backups.activeBadge') : t('operations.backups.inactiveBadge') }}
          </DkBadge>
        </template>
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'current', label: t('operations.backups.currentLabel'), value: payload?.current_release || t('operations.common.none'), mono: true },
            { key: 'previous', label: t('operations.backups.previousLabel'), value: payload?.previous_release || t('operations.common.none'), mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="history"
        :title="t('operations.backups.snapshotsTitle')"
        :description="t('operations.backups.snapshotsDesc')"
      >
        <div v-if="snapshots.length" class="nc-list">
          <DkTonalRow
            v-for="item in snapshots"
            :key="item.id"
            :label="item.id"
            :description="`${item.reason} · ${formatDateTime(item.created * 1000)}`"
          >
            <div class="nc-row-actions">
              <DkButton variant="tonal" size="sm" icon="file-diff" @click="onPreviewSnapshot(item)">
                {{ t('operations.backups.previewDiffAction') }}
              </DkButton>
              <DkButton
                variant="tonal"
                size="sm"
                icon="download"
                :loading="downloadingId === item.id"
                @click="onDownloadSnapshot(item)"
              >
                {{ t('operations.backups.downloadAction') }}
              </DkButton>
              <DkButton variant="text" size="sm" icon="rotate-ccw" @click="restoreTarget = item">
                {{ t('operations.backups.restoreAction') }}
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
        <DkEmptyState
          v-else
          icon="history"
          :title="t('operations.backups.snapshotsEmptyTitle')"
          :description="t('operations.backups.snapshotsEmptyDesc')"
        />
      </DkSettingGroup>
    </DkAsyncBoundary>

    <DkDialog
      :open="createOpen"
      :title="t('operations.backups.createSnapshotDialogTitle')"
      @update:open="v => { createOpen = v }"
    >
      <div class="nc-dialog-form">
        <DkSettingRow :title="t('operations.backups.createSnapshotReasonLabel')">
          <DkField
            v-model="createReason"
            :placeholder="t('operations.backups.createSnapshotReasonPlaceholder')"
          />
        </DkSettingRow>
      </div>
      <template #footer>
        <DkButton variant="text" @click="createOpen = false">{{ t('operations.common.cancel') }}</DkButton>
        <DkButton variant="filled" :loading="createBusy" @click="onCreateSnapshot">
          {{ t('operations.backups.createSnapshotAction') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkDialog
      :open="Boolean(previewTarget)"
      :title="t('operations.backups.previewDialogTitle', { id: previewTarget?.id || '' })"
      @update:open="v => { if (!v) { previewTarget = null; previewData = null } }"
    >
      <div class="nc-dialog-form">
        <DkBadge v-if="previewData" :tone="previewData.changes.length ? 'warning' : 'success'" size="sm">
          {{
            previewData.changes.length
              ? t('operations.backups.previewChangeCount', { count: String(previewData.changes.length) })
              : t('operations.backups.previewNoChanges')
          }}
        </DkBadge>
        <DkCodeBlock
          v-if="previewData?.diff"
          :code="previewData.diff"
          language="diff"
          max-height="360px"
        />
        <DkEmptyState
          v-else-if="!previewBusy"
          icon="check-circle-2"
          :title="t('operations.backups.previewNoChanges')"
          :description="previewTarget?.id || ''"
        />
      </div>
    </DkDialog>

    <DkConfirmDangerDialog
      :open="Boolean(restoreTarget)"
      :title="t('operations.backups.restoreDialogTitle')"
      :description="t('operations.backups.restoreDialogDesc', { id: restoreTarget?.id || '' })"
      :confirm-keyword="restoreTarget?.id || 'restore'"
      :require-reason="false"
      :confirm-label="t('operations.backups.restoreAction')"
      :cancel-label="t('operations.common.cancel')"
      :loading="restoreBusy"
      @update:open="v => { if (!v) restoreTarget = null }"
      @confirm="onConfirmRestore"
    />

    <DkConfirmDangerDialog
      :open="recoveryOpen"
      :title="t('operations.backups.recoveryDialogTitle')"
      :description="t('operations.backups.recoveryDialogDesc')"
      confirm-keyword="recover"
      :require-reason="false"
      :confirm-label="t('operations.backups.recoveryAction')"
      :cancel-label="t('operations.common.cancel')"
      :loading="recoveryBusy"
      @update:open="v => { recoveryOpen = v }"
      @confirm="onConfirmRecovery"
    />

    <DkConfirmDangerDialog
      :open="rollbackOpen"
      :title="t('operations.backups.rollbackDialogTitle')"
      :description="t('operations.backups.rollbackDialogDesc', { release: payload?.previous_release ?? '' })"
      :confirm-keyword="payload?.previous_release ?? 'rollback'"
      :require-reason="false"
      :confirm-label="t('operations.backups.rollbackAction')"
      :cancel-label="t('operations.common.cancel')"
      :loading="rollbackBusy"
      @update:open="v => { rollbackOpen = v }"
      @confirm="onConfirmRollback"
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
</style>
