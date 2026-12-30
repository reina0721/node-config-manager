<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkKeyValue,
  DkSettingGroup,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import { fetchOperations, rollbackRelease, runOperation } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()
const busy = ref(false)
const rollbackOpen = ref(false)
const rollbackBusy = ref(false)

const query = useQuery({
  queryKey: ['nodectl', 'operations'],
  queryFn: fetchOperations,
})

const payload = computed(() => query.data.value?.data)

async function onRenderSnapshot() {
  busy.value = true
  try {
    const task = await runOperation({ operation: 'render', confirm: 'render' })
    void jobTracker.pollJob(task.job)
    toast.success(t('operations.backups.renderSubmitted'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'operations'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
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
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'operations'] })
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
        v-if="payload?.previous_release"
        variant="tonal"
        icon="rotate-ccw"
        @click="rollbackOpen = true"
      >
        {{ t('operations.backups.rollbackAction') }}
      </DkButton>
      <DkButton variant="filled" icon="archive" :loading="busy" @click="onRenderSnapshot">
        {{ t('operations.backups.renderAction') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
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
          :items="[
            { key: 'current', label: t('operations.backups.currentLabel'), value: payload?.current_release || t('operations.common.none') },
            { key: 'previous', label: t('operations.backups.previousLabel'), value: payload?.previous_release || t('operations.common.none') },
          ]"
        />
      </DkSettingGroup>
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="rollbackOpen"
      :title="t('operations.backups.rollbackDialogTitle')"
      :description="t('operations.backups.rollbackDialogDesc', { release: payload?.previous_release ?? '' })"
      :confirm-text="payload?.previous_release ?? 'rollback'"
      :loading="rollbackBusy"
      @update:open="v => { rollbackOpen = v }"
      @confirm="onConfirmRollback"
    />
  </DkWorkPage>
</template>
