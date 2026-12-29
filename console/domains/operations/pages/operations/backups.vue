<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkKeyValue,
  DkSettingGroup,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import { fetchOperations, runOperation } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()
const busy = ref(false)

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
</script>

<template>
  <DkWorkPage :title="t('operations.backups.title')" :description="t('operations.backups.description')">
    <template #actions>
      <DkButton variant="filled" icon="archive" :loading="busy" @click="onRenderSnapshot">
        {{ t('operations.backups.renderAction') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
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
  </DkWorkPage>
</template>
