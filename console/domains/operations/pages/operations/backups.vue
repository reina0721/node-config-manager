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

const payload = computed(() => (query.data.value?.data ?? {}) as {
  current_release?: string | null
  previous_release?: string | null
})

async function onRenderSnapshot() {
  busy.value = true
  try {
    const task = await runOperation({ operation: 'render', confirm: 'render' })
    void jobTracker.pollJob(task.job)
    toast.success('已触发新快照渲染与校验')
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
        立即渲染新快照
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="archive" title="不可变发布快照（releases/）" description="每次变更都会生成确定性摘要目录，支持事务失败自动回滚">
        <template #badge>
          <DkBadge :tone="payload.current_release ? 'success' : 'warning'" size="sm">
            {{ payload.current_release ? '已激活' : '未激活' }}
          </DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'current', label: '当前激活快照 (current)', value: payload.current_release || '暂无' },
            { key: 'previous', label: '历史回滚快照 (previous)', value: payload.previous_release || '暂无' },
          ]"
        />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
