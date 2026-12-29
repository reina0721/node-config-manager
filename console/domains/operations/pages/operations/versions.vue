<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkGrid,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { fetchVersions } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'versions'],
  queryFn: fetchVersions,
})

const payload = computed(() => (query.data.value?.data ?? {}) as {
  nodectl?: string
  current_release?: string | null
  previous_release?: string | null
  components?: Record<string, string>
})

const componentsList = computed(() =>
  Object.entries(payload.value.components ?? {}).map(([name, version]) => ({ name, version })),
)
</script>

<template>
  <DkWorkPage :title="t('operations.versions.title')" :description="t('operations.versions.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup icon="package" title="控制面与发布指针">
        <DkKeyValue
          :items="[
            { key: 'nodectl', label: 'nodectl 版本', value: payload.nodectl || '—' },
            { key: 'current', label: '当前激活快照', value: payload.current_release || '无' },
            { key: 'previous', label: '上一可回滚快照', value: payload.previous_release || '无' },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="cpu" title="锁定运行组件版本（versions.lock.toml）" description="所有上游代理内核与工具均经 SHA-256 哈希锁定">
        <DkGrid :columns="2" gap="sm">
          <DkTonalRow
            v-for="item in componentsList"
            :key="item.name"
            :label="item.name"
            description="Pinned upstream release"
          >
            <DkBadge tone="primary" size="sm">{{ item.version }}</DkBadge>
          </DkTonalRow>
        </DkGrid>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
