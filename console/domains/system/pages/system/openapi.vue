<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed } from 'vue'
import { fetchOpenApiSpec } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()

const query = useQuery({
  queryKey: ['nodectl', 'openapi'],
  queryFn: fetchOpenApiSpec,
})

const endpoints = computed(() => {
  const paths = (query.data.value?.paths ?? {}) as Record<string, Record<string, { tags?: string[]; summary?: string }>>
  const rows: Array<{ key: string; method: string; path: string; tag: string }> = []
  for (const [path, ops] of Object.entries(paths)) {
    for (const [method, meta] of Object.entries(ops)) {
      rows.push({
        key: `${method}-${path}`,
        method: method.toUpperCase(),
        path,
        tag: meta?.tags?.[0] ?? 'api',
      })
    }
  }
  return rows
})

function downloadSpec() {
  if (!query.data.value) return
  const blob = new Blob([JSON.stringify(query.data.value, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'nodectl-openapi-3.1.json'
  a.click()
  URL.revokeObjectURL(url)
  toast.success(t('system.openapi.downloadedToast'))
}
</script>

<template>
  <DkWorkPage :title="t('system.openapi.title')" :description="t('system.openapi.description')">
    <template #actions>
      <DkButton variant="filled" icon="download" :disabled="!query.data.value" @click="downloadSpec">
        {{ t('system.openapi.downloadAction') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup
        icon="file-code"
        :title="t('system.openapi.endpointsTitle', { count: endpoints.length })"
        :description="t('system.openapi.endpointsDesc')"
      >
        <div class="nc-list">
          <DkTonalRow
            v-for="ep in endpoints"
            :key="ep.key"
            :label="ep.path"
            :description="ep.tag"
          >
            <DkBadge :tone="ep.method === 'GET' ? 'info' : 'primary'" size="sm">
              {{ ep.method }}
            </DkBadge>
          </DkTonalRow>
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
</style>
