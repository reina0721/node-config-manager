<script setup lang="ts">
import { humanizeIdentifier } from '~/sdk'
import { useRouteQueryState, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkDataTable,
  DkFilterBar,
  DkSettingGroup,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed } from 'vue'
import SystemWorkspaceTabs from '../../components/SystemWorkspaceTabs.vue'
import { fetchOpenApiSpec } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()

const search = useRouteQueryState<string>('q', '')
const methodFilter = useRouteQueryState<string>('method', 'ALL')

const query = useScopedQuery({
  queryKey: ['nodectl', 'openapi'],
  queryFn: fetchOpenApiSpec,
})

interface EndpointRow extends Record<string, unknown> {
  key: string
  method: string
  path: string
  tag: string
  summary: string
}

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options'])

interface OpenApiOpMeta {
  tags?: string[]
  summary?: string
  description?: string
  operationId?: string
}

const endpoints = computed<EndpointRow[]>(() => {
  const paths = (query.data.value?.paths ?? {}) as Record<string, Record<string, OpenApiOpMeta>>
  const rows: EndpointRow[] = []
  for (const [path, ops] of Object.entries(paths)) {
    for (const [method, meta] of Object.entries(ops)) {
      if (!HTTP_METHODS.has(method.toLowerCase())) continue
      const summary = meta?.summary?.trim()
        || meta?.description?.trim()
        || (meta?.operationId ? humanizeIdentifier(meta.operationId) : '—')
      rows.push({
        key: `${method}-${path}`,
        method: method.toUpperCase(),
        path,
        tag: meta?.tags?.[0] ?? 'api',
        summary,
      })
    }
  }
  return rows.toSorted((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method))
})

const filteredEndpoints = computed(() => {
  const q = search.value.trim().toLowerCase()
  const m = methodFilter.value.toUpperCase()
  return endpoints.value.filter(ep => {
    if (m !== 'ALL' && ep.method !== m) return false
    if (!q) return true
    return ep.path.toLowerCase().includes(q)
      || ep.tag.toLowerCase().includes(q)
      || ep.summary.toLowerCase().includes(q)
  })
})

const columns = computed<DkTableColumn[]>(() => [
  { key: 'method', label: t('system.openapi.colMethod'), width: '100px' },
  { key: 'path', label: t('system.openapi.colPath') },
  { key: 'tag', label: t('system.openapi.colTag'), width: '140px' },
  { key: 'summary', label: t('system.openapi.colSummary') },
])

const methodOptions = computed(() => [
  { value: 'ALL', label: t('shell.common.all') },
  { value: 'GET', label: 'GET' },
  { value: 'POST', label: 'POST' },
  { value: 'PUT', label: 'PUT' },
  { value: 'DELETE', label: 'DELETE' },
])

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
  <DkWorkPage wide :title="t('system.openapi.title')" :description="t('system.openapi.description')">
    <template #actions>
      <DkButton variant="filled" icon="download" :disabled="!query.data.value" @click="downloadSpec">
        {{ t('system.openapi.downloadAction') }}
      </DkButton>
    </template>

    <SystemWorkspaceTabs active="openapi" />

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup
        icon="file-code"
        :title="t('system.openapi.endpointsTitle', { count: filteredEndpoints.length })"
        :description="t('system.openapi.endpointsDesc')"
      >
        <DkFilterBar
          v-model="search"
          :placeholder="t('system.openapi.searchPlaceholder')"
          class="nc-filter-bar"
        >
          <div class="nc-method-pills">
            <DkButton
              v-for="opt in methodOptions"
              :key="opt.value"
              size="sm"
              :variant="methodFilter === opt.value ? 'filled' : 'tonal'"
              @click="methodFilter = opt.value"
            >
              {{ opt.label }}
            </DkButton>
          </div>
        </DkFilterBar>

        <DkDataTable
          :columns="columns"
          :rows="filteredEndpoints"
          row-key="key"
          :empty-title="t('system.openapi.emptyFilter')"
        >
          <template #cell-method="{ row }">
            <DkBadge :tone="row.method === 'GET' ? 'info' : row.method === 'DELETE' ? 'danger' : 'primary'" size="sm">
              {{ row.method }}
            </DkBadge>
          </template>
          <template #cell-path="{ row }">
            <span class="nc-mono">{{ row.path }}</span>
          </template>
          <template #cell-tag="{ row }">
            <DkBadge tone="neutral" size="sm">{{ row.tag }}</DkBadge>
          </template>
        </DkDataTable>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-filter-bar {
  margin-bottom: 12px;
}
.nc-method-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}
</style>
