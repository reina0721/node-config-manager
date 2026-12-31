<script setup lang="ts">
import { useRouteQueryState, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCodeBlock,
  DkGrid,
  DkSegmentedControl,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkSegmentOption,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { fetchClientExport } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()

type ExportFormat = 'mihomo-weighted' | 'mihomo' | 'xray'
const format = useRouteQueryState<ExportFormat>('format', 'mihomo-weighted', {
  allowed: ['mihomo-weighted', 'mihomo', 'xray'],
})

const formatOptions = computed<DkSegmentOption[]>(() => [
  { value: 'mihomo-weighted', label: t('access.export.formatWeighted') },
  { value: 'mihomo', label: t('access.export.formatMihomo') },
  { value: 'xray', label: t('access.export.formatXray') },
])

const query = useScopedQuery({
  queryKey: computed(() => ['nodectl', 'clients-export', format.value]),
  queryFn: () => fetchClientExport(format.value),
})

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined
}

const rawData = computed(() => asRecord(query.data.value?.data))
const proxies = computed(() => {
  const list = rawData.value?.proxies
  return Array.isArray(list) ? (list as Array<Record<string, unknown>>) : []
})
const formatted = computed(() => {
  const d = rawData.value
  if (!d) return ''
  if (format.value !== 'xray' && typeof d.yaml === 'string' && d.yaml.trim().length > 0) {
    return d.yaml
  }
  return JSON.stringify(d, null, 2)
})

async function copyConfig() {
  if (!formatted.value) return
  await navigator.clipboard.writeText(formatted.value)
  toast.success(t('access.export.copiedToast'))
}

function downloadConfig() {
  if (!formatted.value) return
  const isXray = format.value === 'xray'
  const ext = isXray ? 'json' : 'yaml'
  const mime = isXray ? 'application/json;charset=utf-8' : 'text/yaml;charset=utf-8'
  const filename = `nodectl-${format.value}.${ext}`
  const blob = new Blob([formatted.value], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
  toast.success(t('access.export.exportedToast', { filename }))
}
</script>

<template>
  <DkWorkPage :title="t('access.export.title')" :description="t('access.export.description')">
    <template #actions>
      <DkButton variant="text" icon="arrow-left" @click="router.push('/access/clients')">
        {{ t('access.clients.backToClients') }}
      </DkButton>
      <DkButton variant="tonal" icon="copy" :disabled="!formatted" @click="copyConfig">
        {{ t('access.export.copyAction') }}
      </DkButton>
      <DkButton variant="filled" icon="download" :disabled="!formatted" @click="downloadConfig">
        {{ t('access.export.download') }}
      </DkButton>
    </template>

    <DkSegmentedControl
      v-model="format"
      name="client-export-format"
      :label="t('access.export.formatLabel')"
      :options="formatOptions"
    />

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup
        v-if="proxies.length > 0"
        icon="layers"
        :title="t('access.export.proxiesTitle', { count: proxies.length })"
        :description="t('access.export.proxiesDesc')"
      >
        <DkGrid :cols="2" gap="sm">
          <DkTonalRow
            v-for="(p, idx) in proxies"
            :key="String(p.name || idx)"
            :label="String(p.name || `proxy-${idx + 1}`)"
            :description="`${String(p.server || '')}:${String(p.port || '')} · ${String(p.network || 'tcp')}`"
          >
            <DkBadge tone="info" size="sm">{{ String(p.type || 'vless') }}</DkBadge>
          </DkTonalRow>
        </DkGrid>
      </DkSettingGroup>

      <DkSettingGroup
        icon="code"
        :title="t('access.export.previewTitle')"
        :description="t('access.export.previewDesc')"
      >
        <DkCodeBlock :code="formatted" :language="format === 'xray' ? 'json' : 'yaml'" />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
