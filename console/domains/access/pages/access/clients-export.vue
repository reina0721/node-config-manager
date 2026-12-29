<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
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
import { computed, ref } from 'vue'
import { fetchClientExport } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()

type ExportFormat = 'mihomo-weighted' | 'mihomo' | 'xray'
const format = ref<ExportFormat>('mihomo-weighted')

const formatOptions: DkSegmentOption[] = [
  { value: 'mihomo-weighted', label: 'Clash / Mihomo 完整加权' },
  { value: 'mihomo', label: 'Mihomo 节点列表' },
  { value: 'xray', label: 'Xray Core v26.12+' },
]

const query = useQuery({
  queryKey: computed(() => ['nodectl', 'clients-export', format.value]),
  queryFn: () => fetchClientExport(format.value),
})

const rawData = computed(() => query.data.value?.data as Record<string, unknown> | undefined)
const proxies = computed(() => {
  const list = rawData.value?.proxies
  return Array.isArray(list) ? (list as Array<Record<string, unknown>>) : []
})
const formatted = computed(() => (rawData.value ? JSON.stringify(rawData.value, null, 2) : ''))

async function copyConfig() {
  if (!formatted.value) return
  await navigator.clipboard.writeText(formatted.value)
  toast.success('已复制配置到剪贴板')
}

function downloadConfig() {
  if (!formatted.value) return
  const ext = format.value === 'xray' ? 'json' : 'yaml'
  const blob = new Blob([formatted.value], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `nodectl-${format.value}.${ext}`
  a.click()
  URL.revokeObjectURL(url)
  toast.success(`已导出 nodectl-${format.value}.${ext}`)
}
</script>

<template>
  <DkWorkPage :title="t('access.export.title')" :description="t('access.export.description')">
    <template #actions>
      <DkButton variant="tonal" icon="copy" :disabled="!formatted" @click="copyConfig">
        复制配置
      </DkButton>
      <DkButton variant="filled" icon="download" :disabled="!formatted" @click="downloadConfig">
        下载文件
      </DkButton>
    </template>

    <DkSegmentedControl
      v-model="format"
      name="client-export-format"
      label="导出格式"
      :options="formatOptions"
    />

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup
        v-if="proxies.length > 0"
        icon="layers"
        :title="`已生成 ${proxies.length} 个可用节点`"
        description="原生兼容 Clash Verge Rev、FlClash、Clash Party 与 Mihomo v1.19.36"
      >
        <DkGrid :columns="2" gap="sm">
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

      <DkSettingGroup icon="code" title="配置内容预览" description="可直接复制导入客户端或点击右上角下载文件">
        <DkCodeBlock :code="formatted" language="json" />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
