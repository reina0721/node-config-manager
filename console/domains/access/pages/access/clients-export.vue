<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import { DkAsyncBoundary, DkButton, DkCodeBlock, DkElevatedCard, DkSegmentedControl, DkWorkPage } from '~/ui'
import { computed, ref } from 'vue'
import { fetchClientExport } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const format = ref<'xray' | 'mihomo' | 'mihomo-weighted'>('mihomo-weighted')
const formats = computed(() => [
  { value: 'mihomo-weighted', label: t('access.export.formatWeighted') },
  { value: 'mihomo', label: t('access.export.formatMihomo') },
  { value: 'xray', label: t('access.export.formatXray') },
])

const query = useQuery({
  queryKey: computed(() => ['nodectl', 'access', 'export', format.value]),
  queryFn: () => fetchClientExport(format.value),
})

const renderedCode = computed(() =>
  query.data.value ? JSON.stringify(query.data.value.data, null, 2) : '',
)

function downloadFile() {
  if (!renderedCode.value || typeof document === 'undefined') return
  const filename = format.value === 'xray'
    ? 'profiles.json'
    : format.value === 'mihomo'
      ? 'proxies.yaml'
      : 'mihomo-weighted.yaml'
  const blob = new Blob([`${renderedCode.value}\n`], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <DkWorkPage :title="t('access.export.title')" :description="t('access.export.description')">
    <template #actions>
      <DkSegmentedControl
        :model-value="format"
        :options="formats"
        @update:model-value="v => { format = v as 'xray' | 'mihomo' | 'mihomo-weighted' }"
      />
      <DkButton
        variant="tonal"
        icon="download"
        :disabled="!renderedCode"
        @click="downloadFile"
      >
        {{ t('access.export.download') }}
      </DkButton>
    </template>
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkCodeBlock :code="renderedCode" language="json" />
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
