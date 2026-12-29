<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCodeBlock,
  DkKeyValue,
  DkSettingGroup,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed } from 'vue'
import { fetchXraySnapshot } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()

const query = useQuery({
  queryKey: ['nodectl', 'xray'],
  queryFn: fetchXraySnapshot,
})

const formatted = computed(() =>
  query.data.value ? JSON.stringify(query.data.value.configuration, null, 2) : '',
)

async function copyConfig() {
  if (!formatted.value) return
  await navigator.clipboard.writeText(formatted.value)
  toast.success('已复制 Xray 配置快照')
}
</script>

<template>
  <DkWorkPage :title="t('system.xray.title')" :description="t('system.xray.description')">
    <template #actions>
      <DkButton variant="tonal" icon="copy" :disabled="!formatted" @click="copyConfig">
        复制配置
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup v-if="query.data.value" icon="cpu" title="Xray Core 运行态摘要">
        <template #badge>
          <DkBadge :tone="query.data.value.encrypted ? 'info' : 'success'" size="sm">
            {{ query.data.value.encrypted ? 'VLESS Encrypted' : 'Standard Compatible' }}
          </DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'release', label: '激活快照', value: query.data.value.release },
            { key: 'routing', label: '托管路由', value: query.data.value.managed_routing ? '已启用' : '默认规则' },
            { key: 'browser', label: '浏览器接入', value: query.data.value.browser_access ? '已启用' : '未启用' },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="code" title="渲染后的 xray.json（只读）">
        <DkCodeBlock :code="formatted" language="json" />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
