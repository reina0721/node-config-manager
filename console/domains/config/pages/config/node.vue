<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkField,
  DkSettingGroup,
  DkSettingRow,
  DkStickyActionBar,
  DkSwitch,
  DkTabs,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import {
  applyNodeConfig,
  fetchNodeConfig,
  previewNodeConfig,
  type ConfigPreviewResponse,
  type ConfigResponse,
} from '../../api/configApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const query = useQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchNodeConfig,
})

const activeTab = ref('basic')
const draft = ref<ConfigResponse['config'] | null>(null)
const baselineJson = ref('')
const previewResult = ref<ConfigPreviewResponse | null>(null)
const busy = ref(false)

const tabs = [
  { id: 'basic', label: '基础与域名', icon: 'globe' },
  { id: 'ports', label: '端口与分流权重', icon: 'sliders' },
  { id: 'tls', label: 'TLS 与证书', icon: 'lock' },
  { id: 'services', label: 'WARP 与伴生站点', icon: 'layers' },
  { id: 'raw', label: '高级 JSON 预览', icon: 'code' },
]

watch(
  () => query.data.value,
  (val) => {
    if (val) {
      const cloned = JSON.parse(JSON.stringify(val.config)) as ConfigResponse['config']
      draft.value = cloned
      baselineJson.value = JSON.stringify(cloned)
      previewResult.value = null
    }
  },
  { immediate: true },
)

const isDirty = computed(() => {
  if (!draft.value) return false
  return JSON.stringify(draft.value) !== baselineJson.value
})

const weightTotal = computed(() => {
  if (!draft.value) return 100
  return (
    Number(draft.value.clients.xhttp_weight || 0)
    + Number(draft.value.clients.ws_weight || 0)
    + Number(draft.value.clients.reality_weight || 0)
  )
})

const rawFormatted = computed(() => (draft.value ? JSON.stringify(draft.value, null, 2) : ''))

function resetDraft() {
  if (!query.data.value) return
  draft.value = JSON.parse(JSON.stringify(query.data.value.config)) as ConfigResponse['config']
  previewResult.value = null
}

async function onPreview() {
  if (!draft.value) return
  if (weightTotal.value !== 100) {
    toast.warning(`分流权重之和必须为 100（当前 ${weightTotal.value}）`)
    return
  }
  busy.value = true
  try {
    previewResult.value = await previewNodeConfig({ config: draft.value })
    toast.success(t('config.node.previewReady'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onApply() {
  if (!previewResult.value) return
  busy.value = true
  try {
    const task = await applyNodeConfig({
      plan: previewResult.value.plan,
      confirm: previewResult.value.plan,
    })
    void jobTracker.pollJob(task.job)
    toast.success(t('config.node.applySubmitted'))
    previewResult.value = null
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] })
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('config.node.title')" :description="t('config.node.description')">
    <template #actions>
      <DkBadge v-if="query.data.value" tone="info">
        预设 · {{ query.data.value.preset }}
      </DkBadge>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <template v-if="draft">
        <DkTabs v-model="activeTab" :items="tabs" label="节点配置分类" />

        <DkBanner
          v-if="previewResult"
          tone="info"
          :title="`已生成变更计划（${previewResult.changes.length} 项改动）`"
          :description="previewResult.changes.map(c => `${c.field}: ${String(c.before)} → ${String(c.after)}`).join('；') || '无字段差异'"
        />

        <DkSettingGroup v-if="activeTab === 'basic'" icon="globe" title="基础标识与域名" description="节点主域名、REALITY 伪装域名与宿主机公网 IP">
          <DkSettingRow title="主域名 (domain)" description="用于 XHTTP / WebSocket 与共享 /nc/ 控制台 HTTPS 访问">
            <DkField v-model="draft.node.domain" placeholder="speedtest.example.com" />
          </DkSettingRow>
          <DkSettingRow title="REALITY 域名 (reality_domain)" description="8443 REALITY 入站使用的 SNI 域名">
            <DkField v-model="draft.node.reality_domain" placeholder="files.example.com" />
          </DkSettingRow>
          <DkSettingRow title="公网 IPv4" description="宿主机公网 IPv4 地址">
            <DkField v-model="draft.node.ipv4" placeholder="203.0.113.10" />
          </DkSettingRow>
          <DkSettingRow title="公网 IPv6（可选）" description="留空则仅启用 IPv4">
            <DkField v-model="draft.node.ipv6" placeholder="2001:db8::10" />
          </DkSettingRow>
          <DkSettingRow title="共享 443 /nc/ 控制台" description="在主域名 443 端口上复用 Nginx 托管 /nc/ 静态控制台">
            <DkSwitch
              :model-value="Boolean(draft.shared_console)"
              aria-label="共享 443 控制台"
              @update:model-value="v => { if (draft) draft.shared_console = v }"
            />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup v-else-if="activeTab === 'ports'" icon="sliders" title="监听端口与客户端分流权重" description="修改受保护端口会自动触发 300 秒密码二次解锁">
          <DkSettingRow title="HTTP 端口" description="用于 ACME HTTP-01 验证与 HTTPS 跳转">
            <DkField
              :model-value="String(draft.ports.http)"
              type="number"
              @update:model-value="v => { if (draft) draft.ports.http = Number(v) || 80 }"
            />
          </DkSettingRow>
          <DkSettingRow title="HTTPS 端口" description="Nginx TLS 1.3 / H2 / H3 主入口">
            <DkField
              :model-value="String(draft.ports.https)"
              type="number"
              @update:model-value="v => { if (draft) draft.ports.https = Number(v) || 443 }"
            />
          </DkSettingRow>
          <DkSettingRow title="REALITY 端口" description="VLESS REALITY 直连入口端口">
            <DkField
              :model-value="String(draft.ports.reality)"
              type="number"
              @update:model-value="v => { if (draft) draft.ports.reality = Number(v) || 8443 }"
            />
          </DkSettingRow>
          <DkSettingRow title="XHTTP 权重 (%)" :description="`三项权重之和须等于 100（当前 ${weightTotal}）`">
            <DkField
              :model-value="String(draft.clients.xhttp_weight)"
              type="number"
              @update:model-value="v => { if (draft) draft.clients.xhttp_weight = Number(v) || 0 }"
            />
          </DkSettingRow>
          <DkSettingRow title="WebSocket 权重 (%)" description="Clash / Mihomo 备用传输权重">
            <DkField
              :model-value="String(draft.clients.ws_weight)"
              type="number"
              @update:model-value="v => { if (draft) draft.clients.ws_weight = Number(v) || 0 }"
            />
          </DkSettingRow>
          <DkSettingRow title="REALITY 权重 (%)" description="直连低延迟回退权重">
            <DkField
              :model-value="String(draft.clients.reality_weight)"
              type="number"
              @update:model-value="v => { if (draft) draft.clients.reality_weight = Number(v) || 0 }"
            />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup v-else-if="activeTab === 'tls'" icon="lock" title="TLS 与 HTTP 协议" description="Nginx 面向公网的 TLS 与多路复用协议开关">
          <DkSettingRow title="启用 HTTP/2" description="XHTTP 与 WebSocket 推荐开启">
            <DkSwitch v-model="draft.tls.http2" aria-label="启用 HTTP/2" />
          </DkSettingRow>
          <DkSettingRow title="启用 HTTP/3 (QUIC)" description="需要 Nginx 支持 http_v3_module">
            <DkSwitch v-model="draft.tls.http3" aria-label="启用 HTTP/3" />
          </DkSettingRow>
          <DkSettingRow title="域名证书目录" description="存放 fullchain.pem 与 privkey.pem 的宿主机路径">
            <DkField v-model="draft.tls.domain_cert_dir" />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup v-else-if="activeTab === 'services'" icon="layers" title="WARP 出口与伴生服务" description="按需启用 Cloudflare WARP 独立路由出口与静态伴生站点">
          <DkSettingRow title="启用独立 WARP 出口" description="不劫持宿主机默认路由，仅按分流规则走 WARP">
            <DkSwitch v-model="draft.warp.enabled" aria-label="启用 WARP" />
          </DkSettingRow>
          <DkSettingRow title="伪装网站根目录 (website.root)" description="主域名静态伪装站点所在宿主机目录">
            <DkField v-model="draft.website.root" />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup v-else icon="code" title="高级配置快照（只读）" description="完整 node.toml 等效 JSON 结构，仅用于排障对照">
          <DkCodeBlock :code="rawFormatted" language="json" />
        </DkSettingGroup>

        <DkStickyActionBar :visible="isDirty || Boolean(previewResult)">
          <template #summary>
            <span>{{ previewResult ? `待应用变更：${previewResult.changes.length} 项` : '配置有未保存修改' }}</span>
          </template>
          <template #actions>
            <DkButton variant="tonal" :disabled="busy" @click="resetDraft">
              重置修改
            </DkButton>
            <DkButton variant="tonal" :loading="busy" @click="onPreview">
              {{ t('config.node.previewButton') }}
            </DkButton>
            <DkButton variant="filled" :disabled="!previewResult" :loading="busy" @click="onApply">
              {{ t('config.node.applyButton') }}
            </DkButton>
          </template>
        </DkStickyActionBar>
      </template>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
