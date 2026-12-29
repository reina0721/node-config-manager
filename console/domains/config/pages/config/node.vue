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

const tabs = computed(() => [
  { id: 'basic', label: t('config.node.tabBasic'), icon: 'globe' },
  { id: 'ports', label: t('config.node.tabPorts'), icon: 'sliders' },
  { id: 'tls', label: t('config.node.tabTls'), icon: 'lock' },
  { id: 'services', label: t('config.node.tabServices'), icon: 'layers' },
  { id: 'raw', label: t('config.node.tabRaw'), icon: 'code' },
])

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
    toast.warning(t('config.node.weightTotalWarning', { total: weightTotal.value }))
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
        {{ t('config.node.presetBadge', { preset: query.data.value.preset }) }}
      </DkBadge>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('config.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <template v-if="draft">
        <DkTabs v-model="activeTab" :items="tabs" :label="t('config.node.tabsLabel')" />

        <DkBanner
          v-if="previewResult"
          tone="info"
          :title="t('config.node.planReadyTitle', { count: previewResult.changes.length })"
          :description="previewResult.changes.map(c => `${c.field}: ${String(c.before)} → ${String(c.after)}`).join('; ') || t('config.node.noFieldDiff')"
        />

        <DkSettingGroup
          v-if="activeTab === 'basic'"
          icon="globe"
          :title="t('config.node.basicTitle')"
          :description="t('config.node.basicDesc')"
        >
          <DkSettingRow :title="t('config.node.domainLabel')" :description="t('config.node.domainDesc')">
            <DkField v-model="draft.node.domain" placeholder="speedtest.example.com" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.realityDomainLabel')" :description="t('config.node.realityDomainDesc')">
            <DkField v-model="draft.node.reality_domain" placeholder="files.example.com" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.ipv4Label')" :description="t('config.node.ipv4Desc')">
            <DkField v-model="draft.node.ipv4" placeholder="203.0.113.10" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.ipv6Label')" :description="t('config.node.ipv6Desc')">
            <DkField v-model="draft.node.ipv6" placeholder="2001:db8::10" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.sharedConsoleLabel')" :description="t('config.node.sharedConsoleDesc')">
            <DkSwitch
              :model-value="Boolean(draft.shared_console)"
              :aria-label="t('config.node.sharedConsoleLabel')"
              @update:model-value="v => { if (draft) draft.shared_console = v }"
            />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup
          v-else-if="activeTab === 'ports'"
          icon="sliders"
          :title="t('config.node.portsTitle')"
          :description="t('config.node.portsDesc')"
        >
          <DkSettingRow :title="t('config.node.httpPortLabel')" :description="t('config.node.httpPortDesc')">
            <DkField
              :model-value="String(draft.ports.http)"
              type="number"
              @update:model-value="v => { if (draft) draft.ports.http = Number(v) || 80 }"
            />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.httpsPortLabel')" :description="t('config.node.httpsPortDesc')">
            <DkField
              :model-value="String(draft.ports.https)"
              type="number"
              @update:model-value="v => { if (draft) draft.ports.https = Number(v) || 443 }"
            />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.realityPortLabel')" :description="t('config.node.realityPortDesc')">
            <DkField
              :model-value="String(draft.ports.reality)"
              type="number"
              @update:model-value="v => { if (draft) draft.ports.reality = Number(v) || 8443 }"
            />
          </DkSettingRow>
          <DkSettingRow
            :title="t('config.node.xhttpWeightLabel')"
            :description="t('config.node.xhttpWeightDesc', { total: weightTotal })"
          >
            <DkField
              :model-value="String(draft.clients.xhttp_weight)"
              type="number"
              @update:model-value="v => { if (draft) draft.clients.xhttp_weight = Number(v) || 0 }"
            />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.wsWeightLabel')" :description="t('config.node.wsWeightDesc')">
            <DkField
              :model-value="String(draft.clients.ws_weight)"
              type="number"
              @update:model-value="v => { if (draft) draft.clients.ws_weight = Number(v) || 0 }"
            />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.realityWeightLabel')" :description="t('config.node.realityWeightDesc')">
            <DkField
              :model-value="String(draft.clients.reality_weight)"
              type="number"
              @update:model-value="v => { if (draft) draft.clients.reality_weight = Number(v) || 0 }"
            />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup
          v-else-if="activeTab === 'tls'"
          icon="lock"
          :title="t('config.node.tlsTitle')"
          :description="t('config.node.tlsDesc')"
        >
          <DkSettingRow :title="t('config.node.http2Label')" :description="t('config.node.http2Desc')">
            <DkSwitch v-model="draft.tls.http2" :aria-label="t('config.node.http2Label')" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.http3Label')" :description="t('config.node.http3Desc')">
            <DkSwitch v-model="draft.tls.http3" :aria-label="t('config.node.http3Label')" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.certDirLabel')" :description="t('config.node.certDirDesc')">
            <DkField v-model="draft.tls.domain_cert_dir" />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup
          v-else-if="activeTab === 'services'"
          icon="layers"
          :title="t('config.node.servicesTitle')"
          :description="t('config.node.servicesDesc')"
        >
          <DkSettingRow :title="t('config.node.warpEnabledLabel')" :description="t('config.node.warpEnabledDesc')">
            <DkSwitch v-model="draft.warp.enabled" :aria-label="t('config.node.warpEnabledLabel')" />
          </DkSettingRow>
          <DkSettingRow :title="t('config.node.websiteRootLabel')" :description="t('config.node.websiteRootDesc')">
            <DkField v-model="draft.website.root" />
          </DkSettingRow>
        </DkSettingGroup>

        <DkSettingGroup
          v-else
          icon="code"
          :title="t('config.node.rawTitle')"
          :description="t('config.node.rawDesc')"
        >
          <DkCodeBlock :code="rawFormatted" language="json" />
        </DkSettingGroup>

        <DkStickyActionBar :visible="isDirty || Boolean(previewResult)">
          <template #summary>
            <span>{{ previewResult ? t('config.node.pendingApplySummary', { count: previewResult.changes.length }) : t('config.node.unsavedSummary') }}</span>
          </template>
          <template #actions>
            <DkButton variant="tonal" :disabled="busy" @click="resetDraft">
              {{ t('config.node.reset') }}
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
