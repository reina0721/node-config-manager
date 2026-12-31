<script setup lang="ts">
import { useAuth } from '~/platform/auth'
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkKeyValue,
  DkSettingGroup,
  DkTabs,
  DkWorkPage,
  useToast,
  type DkTabItem,
} from '~/ui'
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'
import { fetchXraySnapshot } from '../../api/systemApi.ts'

type XraySlice = 'complete' | 'inbounds' | 'outbounds' | 'routing'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const auth = useAuth()

function tXray(key: string, params?: Record<string, string | number>): string {
  return t(`infra.xray.${key}`, params)
}

const activeSlice = ref<XraySlice>('complete')

const query = useScopedQuery({
  queryKey: ['nodectl', 'xray'],
  queryFn: fetchXraySnapshot,
})

const offLock = auth.onStepUpLocked(() => {
  void query.refetch()
})
onBeforeUnmount(() => offLock())

const rawConfig = computed<Record<string, unknown> | null>(() => {
  const cfg = query.data.value?.configuration
  if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
    return cfg as Record<string, unknown>
  }
  return null
})

const inboundsCount = computed(() => {
  const list = rawConfig.value?.inbounds
  return Array.isArray(list) ? list.length : 0
})

const outboundsCount = computed(() => {
  const list = rawConfig.value?.outbounds
  return Array.isArray(list) ? list.length : 0
})

const rulesCount = computed(() => {
  const routing = rawConfig.value?.routing as { rules?: unknown } | undefined
  return Array.isArray(routing?.rules) ? routing.rules.length : 0
})

const sliceTabs = computed<DkTabItem[]>(() => [
  { id: 'complete', label: tXray('sliceComplete'), icon: 'code' },
  { id: 'inbounds', label: tXray('sliceInbounds'), icon: 'cable', badge: inboundsCount.value || undefined },
  { id: 'outbounds', label: tXray('sliceOutbounds'), icon: 'waypoints', badge: outboundsCount.value || undefined },
  { id: 'routing', label: tXray('sliceRouting'), icon: 'git-branch', badge: rulesCount.value || undefined },
])

const slicedData = computed<unknown>(() => {
  const cfg = rawConfig.value
  if (!cfg) return null
  if (activeSlice.value === 'inbounds') return cfg.inbounds ?? []
  if (activeSlice.value === 'outbounds') return cfg.outbounds ?? []
  if (activeSlice.value === 'routing') return cfg.routing ?? {}
  return cfg
})

const formatted = computed(() =>
  slicedData.value !== null ? JSON.stringify(slicedData.value, null, 2) : '',
)

const contextualJump = computed<{ label: string; to: string; icon: string } | null>(() => {
  if (activeSlice.value === 'inbounds') {
    return { label: tXray('jumpInbounds'), to: '/access/inbounds', icon: 'cable' }
  }
  if (activeSlice.value === 'outbounds') {
    return { label: tXray('jumpOutbounds'), to: '/traffic/egress', icon: 'waypoints' }
  }
  if (activeSlice.value === 'routing') {
    return { label: tXray('jumpRouting'), to: '/traffic/routing', icon: 'git-branch' }
  }
  return null
})

async function onUnlockPlaintext() {
  const ticket = await auth.promptStepUpUnlock()
  if (ticket) {
    await query.refetch()
  }
}

async function copyConfig() {
  if (!formatted.value) return
  await navigator.clipboard.writeText(formatted.value)
  toast.success(t('system.xray.copiedToast'))
}

function downloadConfig() {
  if (!formatted.value) return
  const filename = activeSlice.value === 'complete'
    ? 'xray-config.json'
    : `xray-${activeSlice.value}.json`
  const blob = new Blob([formatted.value], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  toast.success(tXray('downloadedToast', { filename }))
}
</script>

<template>
  <DkWorkPage wide :title="tXray('title')" :description="tXray('description')">
    <template #actions>
      <DkButton variant="tonal" size="sm" icon="copy" :disabled="!formatted" @click="copyConfig">
        {{ t('system.xray.copyAction') }}
      </DkButton>
      <DkButton variant="tonal" size="sm" icon="download" :disabled="!formatted" @click="downloadConfig">
        {{ tXray('downloadAction') }}
      </DkButton>
      <DkButton variant="tonal" size="sm" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('system.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      skeleton-variant="detail"
      show-progress
      @retry="query.refetch()"
    >
      <DkBanner
        v-if="query.data.value?.redacted"
        tone="warning"
        :title="t('system.xray.redactedTitle')"
        :description="t('system.xray.redactedDesc')"
      >
        <template #actions>
          <DkButton variant="filled" size="sm" icon="shield-check" @click="onUnlockPlaintext">
            {{ t('system.xray.unlockPlaintextAction') }}
          </DkButton>
        </template>
      </DkBanner>

      <DkSettingGroup v-if="query.data.value" icon="cpu" :title="t('system.xray.summaryTitle')">
        <template #badge>
          <DkBadge :tone="query.data.value.encrypted ? 'info' : 'success'" size="sm">
            {{ query.data.value.encrypted ? t('system.xray.encryptedBadge') : t('system.xray.standardBadge') }}
          </DkBadge>
        </template>
        <template #actions>
          <div class="nc-xray-jumps">
            <DkButton variant="tonal" size="sm" icon="cable" @click="router.push('/access/inbounds')">
              {{ tXray('jumpInbounds') }}
            </DkButton>
            <DkButton variant="tonal" size="sm" icon="waypoints" @click="router.push('/traffic/egress')">
              {{ tXray('jumpOutbounds') }}
            </DkButton>
            <DkButton variant="tonal" size="sm" icon="git-branch" @click="router.push('/traffic/routing')">
              {{ tXray('jumpRouting') }}
            </DkButton>
          </div>
        </template>
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'release', label: t('system.xray.release'), value: query.data.value.release, mono: true },
            { key: 'routing', label: t('system.xray.managedRouting'), value: query.data.value.managed_routing ? t('system.common.enabled') : t('system.xray.defaultRouting') },
            { key: 'browser', label: t('system.xray.browserAccess'), value: query.data.value.browser_access ? t('system.common.enabled') : t('system.common.disabled') },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="code" :title="t('system.xray.renderedTitle')">
        <template v-if="contextualJump" #actions>
          <DkButton
            variant="tonal"
            size="sm"
            :icon="contextualJump.icon"
            @click="router.push(contextualJump.to)"
          >
            {{ tXray('editSection', { target: contextualJump.label }) }}
          </DkButton>
        </template>

        <div class="nc-xray-slice-bar">
          <DkTabs
            :model-value="activeSlice"
            :items="sliceTabs"
            :label="tXray('sliceTabsLabel')"
            @update:model-value="v => { activeSlice = v as XraySlice }"
          />
        </div>

        <DkCodeBlock :code="formatted" language="json" max-height="620px" />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-xray-jumps {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-xray-slice-bar {
  margin-bottom: 10px;
}
</style>
