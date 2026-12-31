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
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, onBeforeUnmount } from 'vue'
import SystemWorkspaceTabs from '../../components/SystemWorkspaceTabs.vue'
import { fetchXraySnapshot } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const auth = useAuth()

const query = useScopedQuery({
  queryKey: ['nodectl', 'xray'],
  queryFn: fetchXraySnapshot,
})

const offLock = auth.onStepUpLocked(() => {
  void query.refetch()
})
onBeforeUnmount(() => offLock())

const formatted = computed(() =>
  query.data.value ? JSON.stringify(query.data.value.configuration, null, 2) : '',
)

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
</script>

<template>
  <DkWorkPage :title="t('system.xray.title')" :description="t('system.xray.description')">
    <template #actions>
      <DkButton variant="tonal" icon="copy" :disabled="!formatted" @click="copyConfig">
        {{ t('system.xray.copyAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('system.common.refresh') }}
      </DkButton>
    </template>

    <SystemWorkspaceTabs active="xray" />

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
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
        <DkCodeBlock :code="formatted" language="json" />
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
