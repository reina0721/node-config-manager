<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { HighSecSessionBanner } from '~/platform/auth'
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkCopyable,
  DkKeyValue,
  DkQrCode,
  DkSettingGroup,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { fetchShareStatus, revokeShareToken, rotateShareToken } from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const queryClient = useQueryClient()

const query = useScopedQuery({
  queryKey: ['nodectl', 'share-status'],
  queryFn: fetchShareStatus,
})

const payload = computed(() => query.data.value?.data)
const busy = ref(false)
const rotatedToken = ref('')
const revokeOpen = ref(false)

async function onRotateToken() {
  busy.value = true
  try {
    const res = await rotateShareToken()
    rotatedToken.value = res.data.token
    toast.success(t('access.share.rotatedToast'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'share-status'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmRevoke() {
  busy.value = true
  try {
    await revokeShareToken()
    rotatedToken.value = ''
    revokeOpen.value = false
    toast.success(t('access.share.revokedToast'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'share-status'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('access.share.title')" :description="t('access.share.description')">
    <template #actions>
      <DkButton variant="text" icon="arrow-left" @click="router.push('/access/clients')">
        {{ t('access.clients.backToClients') }}
      </DkButton>
      <DkButton variant="filled" icon="key" :loading="busy" @click="onRotateToken">
        {{ t('access.share.rotateAction') }}
      </DkButton>
      <DkButton
        v-if="payload?.configured"
        variant="tonal"
        icon="ban"
        @click="revokeOpen = true"
      >
        {{ t('access.share.revokeAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <HighSecSessionBanner />

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup v-if="payload" icon="share-2" :title="t('access.share.statusTitle')">
        <template #badge>
          <DkBadge :tone="payload.configured ? 'success' : payload.revoked ? 'danger' : 'neutral'" size="sm">
            {{ payload.configured ? t('access.share.active') : payload.revoked ? t('access.share.revokedBadge') : t('access.share.inactive') }}
          </DkBadge>
        </template>
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'enabled', label: t('access.share.enabled'), value: payload.enabled_in_config ? t('access.common.enabled') : t('access.common.disabled') },
            { key: 'token', label: t('access.share.tokenState'), value: payload.configured ? t('access.share.active') : t('access.share.inactive') },
            { key: 'socket', label: t('access.share.socketLabel'), value: payload.socket_path, mono: true },
          ]"
        />
        <div class="nc-share-copy">
          <span class="nc-share-label">{{ t('access.share.endpoint') }}</span>
          <div class="nc-share-endpoint-row">
            <DkQrCode
              v-if="payload.configured && payload.endpoint_url"
              :value="payload.endpoint_url"
              :size="112"
              :label="t('access.share.endpoint')"
            />
            <div class="nc-share-endpoint-copy">
              <DkCopyable :value="payload.endpoint_url" mono />
            </div>
          </div>
        </div>
        <div v-if="rotatedToken" class="nc-share-copy">
          <span class="nc-share-label">{{ t('access.share.newTokenLabel') }}</span>
          <DkCopyable :value="rotatedToken" mono />
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="revokeOpen"
      :title="t('access.share.revokeDialogTitle')"
      :description="t('access.share.revokeDialogDesc')"
      confirm-keyword="revoke"
      :require-reason="false"
      :confirm-label="t('access.share.revokeAction')"
      :cancel-label="t('access.clients.cancelAction')"
      :loading="busy"
      @update:open="v => { revokeOpen = v }"
      @confirm="onConfirmRevoke"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-share-copy {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 12px;
}
.nc-share-label {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-share-endpoint-row {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}
.nc-share-endpoint-copy {
  flex: 1 1 240px;
  min-width: 0;
}
</style>
