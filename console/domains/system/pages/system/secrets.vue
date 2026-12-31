<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { useAuth } from '~/platform/auth'
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkCopyable,
  DkDataTable,
  DkEmptyState,
  DkSettingGroup,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'
import SystemWorkspaceTabs from '../../components/SystemWorkspaceTabs.vue'
import { fetchCredentials, rotateCredentials, type CredentialsInventoryItem } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const auth = useAuth()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const revealedKeys = ref<Record<string, boolean>>({})
const rotateTarget = ref<CredentialsInventoryItem | null>(null)
const rotating = ref(false)

function purgeSecretsFromMemory() {
  revealedKeys.value = {}
  queryClient.removeQueries({ queryKey: ['nodectl', 'credentials'] })
}

const offLocked = auth.onStepUpLocked(purgeSecretsFromMemory)
onBeforeUnmount(() => {
  offLocked()
  purgeSecretsFromMemory()
})

const query = useScopedQuery({
  queryKey: ['nodectl', 'credentials'],
  queryFn: fetchCredentials,
  enabled: computed(() => auth.stepUpUnlocked.value),
  gcTime: 0,
  staleTime: 0,
})

const columns = computed<DkTableColumn[]>(() => [
  { key: 'key', label: t('system.secrets.colKey'), width: '196px' },
  { key: 'kind', label: t('system.secrets.colKind'), width: '116px' },
  { key: 'status', label: t('system.secrets.colStatus'), width: '104px' },
  { key: 'value', label: t('system.secrets.colValue'), minWidth: '140px' },
  { key: 'actions', label: t('system.secrets.colActions'), width: '156px', align: 'right' },
])

const rows = computed(() => query.data.value?.items ?? [])

function toggleReveal(key: string) {
  revealedKeys.value = {
    ...revealedKeys.value,
    [key]: !revealedKeys.value[key],
  }
}

async function onUnlockAndLoad() {
  const ticket = await auth.promptStepUpUnlock()
  if (ticket) {
    await query.refetch()
  }
}

async function confirmRotate() {
  if (!rotateTarget.value) return
  rotating.value = true
  try {
    const key = rotateTarget.value.key
    const task = await rotateCredentials({ action: 'rotate', fields: [key] })
    rotateTarget.value = null
    void jobTracker.pollJob(task.job)
    toast.success(t('system.secrets.rotateSubmitted', { key }))
    await query.refetch()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    rotating.value = false
  }
}
</script>

<template>
  <DkWorkPage wide :title="t('system.secrets.title')" :description="t('system.secrets.description')">
    <template #actions>
      <DkButton
        v-if="auth.stepUpUnlocked.value"
        variant="tonal"
        icon="refresh-cw"
        :loading="query.isFetching.value"
        @click="query.refetch()"
      >
        {{ t('system.common.refresh') }}
      </DkButton>
      <DkButton v-else variant="filled" icon="lock" @click="onUnlockAndLoad">
        {{ t('system.secrets.unlockAction') }}
      </DkButton>
    </template>

    <SystemWorkspaceTabs active="secrets" />

    <DkEmptyState
      v-if="!auth.stepUpUnlocked.value"
      icon="shield-check"
      :title="t('system.secrets.lockedTitle')"
      :description="t('system.secrets.lockedDesc')"
    >
      <DkButton variant="filled" icon="lock" @click="onUnlockAndLoad">
        {{ t('system.secrets.unlockAction') }}
      </DkButton>
    </DkEmptyState>

    <DkAsyncBoundary
      v-else
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup
        icon="key"
        :title="t('system.secrets.inventoryTitle', { count: rows.length })"
        :description="t('system.secrets.inventoryDesc')"
      >
        <DkDataTable
          :columns="columns"
          :rows="rows"
          row-key="key"
          :empty-title="t('system.secrets.emptyTitle')"
        >
          <template #cell-key="{ row }">
            <span class="nc-mono">{{ row.key }}</span>
          </template>
          <template #cell-kind="{ row }">
            <DkBadge tone="neutral" size="sm">{{ row.kind }}</DkBadge>
          </template>
          <template #cell-status="{ row }">
            <DkBadge :tone="row.configured ? 'success' : 'warning'" size="sm">
              {{ row.configured ? t('system.common.configured') : t('system.common.notConfigured') }}
            </DkBadge>
          </template>
          <template #cell-value="{ row }">
            <template v-if="row.value && String(row.value).trim() !== '[REDACTED]'">
              <DkCopyable v-if="revealedKeys[String(row.key)]" :value="String(row.value)" mono />
              <span v-else class="nc-masked">••••••••••••••••</span>
            </template>
            <DkBadge v-else-if="row.configured" tone="success" size="sm">
              {{ t('system.common.configured') }}
            </DkBadge>
            <span v-else class="nc-muted">—</span>
          </template>
          <template #cell-actions="{ row }">
            <div class="nc-row-actions">
              <DkButton
                v-if="row.value && String(row.value).trim() !== '[REDACTED]'"
                variant="text"
                size="sm"
                :icon="revealedKeys[String(row.key)] ? 'eye-off' : 'eye'"
                @click="toggleReveal(String(row.key))"
              >
                {{ revealedKeys[String(row.key)] ? t('system.secrets.hideAction') : t('system.secrets.revealAction') }}
              </DkButton>
              <DkButton
                v-if="row.rotatable"
                variant="tonal"
                size="sm"
                icon="rotate-cw"
                @click="rotateTarget = row as unknown as CredentialsInventoryItem"
              >
                {{ t('system.secrets.rotateAction') }}
              </DkButton>
              <DkButton
                v-if="String(row.key) === 'cloudflare_token'"
                variant="tonal"
                size="sm"
                icon="external-link"
                :title="t('system.secrets.manageDnsTooltip')"
                :aria-label="t('system.secrets.manageDnsTooltip')"
                @click="router.push('/web/sites?tab=tls')"
              >
                {{ t('system.secrets.manageDnsAction') }}
              </DkButton>
            </div>
          </template>
        </DkDataTable>
      </DkSettingGroup>
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="Boolean(rotateTarget)"
      :title="t('system.secrets.rotateDialogTitle')"
      :description="t('system.secrets.rotateDialogDesc', { key: rotateTarget?.key ?? '' })"
      :confirm-keyword="rotateTarget?.key ?? 'rotate'"
      :require-reason="false"
      :confirm-label="t('system.secrets.rotateAction')"
      :cancel-label="t('system.common.cancel')"
      :loading="rotating"
      @update:open="v => { if (!v) rotateTarget = null }"
      @confirm="confirmRotate"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}
.nc-masked {
  font-family: var(--dk-font-mono);
  letter-spacing: 0.12em;
  color: var(--md-sys-color-on-surface-variant);
}
.nc-muted {
  color: var(--md-sys-color-on-surface-variant);
}
.nc-row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
  white-space: nowrap;
}
</style>
