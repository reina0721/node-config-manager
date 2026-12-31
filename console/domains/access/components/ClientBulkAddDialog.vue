<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkCopyable,
  DkDialog,
  DkField,
  DkSection,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  useToast,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import {
  runProxyAccessAction,
  type ClientResetCycle,
  type Group,
  type Inbound,
  type ProxyAccountSummary,
  type ProxyAuthMode,
} from '../api/accessApi.ts'

type SuffixMode = 'sequential' | 'random'

interface BulkReceiptItem {
  id: string
  username: string
  uuid: string
  sub_id: string
  sub_url: string
  auth_mode: ProxyAuthMode
  password: string
  portal_password?: string
  flow: string | null
  quota_bytes: number | null
  expires_at: number | null
  reset_cycle: ClientResetCycle
  limit_ip: number | null
  start_after_first_use: boolean
  groups: string[]
  inbounds: string[]
}

const props = defineProps<{
  open: boolean
  domain: string
  existingUsernames: ReadonlyArray<string>
  availableInbounds: ReadonlyArray<{ id: string; inbound: Inbound }>
  availableGroups: ReadonlyArray<{ id: string; group: Group }>
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  created: [count: number]
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const GIB = 1024 * 1024 * 1024

// Form state
const countText = ref('5')
const prefix = ref('user-')
const suffixMode = ref<SuffixMode>('sequential')
const authMode = ref<ProxyAuthMode>('direct')
const flow = ref('none')
const quotaGb = ref('')
const resetCycle = ref<ClientResetCycle>('none')
const expiryDays = ref('')
const startAfterFirstUse = ref(false)
const limitIp = ref('')
const selectedGroups = ref<string[]>([])
const selectedInbounds = ref<string[]>([])

const submitting = ref(false)
const validationError = ref<string | null>(null)
const receiptItems = ref<BulkReceiptItem[] | null>(null)

const suffixModeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'sequential', label: t('access.clients.bulk.suffixSequential') },
  { value: 'random', label: t('access.clients.bulk.suffixRandom') },
])

const authModeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'direct', label: t('access.clients.editor.authModeDirect') },
  { value: 'device_claim', label: t('access.clients.editor.authModeDeviceClaim') },
])

const flowOptions = computed<DkSelectOption[]>(() => [
  { value: 'none', label: t('access.common.none') },
  { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
  { value: 'xtls-rprx-vision-udp443', label: 'xtls-rprx-vision-udp443' },
])

const resetCycleOptions = computed<DkSelectOption[]>(() => [
  { value: 'none', label: t('access.clients.editor.resetCycleNone') },
  { value: 'daily', label: t('access.clients.editor.resetCycleDaily') },
  { value: 'weekly', label: t('access.clients.editor.resetCycleWeekly') },
  { value: 'monthly', label: t('access.clients.editor.resetCycleMonthly') },
])

function resetForm() {
  countText.value = '5'
  prefix.value = 'user-'
  suffixMode.value = 'sequential'
  authMode.value = 'direct'
  flow.value = 'none'
  quotaGb.value = ''
  resetCycle.value = 'none'
  expiryDays.value = ''
  startAfterFirstUse.value = false
  limitIp.value = ''
  selectedGroups.value = []
  selectedInbounds.value = []
  validationError.value = null
  receiptItems.value = null
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      resetForm()
    }
  },
)

function generateRandomToken(length: number, alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'): string {
  const bytes = new Uint8Array(length)
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256)
    }
  }
  let out = ''
  for (let i = 0; i < length; i += 1) {
    out += alphabet[bytes[i]! % alphabet.length]
  }
  return out
}

function toggleSelection(list: string[], id: string, checked: boolean): string[] {
  if (checked) {
    return list.includes(id) ? list : [...list, id]
  }
  return list.filter(item => item !== id)
}

function generateSequentialUsernames(cleanPrefix: string, count: number, existing: Set<string>): string[] {
  const padWidth = count >= 10 ? 2 : 2
  const out: string[] = []
  let seq = 1
  while (out.length < count && seq < 100_000) {
    const candidate = `${cleanPrefix}${String(seq).padStart(padWidth, '0')}`
    seq += 1
    if (existing.has(candidate)) continue
    existing.add(candidate)
    out.push(candidate)
  }
  return out
}

function generateRandomUsernames(cleanPrefix: string, count: number, existing: Set<string>): string[] {
  const out: string[] = []
  let attempts = 0
  while (out.length < count && attempts < count * 50) {
    attempts += 1
    const candidate = `${cleanPrefix}${generateRandomToken(6)}`
    if (existing.has(candidate)) continue
    existing.add(candidate)
    out.push(candidate)
  }
  return out
}

const previewUsernames = computed<string[]>(() => {
  const cleanPrefix = prefix.value.trim()
  const count = Number.parseInt(countText.value, 10)
  if (!cleanPrefix || !Number.isInteger(count) || count < 1 || count > 50) return []
  if (suffixMode.value === 'random') {
    return [`${cleanPrefix}a7k9x2`, `${cleanPrefix}m3p4q8`]
  }
  const existing = new Set(props.existingUsernames)
  const generated = generateSequentialUsernames(cleanPrefix, Math.min(count, 50), existing)
  if (generated.length <= 4) return generated
  return [...generated.slice(0, 3), '...', generated[generated.length - 1]!]
})

function resolveSubUrl(acct: ProxyAccountSummary): string {
  if (acct.sub_url) return acct.sub_url
  const baseHost = props.domain
    ? `https://${props.domain}`
    : (typeof window !== 'undefined' ? window.location.origin : '')
  return `${baseHost}/nodes/sub/${encodeURIComponent(acct.sub_id)}`
}

async function onSubmit() {
  validationError.value = null

  const count = Number.parseInt(countText.value, 10)
  if (!Number.isInteger(count) || count < 1 || count > 50) {
    validationError.value = t('access.clients.bulk.errCountRange')
    return
  }

  const cleanPrefix = prefix.value.trim()
  if (!cleanPrefix) {
    validationError.value = t('access.clients.bulk.errPrefixRequired')
    return
  }
  if (cleanPrefix.length > 54) {
    validationError.value = t('access.clients.bulk.errPrefixTooLong')
    return
  }

  let quotaBytes: number | null = null
  if (quotaGb.value.trim() !== '') {
    const parsedQuota = Number.parseFloat(quotaGb.value)
    if (!Number.isFinite(parsedQuota) || parsedQuota < 0) {
      validationError.value = t('access.clients.bulk.errQuotaInvalid')
      return
    }
    quotaBytes = parsedQuota > 0 ? Math.round(parsedQuota * GIB) : null
  }

  let expiresAt: number | null = null
  if (expiryDays.value.trim() !== '') {
    const parsedDays = Number.parseFloat(expiryDays.value)
    if (!Number.isFinite(parsedDays) || parsedDays <= 0) {
      validationError.value = t('access.clients.bulk.errExpiryDaysInvalid')
      return
    }
    expiresAt = Math.floor(Date.now() / 1000) + Math.round(parsedDays * 86_400)
  }

  let normalizedLimitIp: number | null = null
  if (limitIp.value.trim() !== '') {
    const parsedLimit = Number.parseInt(limitIp.value, 10)
    if (!Number.isInteger(parsedLimit) || parsedLimit < 0) {
      validationError.value = t('access.clients.bulk.errLimitIpInvalid')
      return
    }
    normalizedLimitIp = parsedLimit > 0 ? parsedLimit : null
  }

  const existing = new Set(props.existingUsernames)
  const usernames = suffixMode.value === 'sequential'
    ? generateSequentialUsernames(cleanPrefix, count, existing)
    : generateRandomUsernames(cleanPrefix, count, existing)

  if (usernames.length !== count) {
    validationError.value = t('access.clients.bulk.errGenerateFailed')
    return
  }

  const resolvedFlow = flow.value && flow.value !== 'none' ? flow.value : null
  const portalPasswords = new Map<string, string>()

  const accountsPayload = usernames.map((username) => {
    const item: Record<string, unknown> = {
      username,
      auth_mode: authMode.value,
      device_limit: 2,
      flow: resolvedFlow,
      quota_bytes: quotaBytes,
      reset_cycle: resetCycle.value,
      expires_at: expiresAt,
      start_after_first_use: startAfterFirstUse.value,
      limit_ip: normalizedLimitIp,
      groups: [...selectedGroups.value],
      inbounds: [...selectedInbounds.value],
    }
    if (authMode.value === 'device_claim') {
      const portalPass = generateRandomToken(
        14,
        'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
      )
      portalPasswords.set(username, portalPass)
      item.password = portalPass
    }
    return item
  })

  submitting.value = true
  try {
    const res = await runProxyAccessAction({
      action: 'batch_import',
      payload: {
        accounts: accountsPayload,
      },
    })
    const createdSet = new Set(usernames)
    const createdByUsername = new Map<string, ProxyAccountSummary>()
    for (const acct of res.data.state.accounts) {
      if (createdSet.has(acct.username)) {
        createdByUsername.set(acct.username, acct)
      }
    }

    const items: BulkReceiptItem[] = usernames
      .map(uname => createdByUsername.get(uname))
      .filter((acct): acct is ProxyAccountSummary => Boolean(acct))
      .map(acct => ({
        id: acct.id,
        username: acct.username,
        uuid: acct.uuid,
        sub_id: acct.sub_id,
        sub_url: resolveSubUrl(acct),
        auth_mode: acct.auth_mode ?? authMode.value,
        password: acct.password,
        ...(portalPasswords.has(acct.username) ? { portal_password: portalPasswords.get(acct.username) } : {}),
        flow: acct.flow ?? null,
        quota_bytes: acct.quota_bytes ?? null,
        expires_at: acct.expires_at ?? null,
        reset_cycle: acct.reset_cycle ?? resetCycle.value,
        limit_ip: acct.limit_ip ?? null,
        start_after_first_use: Boolean(acct.start_after_first_use),
        groups: acct.groups ?? [],
        inbounds: acct.inbounds ?? [],
      }))

    receiptItems.value = items
    const createdCount = res.data.created_count ?? items.length
    toast.success(t('access.clients.bulk.createdToast', { count: createdCount }))
    emit('created', createdCount)
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    submitting.value = false
  }
}

async function onCopyAllSubUrls() {
  if (!receiptItems.value?.length) return
  const text = receiptItems.value.map(item => item.sub_url).join('\n')
  try {
    await navigator.clipboard.writeText(text)
    toast.success(t('access.clients.bulk.copiedAllUrlsToast', { count: receiptItems.value.length }))
  } catch {
    toast.error(t('access.common.copyFailed'))
  }
}

function onDownloadReceiptJson() {
  if (!receiptItems.value?.length) return
  const doc = {
    version: 1,
    created_at: new Date().toISOString(),
    count: receiptItems.value.length,
    accounts: receiptItems.value,
  }
  const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const link = document.createElement('a')
  link.href = url
  link.download = `nodectl-bulk-clients-${stamp}.json`
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  toast.success(t('access.clients.bulk.downloadedJsonToast', { count: receiptItems.value.length }))
}
</script>

<template>
  <DkDialog
    :open="open"
    :title="receiptItems ? t('access.clients.bulk.receiptTitle') : t('access.clients.bulk.dialogTitle')"
    size="lg"
    @update:open="v => emit('update:open', v)"
  >
    <!-- POST-CREATE RECEIPT VIEW -->
    <div v-if="receiptItems" class="nc-bulk-dialog">
      <DkBanner
        tone="success"
        :title="t('access.clients.bulk.receiptBannerTitle', { count: receiptItems.length })"
        :description="t('access.clients.bulk.receiptBannerDesc')"
      />

      <div class="nc-receipt-actions">
        <DkButton variant="filled" size="sm" icon="copy" @click="onCopyAllSubUrls">
          {{ t('access.clients.bulk.copyAllUrlsAction') }}
        </DkButton>
        <DkButton variant="tonal" size="sm" icon="download" @click="onDownloadReceiptJson">
          {{ t('access.clients.bulk.downloadJsonAction') }}
        </DkButton>
      </div>

      <div class="nc-receipt-list">
        <div v-for="item in receiptItems" :key="item.id" class="nc-receipt-row">
          <div class="nc-receipt-row__head">
            <strong>{{ item.username }}</strong>
            <div class="nc-receipt-row__badges">
              <DkBadge tone="info" size="sm">
                {{ item.auth_mode === 'device_claim'
                  ? t('access.clients.editor.authModeDeviceClaim')
                  : t('access.clients.editor.authModeDirect') }}
              </DkBadge>
              <DkBadge v-if="item.portal_password" tone="warning" size="sm">
                {{ t('access.clients.bulk.portalPasswordTag', { password: item.portal_password }) }}
              </DkBadge>
            </div>
          </div>
          <DkCopyable :value="item.sub_url" mono />
        </div>
      </div>
    </div>

    <!-- BULK-ADD FORM VIEW -->
    <div v-else class="nc-bulk-dialog">
      <DkBanner v-if="validationError" tone="danger" :title="validationError" />

      <div class="nc-grid-2">
        <DkField
          v-model="countText"
          type="number"
          :label="t('access.clients.bulk.countLabel')"
          :supporting-text="t('access.clients.bulk.countHint')"
          placeholder="5"
          required
        />
        <DkField
          v-model="prefix"
          :label="t('access.clients.bulk.prefixLabel')"
          :supporting-text="previewUsernames.length ? t('access.clients.bulk.previewHint', { sample: previewUsernames.join(', ') }) : t('access.clients.bulk.prefixHint')"
          placeholder="user-"
          required
        />
      </div>

      <div class="nc-grid-2">
        <DkSegmentedControl
          :model-value="suffixMode"
          :label="t('access.clients.bulk.suffixModeLabel')"
          :options="suffixModeOptions"
          @update:model-value="v => { suffixMode = v as SuffixMode }"
        />
        <DkSegmentedControl
          :model-value="authMode"
          :label="t('access.clients.editor.authModeLabel')"
          :options="authModeOptions"
          @update:model-value="v => { authMode = v as ProxyAuthMode }"
        />
      </div>

      <div class="nc-grid-2">
        <DkSelect
          v-model="flow"
          :label="t('access.clients.editor.flowLabel')"
          :options="flowOptions"
        />
        <DkSelect
          v-model="resetCycle"
          :label="t('access.clients.editor.resetCycleLabel')"
          :options="resetCycleOptions"
        />
      </div>

      <div class="nc-grid-3">
        <DkField
          v-model="quotaGb"
          type="number"
          :label="t('access.clients.quotaGbLabel')"
          :placeholder="t('access.clients.quotaUnlimitedPlaceholder')"
          :supporting-text="t('access.clients.quotaGbHint')"
        />
        <DkField
          v-model="expiryDays"
          type="number"
          :label="t('access.clients.bulk.expiryDaysLabel')"
          :placeholder="t('access.clients.bulk.expiryDaysPlaceholder')"
          :supporting-text="t('access.clients.bulk.expiryDaysHint')"
        />
        <DkField
          v-model="limitIp"
          type="number"
          :label="t('access.clients.editor.limitIpLabel')"
          :placeholder="t('access.clients.editor.limitIpPlaceholder')"
          :supporting-text="t('access.clients.editor.limitIpHint')"
        />
      </div>

      <DkSwitch
        v-model="startAfterFirstUse"
        justify="between"
        :label="t('access.clients.editor.startAfterFirstUseLabel')"
        :description="t('access.clients.editor.startAfterFirstUseDesc')"
      />

      <DkSection :title="t('access.clients.groupsLabel')">
        <template v-if="availableGroups.length" #actions>
          <div class="nc-checklist-actions">
            <DkButton variant="text" size="sm" @click="selectedGroups = availableGroups.map(e => e.id)">
              {{ t('access.common.selectAll') }}
            </DkButton>
            <DkButton variant="text" size="sm" :disabled="selectedGroups.length === 0" @click="selectedGroups = []">
              {{ t('access.common.clearAll') }}
            </DkButton>
          </div>
        </template>
        <div v-if="availableGroups.length" class="nc-check-grid">
          <DkCheckbox
            v-for="entry in availableGroups"
            :key="entry.id"
            :model-value="selectedGroups.includes(entry.id)"
            :label="entry.group.name"
            @update:model-value="checked => { selectedGroups = toggleSelection(selectedGroups, entry.id, checked) }"
          />
        </div>
        <p v-else class="nc-muted">{{ t('access.clients.groupsEmptyHint') }}</p>
      </DkSection>

      <DkSection :title="t('access.clients.editor.inboundsLabel')">
        <template v-if="availableInbounds.length" #actions>
          <div class="nc-checklist-actions">
            <DkButton variant="text" size="sm" @click="selectedInbounds = availableInbounds.map(e => e.id)">
              {{ t('access.common.selectAll') }}
            </DkButton>
            <DkButton variant="text" size="sm" :disabled="selectedInbounds.length === 0" @click="selectedInbounds = []">
              {{ t('access.common.clearAll') }}
            </DkButton>
          </div>
        </template>
        <div v-if="availableInbounds.length" class="nc-check-grid">
          <DkCheckbox
            v-for="entry in availableInbounds"
            :key="entry.id"
            :model-value="selectedInbounds.includes(entry.id)"
            :label="`${entry.inbound.remark} (${entry.inbound.protocol.toUpperCase()})`"
            @update:model-value="checked => { selectedInbounds = toggleSelection(selectedInbounds, entry.id, checked) }"
          />
        </div>
        <p v-else class="nc-muted">{{ t('access.clients.editor.inboundsEmptyHint') }}</p>
      </DkSection>
    </div>

    <template #footer>
      <template v-if="receiptItems">
        <DkButton variant="tonal" @click="resetForm">
          {{ t('access.clients.bulk.createAnotherAction') }}
        </DkButton>
        <DkButton variant="filled" @click="emit('update:open', false)">
          {{ t('access.common.close') }}
        </DkButton>
      </template>
      <template v-else>
        <DkButton variant="text" :disabled="submitting" @click="emit('update:open', false)">
          {{ t('access.clients.cancelAction') }}
        </DkButton>
        <DkButton variant="filled" icon="users" :loading="submitting" @click="onSubmit">
          {{ t('access.clients.bulk.submitAction') }}
        </DkButton>
      </template>
    </template>
  </DkDialog>
</template>

<style scoped>
.nc-bulk-dialog {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  align-items: start;
}

.nc-grid-3 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px;
  align-items: start;
}

.nc-checklist-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.nc-check-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 8px;
}

.nc-receipt-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.nc-receipt-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  max-block-size: 320px;
  overflow-y: auto;
  padding-inline-end: 4px;
}

.nc-receipt-row {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface-container-low);
}

.nc-receipt-row__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: var(--dk-text-sm);
}

.nc-receipt-row__badges {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
