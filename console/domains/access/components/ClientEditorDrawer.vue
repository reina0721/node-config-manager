<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkCopyable,
  DkDrawer,
  DkField,
  DkIcon,
  DkIconButton,
  DkSection,
  DkSelect,
  DkSwitch,
  DkTabs,
  useToast,
  type DkSelectOption,
  type DkTabItem,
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

export interface ClientEditorSubmitPayload {
  isEdit: boolean
  id?: string
  username: string
  auth_mode: ProxyAuthMode
  disabled: boolean
  device_limit: number
  password?: string
  protocol_password?: string
  uuid: string
  sub_id?: string
  rotate_sub_id?: boolean
  flow: string | null
  clear_flow?: boolean
  limit_ip: number | null
  start_after_first_use: boolean
  reset_cycle: ClientResetCycle
  quota_bytes: number | null
  expires_at: number | null
  clear_expires_at?: boolean
  inbounds: string[]
  groups: string[]
  external_links: string[]
}

const props = defineProps<{
  open: boolean
  account: ProxyAccountSummary | null
  busy: boolean
  domain: string
  availableInbounds: ReadonlyArray<{ id: string; inbound: Inbound }>
  availableGroups: ReadonlyArray<{ id: string; group: Group }>
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  submit: [payload: ClientEditorSubmitPayload]
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const GIB = 1024 * 1024 * 1024

type ClientTab = 'basic' | 'credentials' | 'links'
const activeTab = ref<ClientTab>('basic')
const validationError = ref<string | null>(null)

// Basic tab state
const username = ref('')
const authMode = ref<ProxyAuthMode>('direct')
const enabled = ref(true)
const selectedInbounds = ref<string[]>([])
const selectedGroups = ref<string[]>([])
const quotaGb = ref('')
const expiresDate = ref('')
const limitIp = ref('')
const startAfterFirstUse = ref(false)
const resetCycle = ref<ClientResetCycle>('none')
const deviceLimit = ref('2')
const portalPassword = ref('')
const resetPortalPassword = ref('')
const resettingPortalPassword = ref(false)

// Credentials tab state
const clientUuid = ref('')
const clientPassword = ref('')
const subId = ref('')
const rotateSubIdOnSave = ref(false)
const flow = ref<string>('none')

// Links tab state
const externalLinksText = ref('')

const isEdit = computed(() => Boolean(props.account))

const tabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: t('access.clients.editor.tabBasic'), icon: 'sliders' },
  { id: 'credentials', label: t('access.clients.editor.tabCredentials'), icon: 'key' },
  { id: 'links', label: t('access.clients.editor.tabLinks'), icon: 'link' },
])

const quotaPresets = computed<Array<{ label: string; value: string }>>(() => [
  { label: t('access.clients.editor.presetUnlimited'), value: '' },
  { label: '100 GB', value: '100' },
  { label: '500 GB', value: '500' },
  { label: '1 TB', value: '1024' },
])

const expiryPresets = computed<Array<{ label: string; days: number | null }>>(() => [
  { label: t('access.clients.editor.presetNeverExpire'), days: null },
  { label: t('access.clients.editor.presetPlus30d'), days: 30 },
  { label: t('access.clients.editor.presetPlus90d'), days: 90 },
  { label: t('access.clients.editor.presetPlus1y'), days: 365 },
])

function applyExpiryPreset(days: number | null) {
  if (days === null) {
    expiresDate.value = ''
    return
  }
  const targetSec = Math.floor(Date.now() / 1000) + days * 86_400
  expiresDate.value = unixToDateInput(targetSec)
}

function selectAllInbounds() {
  selectedInbounds.value = props.availableInbounds.map(entry => entry.id)
}

function clearAllInbounds() {
  selectedInbounds.value = []
}

function selectAllGroups() {
  selectedGroups.value = props.availableGroups.map(entry => entry.id)
}

function clearAllGroups() {
  selectedGroups.value = []
}

const resetCycleOptions = computed<DkSelectOption[]>(() => [
  { value: 'none', label: t('access.clients.editor.resetCycleNone') },
  { value: 'daily', label: t('access.clients.editor.resetCycleDaily') },
  { value: 'weekly', label: t('access.clients.editor.resetCycleWeekly') },
  { value: 'monthly', label: t('access.clients.editor.resetCycleMonthly') },
])

const flowOptions = computed<DkSelectOption[]>(() => [
  { value: 'none', label: t('access.common.none') },
  { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
  { value: 'xtls-rprx-vision-udp443', label: 'xtls-rprx-vision-udp443' },
])

function generateUuidV4(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, ch => {
    const r = Math.floor(Math.random() * 16)
    const v = ch === 'x' ? r : (r & 0x3) | 0x8
    return v.toString(16)
  })
}

function generateRandomToken(length: number, alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'): string {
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

function pad2(n: number): string {
  return String(n).padStart(2, '0')
}

function unixToDateInput(ts?: number | null): string {
  if (!ts) return ''
  const d = new Date(ts * 1000)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`
}

function dateInputToUnix(raw: string): number | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const ms = Date.parse(`${trimmed}T23:59:59Z`)
  if (!Number.isFinite(ms) || ms <= 0) return null
  return Math.floor(ms / 1000)
}

function hydrate() {
  activeTab.value = 'basic'
  validationError.value = null
  rotateSubIdOnSave.value = false
  portalPassword.value = ''
  resetPortalPassword.value = ''

  if (props.account) {
    const acct = props.account
    username.value = acct.username
    authMode.value = acct.auth_mode ?? 'direct'
    enabled.value = !acct.disabled
    selectedInbounds.value = [...(acct.inbounds ?? [])]
    selectedGroups.value = [...(acct.groups ?? [])]
    quotaGb.value = acct.quota_bytes && acct.quota_bytes > 0
      ? Number((acct.quota_bytes / GIB).toFixed(2)).toString()
      : ''
    expiresDate.value = unixToDateInput(acct.expires_at)
    limitIp.value = acct.limit_ip && acct.limit_ip > 0 ? String(acct.limit_ip) : ''
    startAfterFirstUse.value = Boolean(acct.start_after_first_use)
    resetCycle.value = acct.reset_cycle ?? 'none'
    deviceLimit.value = String(acct.device_limit || 2)
    clientUuid.value = acct.uuid || generateUuidV4()
    clientPassword.value = acct.password || ''
    subId.value = acct.sub_id || ''
    flow.value = acct.flow || 'none'
    externalLinksText.value = (acct.external_links ?? []).join('\n')
  } else {
    username.value = ''
    authMode.value = 'direct'
    enabled.value = true
    selectedInbounds.value = []
    selectedGroups.value = []
    quotaGb.value = ''
    expiresDate.value = ''
    limitIp.value = ''
    startAfterFirstUse.value = false
    resetCycle.value = 'none'
    deviceLimit.value = '2'
    clientUuid.value = generateUuidV4()
    clientPassword.value = generateRandomToken(24)
    subId.value = generateRandomToken(16, 'abcdefghijklmnopqrstuvwxyz0123456789')
    flow.value = 'none'
    externalLinksText.value = ''
  }
}

watch(
  () => [props.open, props.account] as const,
  ([isOpen]) => {
    if (isOpen) hydrate()
  },
  { immediate: true },
)

const directSubUrlPreview = computed(() => {
  if (rotateSubIdOnSave.value) {
    return t('access.clients.editor.subUrlPendingRotation')
  }
  const cleanSub = subId.value.trim()
  if (!cleanSub) return ''
  if (props.account?.sub_url && cleanSub === props.account.sub_id) {
    return props.account.sub_url
  }
  const baseHost = props.domain
    ? `https://${props.domain}`
    : (typeof window !== 'undefined' ? window.location.origin : '')
  return `${baseHost}/nodes/sub/${encodeURIComponent(cleanSub)}`
})

function toggleSelection(list: string[], id: string, checked: boolean): string[] {
  if (checked) {
    return list.includes(id) ? list : [...list, id]
  }
  return list.filter(x => x !== id)
}

function regenerateUuid() {
  clientUuid.value = generateUuidV4()
}

function regeneratePassword() {
  clientPassword.value = generateRandomToken(24)
}

function triggerRotateSubId() {
  if (isEdit.value) {
    rotateSubIdOnSave.value = !rotateSubIdOnSave.value
  } else {
    subId.value = generateRandomToken(16, 'abcdefghijklmnopqrstuvwxyz0123456789')
  }
}

async function onResetPortalPassword() {
  if (!props.account || resetPortalPassword.value.length < 6) return
  resettingPortalPassword.value = true
  try {
    await runProxyAccessAction({
      action: 'reset_password',
      payload: {
        id: props.account.id,
        password: resetPortalPassword.value,
      },
    })
    resetPortalPassword.value = ''
    toast.success(t('access.clients.editor.portalPasswordResetToast', { username: props.account.username }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    resettingPortalPassword.value = false
  }
}

function onSubmit() {
  validationError.value = null
  const cleanUsername = username.value.trim()
  if (!cleanUsername) {
    validationError.value = t('access.clients.editor.errUsernameRequired')
    activeTab.value = 'basic'
    return
  }

  if (!isEdit.value && authMode.value === 'device_claim' && portalPassword.value.length < 6) {
    validationError.value = t('access.clients.editor.errPortalPasswordRequired')
    activeTab.value = 'basic'
    return
  }

  const quotaParsed = Number.parseFloat(quotaGb.value)
  const quotaBytes = Number.isFinite(quotaParsed) && quotaParsed > 0
    ? Math.round(quotaParsed * GIB)
    : null

  const parsedLimitIp = Number.parseInt(limitIp.value, 10)
  const normalizedLimitIp = Number.isFinite(parsedLimitIp) && parsedLimitIp > 0
    ? parsedLimitIp
    : null

  const expiresAt = dateInputToUnix(expiresDate.value)
  const parsedDeviceLimit = Math.max(1, Number.parseInt(deviceLimit.value, 10) || 2)
  const externalLinks = externalLinksText.value
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)

  const resolvedFlow = flow.value && flow.value !== 'none' ? flow.value : null

  const payload: ClientEditorSubmitPayload = {
    isEdit: isEdit.value,
    id: props.account?.id,
    username: cleanUsername,
    auth_mode: authMode.value,
    disabled: !enabled.value,
    device_limit: parsedDeviceLimit,
    uuid: clientUuid.value.trim() || generateUuidV4(),
    flow: resolvedFlow,
    clear_flow: isEdit.value && resolvedFlow === null,
    limit_ip: normalizedLimitIp,
    start_after_first_use: startAfterFirstUse.value,
    reset_cycle: resetCycle.value,
    quota_bytes: quotaBytes,
    expires_at: expiresAt,
    clear_expires_at: isEdit.value && expiresAt === null,
    inbounds: [...selectedInbounds.value],
    groups: [...selectedGroups.value],
    external_links: externalLinks,
  }

  if (isEdit.value) {
    if (clientPassword.value.trim()) {
      payload.password = clientPassword.value.trim()
    }
    if (rotateSubIdOnSave.value) {
      payload.rotate_sub_id = true
    } else if (subId.value.trim() && subId.value.trim() !== props.account?.sub_id) {
      payload.sub_id = subId.value.trim()
    }
  } else {
    if (authMode.value === 'device_claim') {
      payload.password = portalPassword.value
      if (clientPassword.value.trim()) {
        payload.protocol_password = clientPassword.value.trim()
      }
    } else if (clientPassword.value.trim()) {
      payload.password = clientPassword.value.trim()
    }
    if (subId.value.trim()) {
      payload.sub_id = subId.value.trim()
    }
  }

  emit('submit', payload)
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="isEdit
      ? t('access.clients.editAccountTitle', { username: account?.username ?? '' })
      : t('access.clients.createAccountTitle')"
    :subtitle="t('access.clients.accountDrawerSubtitle')"
    width="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-client-editor">
      <DkBanner v-if="validationError" tone="danger" :title="validationError" />

      <DkTabs
        :model-value="activeTab"
        :items="tabs"
        :label="t('access.clients.editor.tabsLabel')"
        @update:model-value="v => { activeTab = v as ClientTab }"
      />

      <!-- TAB 1: BASIC -->
      <div v-show="activeTab === 'basic'" class="nc-tab-pane">
        <DkField
          v-model="username"
          :label="t('access.clients.usernameLabel')"
          placeholder="alice"
          required
        />

        <DkSwitch
          v-if="isEdit"
          v-model="enabled"
          justify="between"
          :label="t('access.clients.editor.enabledLabel')"
          :description="t('access.clients.editor.enabledDesc')"
        />

        <div class="nc-grid-2">
          <div class="nc-preset-field">
            <DkField
              v-model="quotaGb"
              type="number"
              :label="t('access.clients.quotaGbLabel')"
              :placeholder="t('access.clients.quotaUnlimitedPlaceholder')"
              :supporting-text="t('access.clients.quotaGbHint')"
            />
            <div class="nc-preset-chips">
              <DkButton
                v-for="preset in quotaPresets"
                :key="preset.label"
                :variant="quotaGb === preset.value ? 'tonal' : 'text'"
                size="sm"
                @click="quotaGb = preset.value"
              >
                {{ preset.label }}
              </DkButton>
            </div>
          </div>

          <div class="nc-preset-field">
            <DkField
              v-model="expiresDate"
              type="date"
              :label="t('access.clients.expiresAtLabel')"
              :supporting-text="t('access.clients.expiresAtHint')"
            />
            <div class="nc-preset-chips">
              <DkButton
                v-for="preset in expiryPresets"
                :key="preset.label"
                :variant="preset.days === null && !expiresDate ? 'tonal' : 'text'"
                size="sm"
                @click="applyExpiryPreset(preset.days)"
              >
                {{ preset.label }}
              </DkButton>
            </div>
          </div>
        </div>

        <div class="nc-grid-2">
          <DkField
            v-model="limitIp"
            type="number"
            :label="t('access.clients.editor.limitIpLabel')"
            :placeholder="t('access.clients.editor.limitIpPlaceholder')"
            :supporting-text="t('access.clients.editor.limitIpHint')"
          />
          <DkSelect
            v-model="resetCycle"
            :label="t('access.clients.editor.resetCycleLabel')"
            :options="resetCycleOptions"
          />
        </div>

        <DkSwitch
          v-model="startAfterFirstUse"
          justify="between"
          :label="t('access.clients.editor.startAfterFirstUseLabel')"
          :description="t('access.clients.editor.startAfterFirstUseDesc')"
        />

        <DkSection :title="t('access.clients.editor.inboundsLabel')">
          <template v-if="availableInbounds.length" #actions>
            <div class="nc-checklist-actions">
              <DkButton variant="text" size="sm" @click="selectAllInbounds">
                {{ t('access.common.selectAll') }}
              </DkButton>
              <DkButton variant="text" size="sm" :disabled="selectedInbounds.length === 0" @click="clearAllInbounds">
                {{ t('access.common.clearAll') }}
              </DkButton>
            </div>
          </template>
          <p v-if="availableInbounds.length && selectedInbounds.length === 0" class="nc-inline-hint">
            {{ t('access.clients.editor.inboundsAllAllowedHint') }}
          </p>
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

        <DkSection :title="t('access.clients.groupsLabel')">
          <template v-if="availableGroups.length" #actions>
            <div class="nc-checklist-actions">
              <DkButton variant="text" size="sm" @click="selectAllGroups">
                {{ t('access.common.selectAll') }}
              </DkButton>
              <DkButton variant="text" size="sm" :disabled="selectedGroups.length === 0" @click="clearAllGroups">
                {{ t('access.common.clearAll') }}
              </DkButton>
            </div>
          </template>
          <p v-if="availableGroups.length && selectedGroups.length === 0" class="nc-inline-hint">
            {{ t('access.clients.editor.groupsAllAllowedHint') }}
          </p>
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

        <details class="nc-legacy-portal-disclosure" :open="authMode === 'device_claim'">
          <summary class="nc-legacy-portal-disclosure__summary">
            <span class="nc-legacy-portal-disclosure__title">
              {{ t('access.clients.editor.deviceClaimSection') }}
            </span>
            <div class="nc-legacy-portal-disclosure__meta">
              <DkBadge :tone="authMode === 'device_claim' ? 'info' : 'neutral'" size="sm">
                {{ authMode === 'device_claim'
                  ? t('access.clients.editor.authModeDeviceClaim')
                  : t('access.clients.editor.authModeDirect') }}
              </DkBadge>
              <DkIcon name="chevron-down" :size="14" class="nc-legacy-portal-disclosure__chevron" />
            </div>
          </summary>
          <div class="nc-legacy-portal-disclosure__body">
            <DkSwitch
              :model-value="authMode === 'device_claim'"
              justify="between"
              :label="t('access.clients.editor.enableDeviceClaimLabel')"
              :description="t('access.clients.editor.enableDeviceClaimDesc')"
              @update:model-value="v => { authMode = v ? 'device_claim' : 'direct' }"
            />

            <template v-if="authMode === 'device_claim'">
              <div class="nc-grid-2">
                <DkField
                  v-model="deviceLimit"
                  type="number"
                  :label="t('access.clients.deviceLimitLabel')"
                />
                <DkField
                  v-if="!isEdit"
                  v-model="portalPassword"
                  type="password"
                  :label="t('access.clients.passwordLabel')"
                  :placeholder="t('access.clients.passwordPlaceholder')"
                  required
                />
              </div>
              <div v-if="isEdit" class="nc-cred-row">
                <DkField
                  v-model="resetPortalPassword"
                  type="password"
                  class="nc-cred-row__field"
                  :label="t('access.clients.editor.resetPortalPasswordLabel')"
                  :placeholder="t('access.clients.passwordPlaceholder')"
                  :supporting-text="t('access.clients.editor.resetPortalPasswordHint')"
                />
                <DkButton
                  variant="tonal"
                  size="sm"
                  icon="key"
                  :loading="resettingPortalPassword"
                  :disabled="busy || resettingPortalPassword || resetPortalPassword.length < 6"
                  @click="onResetPortalPassword"
                >
                  {{ t('access.clients.editor.resetPortalPasswordAction') }}
                </DkButton>
              </div>
            </template>
          </div>
        </details>
      </div>

      <!-- TAB 2: CREDENTIALS -->
      <div v-show="activeTab === 'credentials'" class="nc-tab-pane">
        <div class="nc-cred-row">
          <DkField
            v-model="clientUuid"
            class="nc-cred-row__field"
            :label="t('access.clients.editor.uuidLabel')"
            :supporting-text="t('access.clients.editor.uuidHint')"
          />
          <DkIconButton
            icon="refresh-cw"
            :label="t('access.clients.editor.regenerateUuidAction')"
            @click="regenerateUuid"
          />
        </div>

        <div class="nc-cred-row">
          <DkField
            v-model="clientPassword"
            class="nc-cred-row__field"
            :label="t('access.clients.editor.protocolPasswordLabel')"
            :supporting-text="t('access.clients.editor.protocolPasswordHint')"
          />
          <DkIconButton
            icon="refresh-cw"
            :label="t('access.clients.editor.regeneratePasswordAction')"
            @click="regeneratePassword"
          />
        </div>

        <div class="nc-cred-row">
          <DkField
            v-model="subId"
            class="nc-cred-row__field"
            :disabled="rotateSubIdOnSave"
            :label="t('access.clients.editor.subIdLabel')"
            :supporting-text="rotateSubIdOnSave
              ? t('access.clients.editor.subIdRotateQueuedHint')
              : t('access.clients.editor.subIdHint')"
          />
          <DkButton
            :variant="rotateSubIdOnSave ? 'filled' : 'tonal'"
            size="sm"
            icon="refresh-cw"
            @click="triggerRotateSubId"
          >
            {{ rotateSubIdOnSave ? t('access.clients.editor.cancelRotateAction') : t('access.clients.editor.rotateSubIdAction') }}
          </DkButton>
        </div>

        <DkSelect
          v-model="flow"
          :label="t('access.clients.editor.flowLabel')"
          :options="flowOptions"
        />
      </div>

      <!-- TAB 3: LINKS -->
      <div v-show="activeTab === 'links'" class="nc-tab-pane">
        <DkSection :title="t('access.clients.editor.directSubUrlTitle')">
          <div v-if="directSubUrlPreview && !rotateSubIdOnSave" class="nc-sub-preview">
            <DkCopyable :value="directSubUrlPreview" mono />
            <DkBadge tone="info" size="sm">{{ t('access.clients.editor.zeroHeaderSubBadge') }}</DkBadge>
          </div>
          <p v-else class="nc-muted">
            {{ directSubUrlPreview || t('access.clients.editor.subUrlUnavailableHint') }}
          </p>
        </DkSection>

        <DkField
          v-model="externalLinksText"
          type="textarea"
          :rows="6"
          :label="t('access.clients.editor.externalLinksLabel')"
          :placeholder="t('access.clients.editor.externalLinksPlaceholder')"
          :supporting-text="t('access.clients.editor.externalLinksHint')"
        />
      </div>
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="busy" @click="emit('update:open', false)">
        {{ t('access.clients.cancelAction') }}
      </DkButton>
      <DkButton variant="filled" icon="check" :loading="busy" @click="onSubmit">
        {{ isEdit ? t('access.common.save') : t('access.clients.createAccountAction') }}
      </DkButton>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-client-editor {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nc-tab-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 12px;
  align-items: start;
}

.nc-preset-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.nc-preset-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.nc-checklist-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.nc-inline-hint {
  margin: 0 0 8px;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}

.nc-legacy-portal-disclosure {
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface-container-low);
}

.nc-legacy-portal-disclosure__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px;
  cursor: pointer;
  list-style: none;
  user-select: none;
}

.nc-legacy-portal-disclosure__summary::-webkit-details-marker {
  display: none;
}

.nc-legacy-portal-disclosure__title {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}

.nc-legacy-portal-disclosure__meta {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.nc-legacy-portal-disclosure__chevron {
  color: var(--md-sys-color-on-surface-variant);
  transition: transform 0.16s ease;
}

.nc-legacy-portal-disclosure[open] .nc-legacy-portal-disclosure__chevron {
  transform: rotate(180deg);
}

.nc-legacy-portal-disclosure__body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 10px 12px 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}

.nc-check-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
  gap: 8px;
}

.nc-cred-row {
  display: flex;
  align-items: flex-end;
  gap: 8px;
}

.nc-cred-row__field {
  flex: 1 1 auto;
  min-width: 0;
}

.nc-sub-preview {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
