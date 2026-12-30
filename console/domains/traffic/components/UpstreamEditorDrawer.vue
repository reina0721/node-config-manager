<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkDrawer,
  DkField,
  DkGrid,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  DkText,
  useToast,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type {
  CatalogueCommitResponse,
  CatalogueEdit,
  EgressProtocol,
  Upstream,
} from '../api/trafficApi.ts'
import { protocolUsesTls } from '../composables/useTrafficCatalogue.ts'

const props = defineProps<{
  open: boolean
  editingId: string | null
  initialValue: Upstream | null
  upstreams: Record<string, Upstream>
  hasStoredCredential: boolean
  busy: boolean
  onDryRun: (edits: CatalogueEdit[]) => Promise<CatalogueCommitResponse | null>
  onCommit: (edits: CatalogueEdit[]) => Promise<CatalogueCommitResponse | null>
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const { t } = useConsoleI18n()
const toast = useToast()

type SingleProtocol = Exclude<EgressProtocol, 'round-robin'>
type CredMode = 'keep' | 'set' | 'clear'

const SINGLE_PROTOCOLS: ReadonlyArray<{ value: SingleProtocol; label: string }> = [
  { value: 'socks5', label: 'SOCKS5' },
  { value: 'socks5-tls', label: 'SOCKS5 over TLS' },
  { value: 'https-connect', label: 'HTTPS Connect' },
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'shadowsocks', label: 'Shadowsocks' },
  { value: 'shadowsocks-2022', label: 'Shadowsocks 2022' },
  { value: 'hysteria2', label: 'Hysteria 2' },
]

const mode = ref<'single' | 'pool'>('single')
const name = ref('')
const enabled = ref(true)
const protocol = ref<SingleProtocol>('vless')
const address = ref('')
const port = ref('443')
const serverName = ref('')
const via = ref('')
const members = ref<string[]>([])

const credMode = ref<CredMode>('set')
const credUuid = ref('')
const credUsername = ref('')
const credPassword = ref('')
const credSecret = ref('')

const dryRunResult = ref<CatalogueCommitResponse | null>(null)

const isEditing = computed(() => Boolean(props.editingId))
const usesTls = computed(() => mode.value === 'single' && protocolUsesTls(protocol.value))

const modeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'single', label: t('traffic.egress.drawer.modeSingle') },
  { value: 'pool', label: t('traffic.egress.drawer.modePool') },
])

const protocolOptions = computed<DkSelectOption[]>(() =>
  SINGLE_PROTOCOLS.map(item => ({ value: item.value, label: item.label })),
)

function storedCredentialKind(proto: EgressProtocol): 'vless' | 'vmess' | 'password' | 'secret' | 'none' {
  if (proto === 'vless') return 'vless'
  if (proto === 'vmess') return 'vmess'
  if (proto === 'socks5' || proto === 'socks5-tls' || proto === 'https-connect') return 'password'
  if (proto === 'round-robin') return 'none'
  return 'secret'
}

const credCompatibleWithInitial = computed(() => {
  if (!props.initialValue) return false
  return storedCredentialKind(protocol.value) === storedCredentialKind(props.initialValue.protocol)
})

const credModeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'keep', label: t('traffic.egress.drawer.credKeep'), disabled: !credCompatibleWithInitial.value },
  { value: 'set', label: t('traffic.egress.drawer.credUpdate') },
  { value: 'clear', label: t('traffic.egress.drawer.credClear') },
])

const credKind = computed<'uuid' | 'password' | 'secret'>(() => {
  if (protocol.value === 'vless' || protocol.value === 'vmess') return 'uuid'
  if (protocol.value === 'socks5' || protocol.value === 'socks5-tls' || protocol.value === 'https-connect') {
    return 'password'
  }
  return 'secret'
})

const credOptional = computed(() => credKind.value === 'password')

function wouldFormCycle(candidateViaId: string): boolean {
  if (!props.editingId) return false
  let cursor: string | null | undefined = candidateViaId
  const seen = new Set<string>([props.editingId])
  let depth = 0
  while (cursor && depth < 12) {
    if (seen.has(cursor)) return true
    seen.add(cursor)
    cursor = props.upstreams[cursor]?.via ?? null
    depth += 1
  }
  return depth >= 7
}

const viaOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('traffic.egress.drawer.viaNone') },
  ]
  for (const [id, up] of Object.entries(props.upstreams)) {
    if (id === props.editingId) continue
    if (up.protocol === 'round-robin') continue
    if (wouldFormCycle(id)) continue
    opts.push({
      value: id,
      label: `${up.name} (${up.protocol} · ${up.address}:${up.port})`,
    })
  }
  return opts
})

const poolMemberCandidates = computed(() =>
  Object.entries(props.upstreams)
    .filter(([id, up]) => id !== props.editingId && up.protocol !== 'round-robin')
    .map(([id, up]) => ({ id, upstream: up })),
)

watch(
  () => [props.open, props.editingId, props.initialValue] as const,
  ([isOpen]) => {
    if (!isOpen) return
    dryRunResult.value = null
    credUuid.value = ''
    credUsername.value = ''
    credPassword.value = ''
    credSecret.value = ''

    const init = props.initialValue
    if (init) {
      name.value = init.name
      enabled.value = init.enabled
      if (init.protocol === 'round-robin') {
        mode.value = 'pool'
        protocol.value = 'vless'
        address.value = ''
        port.value = '443'
        serverName.value = ''
        via.value = ''
        members.value = [...(init.members ?? [])]
        credMode.value = 'keep'
      } else {
        mode.value = 'single'
        protocol.value = init.protocol
        address.value = init.address
        port.value = String(init.port || 443)
        serverName.value = init.server_name
        via.value = init.via ?? ''
        members.value = []
        credMode.value = props.hasStoredCredential ? 'keep' : 'set'
      }
    } else {
      mode.value = 'single'
      name.value = ''
      enabled.value = true
      protocol.value = 'vless'
      address.value = ''
      port.value = '443'
      serverName.value = ''
      via.value = ''
      members.value = []
      credMode.value = 'set'
    }
  },
  { immediate: true },
)

watch(protocol, (nextProto) => {
  if (
    isEditing.value
    && props.initialValue
    && credMode.value === 'keep'
    && storedCredentialKind(nextProto) !== storedCredentialKind(props.initialValue.protocol)
  ) {
    credMode.value = 'set'
  }
})

watch([mode, name, enabled, protocol, address, port, serverName, via, members, credMode, credUuid, credUsername, credPassword, credSecret], () => {
  dryRunResult.value = null
}, { deep: true })

function togglePoolMember(id: string, checked: boolean) {
  if (checked) {
    if (!members.value.includes(id)) members.value = [...members.value, id]
  } else {
    members.value = members.value.filter(m => m !== id)
  }
}

function generateSs2022Key() {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  credSecret.value = btoa(binary)
}

function generateRandomUuid() {
  credUuid.value = crypto.randomUUID()
}

function buildEditPayload(): CatalogueEdit | null {
  const trimmedName = name.value.trim()
  if (!trimmedName) {
    toast.warning(t('traffic.egress.drawer.errNameRequired'))
    return null
  }

  if (mode.value === 'pool') {
    if (enabled.value && members.value.length < 2) {
      toast.warning(t('traffic.egress.drawer.errPoolMembers'))
      return null
    }
    return {
      kind: 'upstream',
      id: props.editingId ?? null,
      value: {
        name: trimmedName,
        enabled: enabled.value,
        protocol: 'round-robin',
        address: '',
        port: 0,
        server_name: '',
        via: null,
        members: members.value,
      },
      credential: null,
      clear_credential: true,
    }
  }

  const trimmedAddr = address.value.trim()
  const parsedPort = Number.parseInt(port.value, 10)
  if (!trimmedAddr || !Number.isFinite(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    toast.warning(t('traffic.egress.drawer.errEndpointInvalid'))
    return null
  }

  const trimmedSni = usesTls.value ? serverName.value.trim() : ''
  if (usesTls.value && !trimmedSni) {
    toast.warning(t('traffic.egress.drawer.errSniRequired'))
    return null
  }

  let credentialPayload: Record<string, unknown> | null = null
  let clearCredential: boolean | null = null

  const effectiveCredMode: CredMode = isEditing.value && props.hasStoredCredential ? credMode.value : 'set'
  if (effectiveCredMode === 'clear') {
    clearCredential = true
  } else if (effectiveCredMode === 'set') {
    if (credKind.value === 'uuid') {
      const idVal = credUuid.value.trim()
      if (idVal) {
        credentialPayload = { kind: protocol.value, id: idVal }
      } else if (enabled.value) {
        toast.warning(t('traffic.egress.drawer.errCredentialRequired'))
        return null
      }
    } else if (credKind.value === 'password') {
      const u = credUsername.value.trim()
      const p = credPassword.value
      if (u || p) {
        if (!u || !p) {
          toast.warning(t('traffic.egress.drawer.errPasswordPair'))
          return null
        }
        credentialPayload = { kind: 'password', username: u, password: p }
      }
    } else {
      const sec = credSecret.value.trim()
      if (sec) {
        credentialPayload = { kind: 'secret', secret: sec }
      } else if (enabled.value) {
        toast.warning(t('traffic.egress.drawer.errCredentialRequired'))
        return null
      }
    }
  }

  return {
    kind: 'upstream',
    id: props.editingId ?? null,
    value: {
      name: trimmedName,
      enabled: enabled.value,
      protocol: protocol.value,
      address: trimmedAddr,
      port: parsedPort,
      server_name: trimmedSni,
      via: via.value || null,
      members: [],
    },
    credential: credentialPayload as unknown as Record<string, never> | null,
    clear_credential: clearCredential,
  }
}

async function handleDryRun() {
  const edit = buildEditPayload()
  if (!edit) return
  dryRunResult.value = await props.onDryRun([edit])
}

async function handleCommit() {
  const edit = buildEditPayload()
  if (!edit) return
  const res = await props.onCommit([edit])
  if (res) {
    emit('update:open', false)
  }
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="isEditing ? t('traffic.egress.drawer.editTitle') : t('traffic.egress.drawer.createTitle')"
    :subtitle="t('traffic.egress.drawer.subtitle')"
    width="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-drawer-form">
      <div class="nc-drawer-row-between">
        <DkSegmentedControl
          :model-value="mode"
          name="upstream-mode"
          :label="t('traffic.egress.drawer.modeLabel')"
          :options="modeOptions"
          @update:model-value="v => { mode = v as 'single' | 'pool' }"
        />
        <div class="nc-switch-inline">
          <DkText variant="body">{{ t('traffic.common.enabled') }}</DkText>
          <DkSwitch v-model="enabled" :aria-label="t('traffic.common.enabled')" />
        </div>
      </div>

      <DkField
        v-model="name"
        :label="t('traffic.egress.drawer.nameLabel')"
        :placeholder="t('traffic.egress.drawer.namePlaceholder')"
      />

      <!-- SINGLE ENDPOINT MODE -->
      <template v-if="mode === 'single'">
        <DkSelect
          :model-value="protocol"
          :label="t('traffic.egress.drawer.protocolLabel')"
          :options="protocolOptions"
          @update:model-value="v => { protocol = v as SingleProtocol }"
        />

        <DkGrid :cols="2" gap="md">
          <DkField
            v-model="address"
            :label="t('traffic.egress.drawer.addressLabel')"
            placeholder="relay.example.com"
          />
          <DkField
            v-model="port"
            type="number"
            :label="t('traffic.egress.drawer.portLabel')"
            placeholder="443"
          />
        </DkGrid>

        <DkField
          v-if="usesTls"
          v-model="serverName"
          :label="t('traffic.egress.drawer.sniLabel')"
          :placeholder="t('traffic.egress.drawer.sniPlaceholder')"
        />

        <DkSelect
          v-model="via"
          :label="t('traffic.egress.drawer.viaLabel')"
          :options="viaOptions"
        />

        <!-- WRITE-ONLY CREDENTIAL SECTION -->
        <div class="nc-cred-box">
          <div class="nc-cred-box__head">
            <DkText variant="card-title" as="h3">{{ t('traffic.egress.drawer.credSectionTitle') }}</DkText>
            <DkBadge :tone="hasStoredCredential ? 'success' : 'neutral'" size="sm">
              {{ hasStoredCredential ? t('traffic.egress.credConfigured') : t('traffic.egress.credUnconfigured') }}
            </DkBadge>
          </div>
          <DkText variant="caption" tone="muted">
            {{ credOptional ? t('traffic.egress.drawer.credOptionalHint') : t('traffic.egress.drawer.credWriteOnlyHint') }}
          </DkText>

          <DkSegmentedControl
            v-if="isEditing && hasStoredCredential"
            :model-value="credMode"
            name="upstream-cred-mode"
            hide-label
            :label="t('traffic.egress.drawer.credSectionTitle')"
            :options="credModeOptions"
            @update:model-value="v => { credMode = v as CredMode }"
          />

          <template v-if="!isEditing || !hasStoredCredential || credMode === 'set'">
            <div v-if="credKind === 'uuid'" class="nc-cred-gen-row">
              <DkField
                v-model="credUuid"
                :label="t('traffic.egress.drawer.credUuidLabel')"
                placeholder="00000000-0000-4000-8000-000000000000"
              />
              <DkButton variant="tonal" size="sm" icon="sparkles" @click="generateRandomUuid">
                {{ t('traffic.egress.drawer.generateUuid') }}
              </DkButton>
            </div>

            <DkGrid v-else-if="credKind === 'password'" :cols="2" gap="md">
              <DkField
                v-model="credUsername"
                :label="t('traffic.egress.drawer.credUsernameLabel')"
                :placeholder="t('traffic.egress.drawer.optionalPlaceholder')"
              />
              <DkField
                v-model="credPassword"
                type="password"
                :label="t('traffic.egress.drawer.credPasswordLabel')"
                :placeholder="t('traffic.egress.drawer.optionalPlaceholder')"
              />
            </DkGrid>

            <div v-else class="nc-cred-gen-row">
              <DkField
                v-model="credSecret"
                :type="protocol === 'shadowsocks-2022' ? 'text' : 'password'"
                :label="protocol === 'shadowsocks-2022' ? t('traffic.egress.drawer.credSs2022Label') : t('traffic.egress.drawer.credSecretLabel')"
                :placeholder="protocol === 'shadowsocks-2022' ? t('traffic.egress.drawer.credSs2022Placeholder') : t('traffic.egress.drawer.credSecretPlaceholder')"
              />
              <DkButton
                v-if="protocol === 'shadowsocks-2022'"
                variant="tonal"
                size="sm"
                icon="sparkles"
                @click="generateSs2022Key"
              >
                {{ t('traffic.egress.drawer.generateSs2022') }}
              </DkButton>
            </div>
          </template>
        </div>
      </template>

      <!-- ROUND-ROBIN POOL MODE -->
      <template v-else>
        <DkBanner
          tone="info"
          :title="t('traffic.egress.drawer.poolTitle')"
          :description="t('traffic.egress.drawer.poolDesc')"
        />
        <div v-if="poolMemberCandidates.length === 0" class="nc-empty-hint">
          <DkText variant="caption" tone="muted">{{ t('traffic.egress.drawer.poolNoCandidates') }}</DkText>
        </div>
        <div v-else class="nc-member-list">
          <label
            v-for="item in poolMemberCandidates"
            :key="item.id"
            class="nc-member-item"
          >
            <DkCheckbox
              :model-value="members.includes(item.id)"
              @update:model-value="v => togglePoolMember(item.id, Boolean(v))"
            />
            <span class="nc-member-item__info">
              <strong>{{ item.upstream.name }}</strong>
              <DkText as="span" variant="mono" tone="muted">
                {{ item.upstream.protocol }} · {{ item.upstream.address }}:{{ item.upstream.port }}
              </DkText>
            </span>
            <DkBadge :tone="item.upstream.enabled ? 'success' : 'neutral'" size="sm">
              {{ item.upstream.enabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
            </DkBadge>
          </label>
        </div>
      </template>

      <!-- DRY RUN PREVIEW -->
      <div v-if="dryRunResult" class="nc-dry-run-box">
        <DkText variant="caption" tone="muted">{{ t('traffic.common.dryRunImpact') }}</DkText>
        <div class="nc-impact-chips">
          <DkBadge
            v-for="act in dryRunResult.impact_actions"
            :key="act"
            :tone="act === 'noop' || act === 'symlink_flip' ? 'success' : 'warning'"
            size="sm"
          >
            {{ act }}
          </DkBadge>
          <DkBadge v-if="dryRunResult.impact_actions.length === 0" tone="success" size="sm">
            noop
          </DkBadge>
        </div>
      </div>
    </div>

    <template #footer>
      <div class="nc-drawer-footer">
        <DkButton variant="text" :disabled="busy" @click="emit('update:open', false)">
          {{ t('traffic.common.cancel') }}
        </DkButton>
        <div class="nc-drawer-footer__right">
          <DkButton variant="tonal" icon="shield-check" :loading="busy" @click="handleDryRun">
            {{ t('traffic.common.dryRun') }}
          </DkButton>
          <DkButton variant="filled" icon="check" :loading="busy" @click="handleCommit">
            {{ t('traffic.common.saveAndApply') }}
          </DkButton>
        </div>
      </div>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-drawer-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.nc-drawer-row-between {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}

.nc-switch-inline {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.nc-cred-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
}

.nc-cred-box__head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.nc-cred-gen-row {
  display: flex;
  align-items: flex-end;
  gap: 8px;
}

.nc-cred-gen-row > :first-child {
  flex: 1;
}

.nc-member-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-member-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
  cursor: pointer;
}

.nc-member-item__info {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-inline-size: 0;
  gap: 2px;
}

.nc-empty-hint {
  padding: 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
}

.nc-dry-run-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
}

.nc-impact-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.nc-drawer-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  width: 100%;
  gap: 12px;
}

.nc-drawer-footer__right {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>
