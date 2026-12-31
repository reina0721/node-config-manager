<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBanner,
  DkButton,
  DkCollapse,
  DkCopyable,
  DkField,
  DkIconButton,
  DkSection,
  DkSelect,
  DkSwitch,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type {
  HysteriaCongestion,
  HysteriaMasqueradeKind,
  KeygenKind,
  MixedAuth,
  Protocol,
  ProtocolCapabilityEntry,
  TunnelNetwork,
} from '../../api/accessApi.ts'
import {
  FALLBACK_SS2022_METHODS,
  FALLBACK_SS_AEAD_METHODS,
  generateRandomPassword,
  hasAwgObfs,
  hasVlessTestseed,
  nextDraftRowKey,
  type InboundProtocolDraft,
} from './inboundFormModel.ts'

const props = defineProps<{
  protocol: Protocol
  protocolCap: ProtocolCapabilityEntry | null
  supportsVlessFlow: boolean
  keygenBusy: KeygenKind | null
  generatedVlessEnc: { encryption: string; decryption: string } | null
  wgPublicKey: string
}>()

const emit = defineEmits<{
  keygen: [kind: KeygenKind]
}>()

const draft = defineModel<InboundProtocolDraft>('draft', { required: true })
const flow = defineModel<string>('flow', { required: true })
const vlessEncryption = defineModel<boolean>('vlessEncryption', { required: true })
const generatedUuid = defineModel<string>('generatedUuid', { required: true })
const generatedSsPassword = defineModel<string>('generatedSsPassword', { required: true })
const wgPrivateKey = defineModel<string>('wgPrivateKey', { required: true })

// Tunnel & Tun top-level fields
const tunnelListen = defineModel<string>('tunnelListen', { required: true })
const tunnelNetwork = defineModel<TunnelNetwork>('tunnelNetwork', { required: true })
const tunnelTarget = defineModel<string>('tunnelTarget', { required: true })
const tunnelTargetPort = defineModel<string>('tunnelTargetPort', { required: true })
const tunnelSources = defineModel<string>('tunnelSources', { required: true })
const tunNamespace = defineModel<string>('tunNamespace', { required: true })
const tunInterface = defineModel<string>('tunInterface', { required: true })
const tunGateway = defineModel<string>('tunGateway', { required: true })
const tunSources = defineModel<string>('tunSources', { required: true })
const tunDestinations = defineModel<string>('tunDestinations', { required: true })

const { t } = useConsoleI18n()

const showTestseed = ref(false)
const showAwgObfs = ref(false)

watch(
  () => draft.value,
  (next) => {
    showTestseed.value = hasVlessTestseed(next)
    showAwgObfs.value = hasAwgObfs(next)
  },
  { immediate: true },
)

const isVless = computed(() => props.protocol === 'vless')
const isVmess = computed(() => props.protocol === 'vmess')
const isTrojan = computed(() => props.protocol === 'trojan')
const isShadowsocks = computed(() => props.protocol === 'shadowsocks' || props.protocol === 'shadowsocks-2022')
const isWireguard = computed(() => props.protocol === 'wireguard')
const isAmneziawg = computed(() => props.protocol === 'amneziawg')
const isHysteria2 = computed(() => props.protocol === 'hysteria2')
const isHttp = computed(() => props.protocol === 'http')
const isMixed = computed(() => props.protocol === 'mixed')
const isTunnel = computed(() => props.protocol === 'tunnel')
const isMasque = computed(() => props.protocol === 'masque')
const isTun = computed(() => props.protocol === 'tun')
const isTuic = computed(() => props.protocol === 'tuic')
const isMtproto = computed(() => props.protocol === 'mtproto')

const supportsVlessEnc = computed(() =>
  props.protocolCap ? props.protocolCap.supports_vless_encryption : isVless.value,
)
const supportsFallbacks = computed(() =>
  props.protocolCap ? props.protocolCap.supports_fallbacks : (isVless.value || isTrojan.value),
)

const flowOptions: DkSelectOption[] = [
  { value: 'none', label: 'none' },
  { value: 'vision', label: 'xtls-rprx-vision' },
]

const ssMethodOptions = computed<DkSelectOption[]>(() => {
  const fromCap = props.protocolCap?.allowed_ciphers
  const list = fromCap && fromCap.length > 0
    ? fromCap
    : (props.protocol === 'shadowsocks' ? [...FALLBACK_SS_AEAD_METHODS] : [...FALLBACK_SS2022_METHODS])
  return list.map(m => ({ value: m, label: m }))
})

const ssKeygenKind = computed<KeygenKind>(() =>
  draft.value.ss_method === '2022-blake3-aes-128-gcm' ? 'ss2022_aes128' : 'ss2022_aes256',
)

const tunnelNetworkOptions: DkSelectOption[] = [
  { value: 'both', label: 'TCP + UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
]

const xverOptions = computed<DkSelectOption[]>(() => [
  { value: '0', label: t('access.inbounds.xverOffOption') },
  { value: '1', label: '1 (PROXY v1)' },
  { value: '2', label: '2 (PROXY v2)' },
])

const hy2CongestionOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.common.default') },
  { value: 'bbr', label: 'bbr' },
  { value: 'brutal', label: 'brutal' },
  { value: 'force-brutal', label: 'force-brutal' },
  { value: 'reno', label: 'reno' },
])

const hy2MasqKindOptions = computed<DkSelectOption[]>(() => [
  { value: 'none', label: t('access.common.none') },
  { value: 'file', label: 'file' },
  { value: 'proxy', label: 'proxy' },
  { value: 'string', label: 'string' },
])

const mixedAuthOptions: DkSelectOption[] = [
  { value: 'noauth', label: 'noauth' },
  { value: 'password', label: 'password' },
]

const tuicCongestionOptions: DkSelectOption[] = [
  { value: 'bbr', label: 'bbr' },
  { value: 'cubic', label: 'cubic' },
  { value: 'new_reno', label: 'new_reno' },
]

function addFallback() {
  draft.value.fallbacks.push({ _key: nextDraftRowKey(), name: '', alpn: '', path: '', dest: '', xver: '0' })
}

function removeFallback(idx: number) {
  draft.value.fallbacks.splice(idx, 1)
}

function addAccount() {
  draft.value.accounts.push({ _key: nextDraftRowKey(), user: '', pass: '' })
}

function removeAccount(idx: number) {
  draft.value.accounts.splice(idx, 1)
}

function addWgPeer() {
  draft.value.wg_peers.push({
    _key: nextDraftRowKey(),
    public_key: '',
    pre_shared_key: '',
    endpoint: '',
    keep_alive: '',
    allowed_ips: '',
    email: '',
  })
}

function removeWgPeer(idx: number) {
  draft.value.wg_peers.splice(idx, 1)
}

function addPortMap() {
  draft.value.tunnel_port_map.push({ _key: nextDraftRowKey(), key: '', value: '' })
}

function removePortMap(idx: number) {
  draft.value.tunnel_port_map.splice(idx, 1)
}

function generateSalamanderPassword() {
  draft.value.hy2_salamander_password = generateRandomPassword(24)
}
</script>

<template>
  <div class="nc-tab-pane">
    <!-- VLESS -->
    <template v-if="isVless">
      <DkSelect
        v-if="supportsVlessFlow"
        v-model="flow"
        :label="t('access.inbounds.flowLabel')"
        :options="flowOptions"
      />

      <DkSwitch
        v-if="supportsVlessEnc"
        v-model="vlessEncryption"
        justify="between"
        :label="t('access.inbounds.vlessEncLabel')"
      />

      <DkSection
        v-if="supportsVlessFlow && flow === 'vision'"
        :title="t('access.inbounds.vlessTestseedTitle')"
        surface="low"
        padding="sm"
      >
        <template #actions>
          <DkButton
            variant="text"
            size="sm"
            :icon="showTestseed ? 'chevron-up' : 'chevron-down'"
            @click="showTestseed = !showTestseed"
          >
            {{ showTestseed ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
          </DkButton>
        </template>
        <DkCollapse :open="showTestseed">
          <div class="nc-grid-4">
            <DkField v-model="draft.testseed0" type="number" label="seed[0]" placeholder="900" />
            <DkField v-model="draft.testseed1" type="number" label="seed[1]" placeholder="500" />
            <DkField v-model="draft.testseed2" type="number" label="seed[2]" placeholder="900" />
            <DkField v-model="draft.testseed3" type="number" label="seed[3]" placeholder="256" />
          </div>
        </DkCollapse>
      </DkSection>

      <DkSection :title="t('access.inbounds.keygenSectionTitle')">
        <div class="nc-keygen-field-row">
          <DkField
            v-model="generatedUuid"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenUuidLabel')"
            :placeholder="t('access.inbounds.keygenUuidPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="key"
            :loading="keygenBusy === 'uuid'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'uuid')"
          >
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>
        <div v-if="supportsVlessEnc" class="nc-keygen-actions">
          <DkButton
            variant="tonal"
            size="sm"
            icon="sparkles"
            :loading="keygenBusy === 'vless_encryption'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'vless_encryption')"
          >
            {{ t('access.inbounds.keygenVlessEncAction') }}
          </DkButton>
        </div>
        <div v-if="generatedVlessEnc" class="nc-keygen-output">
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.keygenEncryptionLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="generatedVlessEnc.encryption" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ generatedVlessEnc.encryption }}</code>
            </DkCopyable>
          </div>
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.keygenDecryptionLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="generatedVlessEnc.decryption" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ generatedVlessEnc.decryption }}</code>
            </DkCopyable>
          </div>
        </div>
      </DkSection>
    </template>

    <!-- VMess -->
    <template v-if="isVmess">
      <DkField
        v-model="draft.default_level"
        type="number"
        :label="t('access.inbounds.defaultLevelLabel')"
        placeholder="0"
      />
      <DkSection :title="t('access.inbounds.keygenSectionTitle')">
        <div class="nc-keygen-field-row">
          <DkField
            v-model="generatedUuid"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenUuidLabel')"
            :placeholder="t('access.inbounds.keygenUuidPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="key"
            :loading="keygenBusy === 'uuid'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'uuid')"
          >
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>
      </DkSection>
    </template>

    <!-- Fallbacks (VLESS & Trojan) -->
    <DkSection
      v-if="supportsFallbacks"
      :title="t('access.inbounds.fallbacksTitle')"
      :description="t('access.inbounds.fallbacksDesc')"
      surface="low"
      padding="sm"
    >
      <template #actions>
        <DkButton
          v-if="!(isVless && vlessEncryption)"
          variant="tonal"
          size="sm"
          icon="plus"
          @click="addFallback"
        >
          {{ t('access.inbounds.addFallbackAction') }}
        </DkButton>
      </template>

      <DkBanner
        v-if="isVless && vlessEncryption"
        tone="info"
        :title="t('access.inbounds.fallbacksDisabledByVlessEnc')"
      />

      <template v-else>
        <p v-if="draft.fallbacks.length === 0" class="nc-muted">
          {{ t('access.inbounds.fallbacksEmptyHint') }}
        </p>
        <div
          v-for="(fb, idx) in draft.fallbacks"
          :key="fb._key"
          class="nc-repeater-card"
        >
          <div class="nc-repeater-card__header">
            <span class="nc-repeater-card__title">#{{ idx + 1 }}</span>
            <DkIconButton
              icon="trash-2"
              size="sm"
              :label="t('access.common.delete')"
              @click="removeFallback(idx)"
            />
          </div>
          <div class="nc-grid-2">
            <DkField v-model="fb.dest" :label="t('access.inbounds.fallbackDestLabel')" placeholder="127.0.0.1:8080" required />
            <DkField v-model="fb.name" :label="t('access.inbounds.fallbackNameLabel')" placeholder="example.com" />
            <DkField v-model="fb.alpn" :label="t('access.inbounds.fallbackAlpnLabel')" placeholder="h2" />
            <DkField v-model="fb.path" :label="t('access.inbounds.fallbackPathLabel')" placeholder="/ws" />
            <DkSelect v-model="fb.xver" :label="t('access.inbounds.xverLabel')" :options="xverOptions" />
          </div>
        </div>
      </template>
    </DkSection>

    <!-- Shadowsocks & Shadowsocks-2022 -->
    <DkSection v-if="isShadowsocks" :title="t('access.inbounds.ssSectionTitle')">
      <div class="nc-grid-2">
        <DkSelect
          v-model="draft.ss_method"
          :label="t('access.inbounds.keygenSsMethodLabel')"
          :options="ssMethodOptions"
        />
        <DkSelect
          :model-value="draft.ss_network"
          :label="t('access.inbounds.ssNetworkLabel')"
          :options="tunnelNetworkOptions"
          @update:model-value="v => { draft.ss_network = v as TunnelNetwork }"
        />
      </div>
      <div class="nc-keygen-field-row">
        <DkField
          v-model="generatedSsPassword"
          class="nc-keygen-field-row__input"
          :label="t('access.inbounds.keygenPasswordLabel')"
          :placeholder="t('access.inbounds.keygenPasswordPlaceholder')"
        />
        <DkButton
          variant="tonal"
          size="sm"
          icon="key"
          :loading="keygenBusy === ssKeygenKind"
          :disabled="keygenBusy !== null"
          @click="emit('keygen', ssKeygenKind)"
        >
          {{ t('access.inbounds.keygenGenerateAction') }}
        </DkButton>
      </div>
    </DkSection>

    <!-- WireGuard -->
    <template v-if="isWireguard">
      <DkSection :title="t('access.inbounds.wgSectionTitle')">
        <div class="nc-keygen-field-row">
          <DkField
            v-model="wgPrivateKey"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenPrivateKeyLabel')"
            :placeholder="t('access.inbounds.keygenPrivateKeyPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="key-round"
            :loading="keygenBusy === 'wireguard'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'wireguard')"
          >
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>
        <div v-if="wgPublicKey" class="nc-keygen-output">
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.keygenPublicKeyLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="wgPublicKey" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ wgPublicKey }}</code>
            </DkCopyable>
          </div>
        </div>

        <div class="nc-grid-2">
          <DkField v-model="draft.wg_mtu" type="number" :label="t('access.inbounds.wgMtuLabel')" placeholder="1420" />
          <DkField v-model="draft.wg_reserved" :label="t('access.inbounds.wgReservedLabel')" placeholder="0,0,0" />
          <DkField v-model="draft.wg_addresses" :label="t('access.inbounds.wgAddressesLabel')" placeholder="10.0.0.1/24, fd00::1/64" />
          <DkField v-model="draft.wg_remote_dns" :label="t('access.inbounds.wgRemoteDnsLabel')" placeholder="1.1.1.1" />
        </div>

        <DkSwitch
          v-model="draft.wg_no_kernel_tun"
          justify="between"
          :label="t('access.inbounds.wgNoKernelTunLabel')"
        />
      </DkSection>

      <DkSection :title="t('access.inbounds.wgPeersTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton variant="tonal" size="sm" icon="plus" @click="addWgPeer">
            {{ t('access.inbounds.addWgPeerAction') }}
          </DkButton>
        </template>
        <p v-if="draft.wg_peers.length === 0" class="nc-muted">
          {{ t('access.inbounds.wgPeersEmptyHint') }}
        </p>
        <div v-for="(peer, idx) in draft.wg_peers" :key="peer._key" class="nc-repeater-card">
          <div class="nc-repeater-card__header">
            <span class="nc-repeater-card__title">#{{ idx + 1 }}</span>
            <DkIconButton icon="trash-2" size="sm" :label="t('access.common.delete')" @click="removeWgPeer(idx)" />
          </div>
          <div class="nc-grid-2">
            <DkField v-model="peer.public_key" :label="t('access.inbounds.keygenPublicKeyLabel')" required />
            <DkField v-model="peer.pre_shared_key" :label="t('access.inbounds.wgPskLabel')" />
            <DkField v-model="peer.endpoint" :label="t('access.inbounds.wgEndpointLabel')" placeholder="1.2.3.4:51820" />
            <DkField v-model="peer.keep_alive" type="number" :label="t('access.inbounds.wgKeepAliveLabel')" placeholder="25" />
            <DkField v-model="peer.allowed_ips" :label="t('access.inbounds.wgAllowedIpsLabel')" placeholder="10.0.0.2/32" />
            <DkField v-model="peer.email" :label="t('access.inbounds.wgPeerEmailLabel')" placeholder="peer@local" />
          </div>
        </div>
      </DkSection>
    </template>

    <!-- Hysteria2 -->
    <template v-if="isHysteria2">
      <DkSection :title="t('access.inbounds.hy2SectionTitle')">
        <div class="nc-grid-2">
          <DkField
            v-model="draft.hy2_udp_idle_timeout_secs"
            type="number"
            :label="t('access.inbounds.hy2UdpIdleTimeoutLabel')"
            placeholder="60"
          />
          <DkSelect
            :model-value="draft.hy2_congestion"
            :label="t('access.inbounds.hy2CongestionLabel')"
            :options="hy2CongestionOptions"
            @update:model-value="v => { draft.hy2_congestion = v as '' | HysteriaCongestion }"
          />
          <DkField
            v-model="draft.hy2_brutal_up_mbps"
            type="number"
            :label="t('access.inbounds.hy2BrutalUpLabel')"
            placeholder="100"
          />
          <DkField
            v-model="draft.hy2_brutal_down_mbps"
            type="number"
            :label="t('access.inbounds.hy2BrutalDownLabel')"
            placeholder="100"
          />
        </div>

        <div class="nc-keygen-field-row">
          <DkField
            v-model="draft.hy2_salamander_password"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.hy2SalamanderLabel')"
            :placeholder="t('access.common.optional')"
          />
          <DkButton variant="tonal" size="sm" icon="sparkles" @click="generateSalamanderPassword">
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>

        <div class="nc-grid-2">
          <DkField
            v-model="draft.hy2_udphop_ports"
            :label="t('access.inbounds.hy2UdphopPortsLabel')"
            placeholder="20000-50000"
          />
          <DkField
            v-model="draft.hy2_udphop_interval"
            :label="t('access.inbounds.hy2UdphopIntervalLabel')"
            placeholder="30"
          />
        </div>
      </DkSection>

      <DkSection :title="t('access.inbounds.hy2MasqTitle')" surface="low" padding="sm">
        <DkSelect
          :model-value="draft.hy2_masq_kind"
          :label="t('access.inbounds.hy2MasqKindLabel')"
          :options="hy2MasqKindOptions"
          @update:model-value="v => { draft.hy2_masq_kind = v as HysteriaMasqueradeKind }"
        />
        <DkField
          v-if="draft.hy2_masq_kind === 'file'"
          v-model="draft.hy2_masq_dir"
          :label="t('access.inbounds.hy2MasqDirLabel')"
          placeholder="/var/www/html"
        />
        <template v-else-if="draft.hy2_masq_kind === 'proxy'">
          <DkField
            v-model="draft.hy2_masq_url"
            :label="t('access.inbounds.hy2MasqUrlLabel')"
            placeholder="https://example.com"
          />
          <DkSwitch
            v-model="draft.hy2_masq_rewrite_host"
            justify="between"
            :label="t('access.inbounds.hy2MasqRewriteHostLabel')"
          />
        </template>
        <template v-else-if="draft.hy2_masq_kind === 'string'">
          <DkField
            v-model="draft.hy2_masq_status_code"
            type="number"
            :label="t('access.inbounds.hy2MasqStatusCodeLabel')"
            placeholder="200"
          />
          <DkField
            v-model="draft.hy2_masq_content"
            type="textarea"
            :rows="2"
            :label="t('access.inbounds.hy2MasqContentLabel')"
            placeholder="OK"
          />
        </template>
      </DkSection>
    </template>

    <!-- HTTP -->
    <template v-if="isHttp">
      <DkSection :title="t('access.inbounds.httpSectionTitle')">
        <div class="nc-grid-2">
          <DkField
            v-model="draft.user_level"
            type="number"
            :label="t('access.inbounds.userLevelLabel')"
            placeholder="0"
          />
        </div>
        <DkSwitch
          v-model="draft.http_allow_transparent"
          justify="between"
          :label="t('access.inbounds.httpAllowTransparentLabel')"
        />
      </DkSection>

      <DkSection :title="t('access.inbounds.accountsTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton variant="tonal" size="sm" icon="plus" @click="addAccount">
            {{ t('access.inbounds.addAccountAction') }}
          </DkButton>
        </template>
        <p v-if="draft.accounts.length === 0" class="nc-muted">
          {{ t('access.inbounds.accountsEmptyHint') }}
        </p>
        <div v-for="(acc, idx) in draft.accounts" :key="acc._key" class="nc-repeater-row">
          <DkField v-model="acc.user" :label="t('access.inbounds.accountUserLabel')" />
          <DkField v-model="acc.pass" :label="t('access.inbounds.accountPassLabel')" />
          <DkIconButton icon="trash-2" size="sm" :label="t('access.common.delete')" @click="removeAccount(idx)" />
        </div>
      </DkSection>
    </template>

    <!-- Mixed (SOCKS5 + HTTP) -->
    <template v-if="isMixed">
      <DkSection :title="t('access.inbounds.mixedSectionTitle')">
        <div class="nc-grid-2">
          <DkSelect
            :model-value="draft.mixed_auth"
            :label="t('access.inbounds.mixedAuthLabel')"
            :options="mixedAuthOptions"
            @update:model-value="v => { draft.mixed_auth = v as MixedAuth }"
          />
          <DkField v-model="draft.mixed_ip" :label="t('access.inbounds.mixedIpLabel')" placeholder="127.0.0.1" />
          <DkField v-model="draft.user_level" type="number" :label="t('access.inbounds.userLevelLabel')" placeholder="0" />
        </div>
        <DkSwitch
          v-model="draft.mixed_udp"
          justify="between"
          :label="t('access.inbounds.mixedUdpLabel')"
        />
      </DkSection>

      <DkSection v-if="draft.mixed_auth === 'password'" :title="t('access.inbounds.accountsTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton variant="tonal" size="sm" icon="plus" @click="addAccount">
            {{ t('access.inbounds.addAccountAction') }}
          </DkButton>
        </template>
        <p v-if="draft.accounts.length === 0" class="nc-muted">
          {{ t('access.inbounds.accountsEmptyHint') }}
        </p>
        <div v-for="(acc, idx) in draft.accounts" :key="acc._key" class="nc-repeater-row">
          <DkField v-model="acc.user" :label="t('access.inbounds.accountUserLabel')" />
          <DkField v-model="acc.pass" :label="t('access.inbounds.accountPassLabel')" />
          <DkIconButton icon="trash-2" size="sm" :label="t('access.common.delete')" @click="removeAccount(idx)" />
        </div>
      </DkSection>
    </template>

    <!-- Tunnel -->
    <template v-if="isTunnel">
      <DkSection :title="t('access.inbounds.tunnelSection')">
        <div class="nc-grid-2">
          <DkField v-model="tunnelListen" :label="t('access.inbounds.tunnelListenLabel')" />
          <DkSelect
            :model-value="tunnelNetwork"
            :label="t('access.inbounds.tunnelNetworkLabel')"
            :options="tunnelNetworkOptions"
            @update:model-value="v => { tunnelNetwork = v as TunnelNetwork }"
          />
          <DkField v-model="tunnelTarget" :label="t('access.inbounds.tunnelTargetLabel')" />
          <DkField v-model="tunnelTargetPort" type="number" :label="t('access.inbounds.tunnelTargetPortLabel')" />
          <DkField v-model="draft.user_level" type="number" :label="t('access.inbounds.userLevelLabel')" placeholder="0" />
        </div>
        <DkField
          v-model="tunnelSources"
          type="textarea"
          :rows="2"
          :label="t('access.inbounds.tunnelSourcesLabel')"
        />
        <DkSwitch
          v-model="draft.tunnel_follow_redirect"
          justify="between"
          :label="t('access.inbounds.tunnelFollowRedirectLabel')"
        />
      </DkSection>

      <DkSection :title="t('access.inbounds.tunnelPortMapTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton variant="tonal" size="sm" icon="plus" @click="addPortMap">
            {{ t('access.inbounds.addPortMapAction') }}
          </DkButton>
        </template>
        <p v-if="draft.tunnel_port_map.length === 0" class="nc-muted">
          {{ t('access.inbounds.tunnelPortMapEmptyHint') }}
        </p>
        <div v-for="(pm, idx) in draft.tunnel_port_map" :key="pm._key" class="nc-repeater-row">
          <DkField v-model="pm.key" :label="t('access.inbounds.tunnelPortMapPortLabel')" placeholder="53" />
          <DkField v-model="pm.value" :label="t('access.inbounds.tunnelPortMapTargetLabel')" placeholder="1.1.1.1:53" />
          <DkIconButton icon="trash-2" size="sm" :label="t('access.common.delete')" @click="removePortMap(idx)" />
        </div>
      </DkSection>
    </template>

    <!-- MASQUE -->
    <DkSection v-if="isMasque" :title="t('access.inbounds.masqueSectionTitle')">
      <div class="nc-grid-2">
        <DkField
          v-model="draft.masque_addresses"
          :label="t('access.inbounds.masqueAddressesLabel')"
          placeholder="10.200.1.1/24, fd00:1::1/64"
        />
        <DkField
          v-model="draft.masque_mtu"
          type="number"
          :label="t('access.inbounds.masqueMtuLabel')"
          placeholder="1280"
        />
      </div>
    </DkSection>

    <!-- TUN -->
    <DkSection v-if="isTun" :title="t('access.inbounds.tunSection')">
      <div class="nc-grid-2">
        <DkField v-model="tunNamespace" :label="t('access.inbounds.tunNamespaceLabel')" />
        <DkField v-model="tunInterface" :label="t('access.inbounds.tunInterfaceLabel')" />
        <DkField v-model="draft.tun_mtu" type="number" :label="t('access.inbounds.tunMtuLabel')" placeholder="1500" />
        <DkField v-model="draft.user_level" type="number" :label="t('access.inbounds.userLevelLabel')" placeholder="0" />
      </div>
      <DkField v-model="tunGateway" :label="t('access.inbounds.tunGatewayLabel')" />
      <DkField v-model="tunSources" :label="t('access.inbounds.tunSourcesLabel')" />
      <DkField v-model="tunDestinations" :label="t('access.inbounds.tunDestinationsLabel')" />
      <div class="nc-grid-2">
        <DkField v-model="draft.tun_dns" :label="t('access.inbounds.tunDnsLabel')" placeholder="1.1.1.1, 8.8.8.8" />
        <DkField
          v-model="draft.tun_auto_outbounds_interface"
          :label="t('access.inbounds.tunAutoOutboundsIfLabel')"
          placeholder="eth0"
        />
      </div>
      <DkField
        v-model="draft.tun_auto_system_routing"
        :label="t('access.inbounds.tunAutoSystemRoutingLabel')"
        placeholder="0.0.0.0/0, ::/0"
      />
    </DkSection>

    <!-- TUIC -->
    <DkSection v-if="isTuic" :title="t('access.inbounds.tuicSectionTitle')">
      <div class="nc-grid-2">
        <DkSelect
          v-model="draft.tuic_congestion_control"
          :label="t('access.inbounds.tuicCongestionLabel')"
          :options="tuicCongestionOptions"
        />
        <DkField
          v-model="draft.tuic_alpn"
          :label="t('access.inbounds.tuicAlpnLabel')"
          placeholder="h3"
        />
      </div>
      <DkSwitch
        v-model="draft.tuic_zero_rtt_handshake"
        justify="between"
        :label="t('access.inbounds.tuicZeroRttLabel')"
      />
    </DkSection>

    <!-- AmneziaWG -->
    <template v-if="isAmneziawg">
      <DkSection :title="t('access.inbounds.awgSectionTitle')">
        <div class="nc-keygen-field-row">
          <DkField
            v-model="wgPrivateKey"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenPrivateKeyLabel')"
            :placeholder="t('access.inbounds.keygenPrivateKeyPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="key-round"
            :loading="keygenBusy === 'wireguard'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'wireguard')"
          >
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>
        <div v-if="wgPublicKey" class="nc-keygen-output">
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.keygenPublicKeyLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="wgPublicKey" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ wgPublicKey }}</code>
            </DkCopyable>
          </div>
        </div>
        <div class="nc-grid-2">
          <DkField v-model="draft.awg_mtu" type="number" :label="t('access.inbounds.awgMtuLabel')" placeholder="1420" />
          <DkField v-model="draft.awg_subnet" :label="t('access.inbounds.awgSubnetLabel')" placeholder="10.8.1.0/24" />
        </div>
      </DkSection>

      <DkSection :title="t('access.inbounds.awgObfsTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton
            variant="text"
            size="sm"
            :icon="showAwgObfs ? 'chevron-up' : 'chevron-down'"
            @click="showAwgObfs = !showAwgObfs"
          >
            {{ showAwgObfs ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
          </DkButton>
        </template>
        <DkCollapse :open="showAwgObfs">
          <div class="nc-grid-3">
            <DkField v-model="draft.awg_jc" type="number" label="Jc" placeholder="4" />
            <DkField v-model="draft.awg_jmin" type="number" label="Jmin" placeholder="40" />
            <DkField v-model="draft.awg_jmax" type="number" label="Jmax" placeholder="70" />
            <DkField v-model="draft.awg_s1" type="number" label="S1" placeholder="15" />
            <DkField v-model="draft.awg_s2" type="number" label="S2" placeholder="20" />
            <DkField v-model="draft.awg_h1" type="number" label="H1" placeholder="1" />
            <DkField v-model="draft.awg_h2" type="number" label="H2" placeholder="2" />
            <DkField v-model="draft.awg_h3" type="number" label="H3" placeholder="3" />
            <DkField v-model="draft.awg_h4" type="number" label="H4" placeholder="4" />
          </div>
        </DkCollapse>
      </DkSection>
    </template>

    <!-- MTProto -->
    <DkSection v-if="isMtproto" :title="t('access.inbounds.mtprotoSectionTitle')">
      <div class="nc-grid-2">
        <DkField
          v-model="draft.mtproto_fake_tls_domain"
          :label="t('access.inbounds.mtprotoFakeTlsDomainLabel')"
          placeholder="www.google.com"
        />
        <DkField
          v-model="draft.mtproto_max_connections"
          type="number"
          :label="t('access.inbounds.mtprotoMaxConnLabel')"
          placeholder="1024"
        />
      </div>
      <DkSwitch
        v-model="draft.mtproto_accept_proxy_protocol"
        justify="between"
        :label="t('access.inbounds.acceptProxyProtocolLabel')"
      />
    </DkSection>
  </div>
</template>

<style scoped>
.nc-tab-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}
.nc-grid-3 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 10px;
  padding-top: 6px;
}
.nc-grid-4 {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  padding-top: 6px;
}
.nc-keygen-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 8px;
}
.nc-keygen-field-row {
  display: flex;
  align-items: flex-end;
  gap: 8px;
  margin-top: 8px;
}
.nc-keygen-field-row__input {
  flex: 1 1 auto;
  min-width: 0;
}
.nc-keygen-output {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 10px;
}
.nc-keygen-item {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 4px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}
.nc-keygen-item__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-keygen-item__value {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
}
.nc-keygen-item__code {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  word-break: break-all;
  overflow-wrap: anywhere;
  line-height: 1.45;
}
.nc-repeater-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-card);
  border: 1px solid var(--md-sys-color-outline-variant);
}
.nc-repeater-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.nc-repeater-card__title {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-repeater-row {
  display: grid;
  grid-template-columns: 1fr 1fr auto;
  align-items: end;
  gap: 8px;
}
.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
