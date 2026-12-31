<script setup lang="ts">
import { reportApiErrorToast, useFleetContext } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkDrawer,
  DkField,
  DkIcon,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  DkTabs,
  useToast,
  type DkSegmentOption,
  type DkSelectOption,
  type DkTabItem,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type {
  CatalogueCapabilitiesResponse,
  CatalogueCommitResponse,
  CatalogueOverviewResponse,
  CatalogueTransport,
  Format,
  Host,
  HostSecurity,
  IpVersion,
  Listener,
  Protocol,
  Security,
  XhttpMode,
} from '../api/accessApi.ts'
import { formatImpactToken, useAccessCatalogueMutations } from '../composables/useAccessCatalogue.ts'
import HostChipInput from './HostChipInput.vue'

const props = defineProps<{
  open: boolean
  hostId: string | null
  initialHost: Host | null
  overview: CatalogueOverviewResponse
  capabilities: CatalogueCapabilitiesResponse | null
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  saved: []
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const { commitEdits } = useAccessCatalogueMutations()
const { peerOptions } = useFleetContext()

type HostTab = 'basic' | 'security' | 'advanced' | 'mihomo'
const activeTab = ref<HostTab>('basic')
const busy = ref(false)
const submitted = ref(false)
const dryRunResult = ref<CatalogueCommitResponse | null>(null)
const validationBanner = ref<string | null>(null)

const addressInputRef = ref<InstanceType<typeof HostChipInput> | null>(null)
const tagsInputRef = ref<InstanceType<typeof HostChipInput> | null>(null)

// Tab 1: Basic
const remark = ref('')
const description = ref('')
const inbound = ref('')
const addresses = ref<string[]>([])
const port = ref('0')
const tags = ref<string[]>([])
const node = ref('local')
const enabled = ref(true)

// Tab 2: Security
const security = ref<HostSecurity>('same')
const sni = ref('')
const fingerprint = ref('')
const alpnSelected = ref<string[]>([])
const pinnedCert = ref('')
const echConfigList = ref('')
const realitySpiderX = ref('')
const realityPublicKey = ref('')
const realityShortId = ref('')

// Tab 3: Advanced
const hostHeader = ref('')
const path = ref('')
const xhttpMode = ref<string>('')
const xhttpExtra = ref('')
const formatXray = ref(true)
const formatMihomo = ref(true)
const muxMode = ref<'inherit' | 'on' | 'off'>('inherit')
const order = ref('10')
const weight = ref('1')
const remarkTemplate = ref('')
const hidden = ref(false)

// Tab 4: Clash (Mihomo)
const mihomoIpVersion = ref<IpVersion>('dual')
const mihomoUdp = ref(true)

const tabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: t('access.hosts.tabBasic'), icon: 'sliders' },
  { id: 'security', label: t('access.hosts.tabSecurity'), icon: 'shield' },
  { id: 'advanced', label: t('access.hosts.tabAdvanced'), icon: 'settings' },
  { id: 'mihomo', label: t('access.hosts.tabMihomo'), icon: 'network' },
])

interface TargetInboundMeta {
  id: string
  label: string
  protocol: Protocol
  listener: Listener
  transport: CatalogueTransport
  security: Security
  defaultPort: number
  defaultSni: string
  defaultPath: string
}

const targetInbounds = computed<TargetInboundMeta[]>(() => {
  const list: TargetInboundMeta[] = []
  for (const [id, ib] of Object.entries(props.overview.catalogue.inbounds)) {
    if (ib.protocol === 'tunnel' || ib.protocol === 'tun') continue
    const cap = props.capabilities?.combinations.find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security)
        && (!ib.listener || c.listener === ib.listener),
    ) ?? props.capabilities?.combinations.find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security),
    )
    const sec: Security = ib.security ?? cap?.security ?? (ib.listener === 'shared-https' ? 'tls' : 'none')
    const tr: CatalogueTransport = ib.transport ?? cap?.transport ?? 'raw'
    const listener: Listener = ib.listener ?? cap?.listener ?? 'dedicated'
    const defaultPort = listener === 'shared-https' ? 443 : (ib.port || 0)
    const portSuffix = listener === 'shared-https' ? ':443' : (ib.port ? `:${ib.port}` : '')
    const effSec: Security = listener === 'shared-https' ? 'tls' : sec
    const defaultSni = effSec === 'reality' ? props.overview.reality_domain : effSec === 'tls' ? props.overview.domain : ''
    list.push({
      id,
      label: `${ib.remark} (${ib.protocol.toUpperCase()} · ${tr}${portSuffix ? ` · ${portSuffix}` : ''})`,
      protocol: ib.protocol,
      listener,
      transport: tr,
      security: sec,
      defaultPort,
      defaultSni,
      defaultPath: ib.path || '',
    })
  }
  return list
})

const inboundOptions = computed<DkSelectOption[]>(() =>
  targetInbounds.value.map(item => ({ value: item.id, label: item.label })),
)

const selectedTarget = computed<TargetInboundMeta | undefined>(() =>
  targetInbounds.value.find(item => item.id === inbound.value) ?? targetInbounds.value[0],
)

const nodeOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = peerOptions.value.map(peer => ({
    value: peer.id,
    label: peer.id === 'local'
      ? t('access.hosts.nodeLocalLabel')
      : (peer.hostname ? `${peer.label} (${peer.hostname})` : `${peer.label} (${peer.id})`),
  }))
  if (!opts.some(opt => opt.value === 'local')) {
    opts.unshift({ value: 'local', label: t('access.hosts.nodeLocalLabel') })
  }
  const current = node.value.trim()
  if (current && !opts.some(opt => opt.value === current)) {
    opts.push({ value: current, label: current })
  }
  return opts
})

const allowedSecurities = computed<HostSecurity[]>(() => {
  const target = selectedTarget.value
  if (!target) return ['same', 'tls', 'none', 'reality']
  const cap = props.capabilities?.combinations.find(
    c => c.protocol === target.protocol
      && c.transport === target.transport
      && c.security === target.security
      && c.listener === target.listener,
  ) ?? props.capabilities?.combinations.find(
    c => c.protocol === target.protocol
      && c.transport === target.transport
      && c.security === target.security,
  )
  if (cap?.allowed_host_securities?.length) {
    return cap.allowed_host_securities
  }
  return ['same', 'tls', 'none', 'reality']
})

const securityOptions = computed<DkSegmentOption[]>(() => {
  const allowed = new Set(allowedSecurities.value)
  return [
    { value: 'same', label: t('access.hosts.securitySame'), disabled: !allowed.has('same') },
    { value: 'tls', label: t('access.hosts.securityTls'), disabled: !allowed.has('tls') },
    { value: 'none', label: t('access.hosts.securityNone'), disabled: !allowed.has('none') },
    { value: 'reality', label: t('access.hosts.securityReality'), disabled: !allowed.has('reality') },
  ]
})

const effectiveSecurity = computed<Security>(() => {
  if (security.value === 'same') {
    if (selectedTarget.value?.listener === 'shared-https') return 'tls'
    return selectedTarget.value?.security ?? 'none'
  }
  return security.value
})

const realityFingerprintSet = computed(() =>
  new Set(props.capabilities?.reality_fingerprints ?? ['chrome', 'firefox', 'ios', 'safari', 'edge', 'android', 'random', 'randomized']),
)

const fingerprintOptions = computed<DkSelectOption[]>(() => {
  const list = effectiveSecurity.value === 'reality'
    ? (props.capabilities?.reality_fingerprints ?? ['chrome', 'firefox', 'ios', 'safari', 'edge', 'android', 'random', 'randomized'])
    : (props.capabilities?.fingerprints ?? ['chrome', 'firefox', 'ios', 'safari', 'edge', 'android', 'qq', '360', 'random', 'randomized'])
  return [
    { value: '', label: t('access.hosts.fingerprintInheritNone') },
    ...list.map(fp => ({ value: fp, label: fp })),
  ]
})

const alpnChoices = computed(() => props.capabilities?.alpns ?? ['h3', 'h2', 'http/1.1'])

const supportsHostHeader = computed(() => {
  const tr = selectedTarget.value?.transport
  return tr === 'xhttp' || tr === 'ws' || tr === 'httpupgrade' || tr === 'raw' || tr === 'grpc'
})

const supportsPath = computed(() => {
  const tr = selectedTarget.value?.transport
  return tr === 'xhttp' || tr === 'ws' || tr === 'httpupgrade' || tr === 'grpc' || tr === 'raw'
})

const isXhttpTransport = computed(() => selectedTarget.value?.transport === 'xhttp')

const xhttpModeOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.common.inherit') },
  { value: 'stream-one', label: 'stream-one' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'packet-up', label: 'packet-up' },
  { value: 'auto', label: 'auto' },
])

const ipVersionOptions = computed<DkSelectOption[]>(() => [
  { value: 'dual', label: 'dual' },
  { value: 'ipv4', label: 'ipv4' },
  { value: 'ipv6', label: 'ipv6' },
  { value: 'ipv4-prefer', label: 'ipv4-prefer' },
  { value: 'ipv6-prefer', label: 'ipv6-prefer' },
])

const muxOptions = computed<DkSegmentOption[]>(() => [
  { value: 'inherit', label: t('access.hosts.muxInherit') },
  { value: 'on', label: t('access.hosts.muxOn') },
  { value: 'off', label: t('access.hosts.muxOff') },
])

const sniFallbackHint = computed(() =>
  selectedTarget.value?.defaultSni || addresses.value[0] || '-',
)

const estimatedWeightShare = computed(() => {
  const w = Number.parseInt(weight.value, 10)
  if (!Number.isFinite(w) || w <= 0) return '0'
  let otherTotal = 0
  for (const [id, h] of Object.entries(props.overview.catalogue.hosts)) {
    if (id === props.hostId) continue
    if (h.enabled !== false) {
      otherTotal += h.weight ?? 1
    }
  }
  const total = otherTotal + w
  if (total <= 0) return '0'
  return ((w / total) * 100).toFixed(1)
})

// Inline validation computed properties
const remarkError = computed(() => {
  if (!submitted.value) return ''
  return remark.value.trim() ? '' : t('access.hosts.errRemarkRequired')
})

const addressesError = computed(() => {
  if (!submitted.value) return ''
  return addresses.value.length > 0 ? '' : t('access.hosts.errAddressesRequired')
})

const portError = computed(() => {
  const raw = port.value.trim()
  if (raw === '') return ''
  if (!/^\d+$/.test(raw)) return t('access.hosts.errPortRange')
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 0 || n > 65535) return t('access.hosts.errPortRange')
  return ''
})

const xhttpExtraError = computed(() => {
  if (!isXhttpTransport.value) return ''
  const raw = xhttpExtra.value.trim()
  if (!raw) return ''
  try {
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return t('access.hosts.errXhttpExtraJson')
    }
    return ''
  } catch {
    return t('access.hosts.errXhttpExtraJson')
  }
})

const formatsError = computed(() => {
  if (formatXray.value || formatMihomo.value) return ''
  return t('access.hosts.errFormatsRequired')
})

const hasTlsAdvancedValues = computed(() =>
  Boolean(pinnedCert.value.trim() || echConfigList.value.trim()),
)

function resetFromProps() {
  activeTab.value = 'basic'
  submitted.value = false
  dryRunResult.value = null
  validationBanner.value = null
  addressInputRef.value?.reset()
  tagsInputRef.value?.reset()

  const h = props.initialHost
  if (h) {
    node.value = h.node || 'local'
    remark.value = h.remark
    description.value = h.description ?? ''
    inbound.value = h.inbound
    addresses.value = [...h.addresses]
    port.value = String(h.port ?? 0)
    order.value = String(h.order ?? 10)
    weight.value = String(h.weight ?? 1)
    tags.value = [...(h.tags ?? [])]
    enabled.value = h.enabled !== false
    hidden.value = Boolean(h.hidden)
    remarkTemplate.value = h.remark_template ?? ''
    const fmts = h.formats ?? ['xray', 'mihomo']
    formatXray.value = fmts.includes('xray')
    formatMihomo.value = fmts.includes('mihomo')
    security.value = h.security ?? 'same'
    sni.value = h.sni ?? ''
    fingerprint.value = h.fingerprint ?? ''
    alpnSelected.value = [...(h.alpn ?? [])]
    pinnedCert.value = h.pinned_peer_cert_sha256 ?? ''
    echConfigList.value = h.ech_config_list ?? ''
    realitySpiderX.value = h.reality_spider_x ?? ''
    realityPublicKey.value = h.reality_public_key ?? ''
    realityShortId.value = h.reality_short_id ?? ''
    hostHeader.value = h.host_header ?? ''
    path.value = h.path ?? ''
    xhttpMode.value = h.xhttp_mode ?? ''
    xhttpExtra.value = h.xhttp_extra ?? ''
    mihomoIpVersion.value = h.mihomo_ip_version ?? 'dual'
    mihomoUdp.value = h.mihomo_udp !== false
    muxMode.value = h.mux_enabled === true ? 'on' : h.mux_enabled === false ? 'off' : 'inherit'
    return
  }

  // Defaults for creating a new Host
  const maxOrder = Object.values(props.overview.catalogue.hosts).reduce(
    (max, item) => Math.max(max, item.order ?? 0),
    0,
  )
  const firstTarget = targetInbounds.value[0]
  node.value = 'local'
  remark.value = ''
  description.value = ''
  inbound.value = firstTarget?.id ?? ''
  addresses.value = props.overview.domain ? [props.overview.domain] : []
  port.value = String(firstTarget?.defaultPort ?? 0)
  order.value = String(maxOrder + 10)
  weight.value = '10'
  tags.value = []
  enabled.value = true
  hidden.value = false
  remarkTemplate.value = ''
  formatXray.value = true
  formatMihomo.value = true
  security.value = 'same'
  sni.value = ''
  fingerprint.value = 'chrome'
  alpnSelected.value = props.overview.http3_enabled ? ['h3', 'h2'] : ['h2', 'http/1.1']
  pinnedCert.value = ''
  echConfigList.value = ''
  realitySpiderX.value = ''
  realityPublicKey.value = ''
  realityShortId.value = ''
  hostHeader.value = ''
  path.value = ''
  xhttpMode.value = ''
  xhttpExtra.value = ''
  mihomoIpVersion.value = 'dual'
  mihomoUdp.value = true
  muxMode.value = 'inherit'
}

watch(() => [props.open, props.hostId, props.initialHost], ([isOpen]) => {
  if (isOpen) resetFromProps()
}, { immediate: true })

// Non-destructive guard: if the newly selected inbound disallows the current security override, fall back to 'same'
watch(inbound, () => {
  if (!allowedSecurities.value.includes(security.value)) {
    security.value = 'same'
  }
})

function toggleAlpn(token: string, checked: boolean) {
  if (checked) {
    if (!alpnSelected.value.includes(token)) {
      alpnSelected.value = [...alpnSelected.value, token]
    }
  } else {
    alpnSelected.value = alpnSelected.value.filter(item => item !== token)
  }
}

function parsePortValue(): number {
  const raw = port.value.trim()
  if (raw === '') return 0
  return Number.parseInt(raw, 10)
}

function validateBeforeSubmit(): boolean {
  submitted.value = true
  validationBanner.value = null

  const addrCommitted = addressInputRef.value ? addressInputRef.value.commitPending() : true
  const tagCommitted = tagsInputRef.value ? tagsInputRef.value.commitPending() : true

  if (!remark.value.trim()) {
    activeTab.value = 'basic'
    validationBanner.value = t('access.hosts.errRemarkRequired')
    return false
  }
  if (!addrCommitted) {
    activeTab.value = 'basic'
    validationBanner.value = t('access.hosts.errInvalidAddress')
    return false
  }
  if (addresses.value.length === 0) {
    activeTab.value = 'basic'
    validationBanner.value = t('access.hosts.errAddressesRequired')
    return false
  }
  if (portError.value) {
    activeTab.value = 'basic'
    validationBanner.value = portError.value
    return false
  }
  if (!tagCommitted) {
    activeTab.value = 'basic'
    validationBanner.value = t('access.hosts.errInvalidTag')
    return false
  }
  if (xhttpExtraError.value) {
    activeTab.value = 'advanced'
    validationBanner.value = xhttpExtraError.value
    return false
  }
  if (formatsError.value) {
    activeTab.value = 'advanced'
    validationBanner.value = formatsError.value
    return false
  }
  return true
}

function buildPayload(): Host {
  const formats: Format[] = []
  if (formatXray.value) formats.push('xray')
  if (formatMihomo.value) formats.push('mihomo')
  const effSec = effectiveSecurity.value
  const trimmedFp = fingerprint.value.trim()
  const resolvedFingerprint = effSec === 'none'
    ? ''
    : (effSec === 'reality' && trimmedFp && !realityFingerprintSet.value.has(trimmedFp) ? '' : trimmedFp)

  return {
    node: node.value.trim() || 'local',
    remark: remark.value.trim(),
    description: description.value.trim(),
    inbound: inbound.value,
    addresses: [...addresses.value],
    port: parsePortValue(),
    order: Number.parseInt(order.value, 10) || 0,
    weight: Number.parseInt(weight.value, 10) || 0,
    tags: [...tags.value],
    enabled: enabled.value,
    hidden: hidden.value,
    remark_template: remarkTemplate.value.trim() ? remarkTemplate.value.trim() : null,
    formats,
    security: security.value,
    sni: effSec === 'none' ? '' : sni.value.trim(),
    fingerprint: resolvedFingerprint,
    alpn: effSec === 'tls' ? [...alpnSelected.value] : [],
    pinned_peer_cert_sha256: effSec === 'tls' && pinnedCert.value.trim() ? pinnedCert.value.trim() : null,
    ech_config_list: effSec === 'tls' && echConfigList.value.trim() ? echConfigList.value.trim() : null,
    reality_spider_x: effSec === 'reality' && realitySpiderX.value.trim() ? realitySpiderX.value.trim() : null,
    reality_public_key: effSec === 'reality' && realityPublicKey.value.trim() ? realityPublicKey.value.trim() : null,
    reality_short_id: effSec === 'reality' && realityShortId.value.trim() ? realityShortId.value.trim() : null,
    host_header: supportsHostHeader.value ? hostHeader.value.trim() : '',
    path: supportsPath.value ? path.value.trim() : '',
    xhttp_mode: isXhttpTransport.value && xhttpMode.value ? (xhttpMode.value as XhttpMode) : null,
    xhttp_extra: isXhttpTransport.value && xhttpExtra.value.trim() ? xhttpExtra.value.trim() : null,
    mihomo_ip_version: mihomoIpVersion.value,
    mihomo_udp: mihomoUdp.value,
    mux_enabled: muxMode.value === 'on' ? true : muxMode.value === 'off' ? false : null,
  }
}

async function runSubmit(dryRun: boolean) {
  if (!validateBeforeSubmit()) return
  busy.value = true
  try {
    const value = buildPayload()
    const res = await commitEdits(
      [{ kind: 'host', id: props.hostId, value }],
      { dryRun, baseRevision: props.overview.revision },
    )
    if (dryRun) {
      dryRunResult.value = res
    } else {
      toast.success(t('access.hosts.savedToast', { remark: value.remark }))
      emit('saved')
      emit('update:open', false)
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="hostId ? t('access.hosts.drawerEditTitle') : t('access.hosts.drawerCreateTitle')"
    :subtitle="t('access.hosts.drawerSubtitle')"
    width="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-drawer-form">
      <DkBanner v-if="validationBanner" tone="danger" :description="validationBanner" />

      <DkBanner v-if="dryRunResult" tone="success" :title="t('access.common.impactTitle')">
        <div class="nc-impact-badges">
          <DkBadge
            v-for="tok in dryRunResult.impact_actions"
            :key="tok"
            :tone="formatImpactToken(tok, t).tone"
            size="sm"
          >
            {{ formatImpactToken(tok, t).label }}
          </DkBadge>
        </div>
      </DkBanner>

      <DkTabs
        :model-value="activeTab"
        :items="tabs"
        :label="t('access.hosts.tabsLabel')"
        @update:model-value="v => { activeTab = v as HostTab }"
      />

      <!-- TAB 1: BASIC -->
      <div v-show="activeTab === 'basic'" class="nc-tab-pane">
        <div class="nc-grid-2">
          <DkField
            v-model="remark"
            :label="t('access.hosts.remarkLabel')"
            :placeholder="t('access.hosts.remarkPlaceholder')"
            :error="remarkError"
            required
          />
          <DkField
            v-model="description"
            :label="t('access.hosts.descriptionLabel')"
            :placeholder="t('access.hosts.descriptionPlaceholder')"
          />
        </div>

        <DkSelect
          v-model="inbound"
          :label="t('access.hosts.inboundLabel')"
          :options="inboundOptions"
        />

        <HostChipInput
          ref="addressInputRef"
          v-model="addresses"
          mode="address"
          :label="t('access.hosts.addressesLabel')"
          :placeholder="t('access.hosts.addressesPlaceholder')"
          :supporting-text="t('access.hosts.addressesHint')"
          :error="addressesError"
          :invalid-entry-error="t('access.hosts.errInvalidAddress')"
          :remove-label="t('access.hosts.chipRemoveLabel')"
          required
        />

        <div class="nc-grid-2">
          <DkField
            v-model="port"
            type="number"
            :min="0"
            :max="65535"
            :label="t('access.hosts.portLabel')"
            :supporting-text="t('access.hosts.portHint')"
            :error="portError"
          />
          <DkSelect
            v-model="node"
            :label="t('access.hosts.nodeLabel')"
            :options="nodeOptions"
          />
        </div>

        <HostChipInput
          ref="tagsInputRef"
          v-model="tags"
          mode="tag"
          :label="t('access.hosts.tagsLabel')"
          :placeholder="t('access.hosts.tagsPlaceholder')"
          :supporting-text="t('access.hosts.tagsHint')"
          :invalid-entry-error="t('access.hosts.errInvalidTag')"
          :remove-label="t('access.hosts.chipRemoveLabel')"
        />

        <DkSwitch
          v-model="enabled"
          justify="between"
          :label="t('access.hosts.enabledLabel')"
          :description="t('access.hosts.enabledDesc')"
        />
      </div>

      <!-- TAB 2: SECURITY -->
      <div v-show="activeTab === 'security'" class="nc-tab-pane">
        <DkSegmentedControl
          :model-value="security"
          :label="t('access.hosts.securityLabel')"
          :options="securityOptions"
          @update:model-value="v => { security = v as HostSecurity }"
        />

        <p v-if="effectiveSecurity === 'none'" class="nc-inline-hint">
          {{ t('access.hosts.securityNoneHint') }}
        </p>

        <template v-else>
          <div class="nc-grid-2">
            <DkField
              v-model="sni"
              :label="t('access.hosts.sniLabel')"
              :placeholder="t('access.hosts.sniPlaceholder', { fallback: sniFallbackHint })"
            />
            <DkSelect
              v-model="fingerprint"
              :label="t('access.hosts.fingerprintLabel')"
              :options="fingerprintOptions"
            />
          </div>

          <template v-if="effectiveSecurity === 'tls'">
            <div class="nc-check-group">
              <span class="nc-check-group__label">{{ t('access.hosts.alpnLabel') }}</span>
              <div class="nc-check-group__items">
                <DkCheckbox
                  v-for="tok in alpnChoices"
                  :key="tok"
                  :model-value="alpnSelected.includes(tok)"
                  :label="tok"
                  @update:model-value="checked => toggleAlpn(tok, checked)"
                />
              </div>
            </div>

            <details class="nc-disclosure" :open="hasTlsAdvancedValues">
              <summary class="nc-disclosure__summary">
                <span class="nc-disclosure__title">{{ t('access.hosts.tlsAdvancedTitle') }}</span>
                <DkIcon name="chevron-down" :size="14" class="nc-disclosure__chevron" />
              </summary>
              <div class="nc-disclosure__body">
                <DkField
                  v-model="pinnedCert"
                  :label="t('access.hosts.pinnedCertLabel')"
                  :placeholder="t('access.hosts.pinnedCertPlaceholder')"
                />
                <DkField
                  v-model="echConfigList"
                  :label="t('access.hosts.echConfigLabel')"
                  :placeholder="t('access.hosts.echConfigPlaceholder')"
                  :supporting-text="t('access.hosts.echConfigHint')"
                />
              </div>
            </details>
          </template>

          <template v-else-if="effectiveSecurity === 'reality'">
            <DkBanner tone="info" :description="t('access.hosts.fingerprintRealityHint')" />
            <div class="nc-grid-3">
              <DkField
                v-model="realitySpiderX"
                :label="t('access.hosts.realitySpiderXLabel')"
                placeholder="/"
              />
              <DkField
                v-model="realityPublicKey"
                :label="t('access.hosts.realityPublicKeyLabel')"
                :placeholder="t('access.hosts.realityOverridePlaceholder')"
              />
              <DkField
                v-model="realityShortId"
                :label="t('access.hosts.realityShortIdLabel')"
                :placeholder="t('access.hosts.realityOverridePlaceholder')"
              />
            </div>
          </template>
        </template>
      </div>

      <!-- TAB 3: ADVANCED -->
      <div v-show="activeTab === 'advanced'" class="nc-tab-pane">
        <div v-if="supportsHostHeader || supportsPath" class="nc-grid-2">
          <DkField
            v-if="supportsHostHeader"
            v-model="hostHeader"
            :label="t('access.hosts.hostHeaderLabel')"
            :placeholder="selectedTarget?.defaultSni || t('access.hosts.hostHeaderPlaceholder')"
          />
          <DkField
            v-if="supportsPath"
            v-model="path"
            :label="t('access.hosts.pathLabel')"
            :placeholder="t('access.hosts.pathPlaceholder', { fallback: selectedTarget?.defaultPath || '/' })"
          />
        </div>

        <template v-if="isXhttpTransport">
          <DkSelect
            v-model="xhttpMode"
            :label="t('access.hosts.xhttpModeLabel')"
            :options="xhttpModeOptions"
          />
          <DkField
            v-model="xhttpExtra"
            type="textarea"
            :rows="3"
            :label="t('access.hosts.xhttpExtraLabel')"
            :placeholder="t('access.hosts.xhttpExtraPlaceholder')"
            :supporting-text="t('access.hosts.xhttpExtraHint')"
            :error="xhttpExtraError"
          />
        </template>

        <div class="nc-check-group">
          <span class="nc-check-group__label">{{ t('access.hosts.formatsLabel') }}</span>
          <div class="nc-check-group__items">
            <DkCheckbox v-model="formatXray" label="Xray" />
            <DkCheckbox v-model="formatMihomo" label="Mihomo / Clash" />
          </div>
          <p v-if="formatsError" class="nc-field-error">{{ formatsError }}</p>
        </div>

        <DkSegmentedControl
          :model-value="muxMode"
          :label="t('access.hosts.muxLabel')"
          :options="muxOptions"
          @update:model-value="v => { muxMode = v as 'inherit' | 'on' | 'off' }"
        />

        <details class="nc-disclosure">
          <summary class="nc-disclosure__summary">
            <span class="nc-disclosure__title">{{ t('access.hosts.orderWeightTitle') }}</span>
            <DkIcon name="chevron-down" :size="14" class="nc-disclosure__chevron" />
          </summary>
          <div class="nc-disclosure__body">
            <div class="nc-grid-2">
              <DkField v-model="order" type="number" :label="t('access.hosts.orderLabel')" />
              <DkField
                v-model="weight"
                type="number"
                :label="t('access.hosts.weightLabel')"
                :supporting-text="t('access.hosts.weightHint', { share: estimatedWeightShare })"
              />
            </div>
            <DkField
              v-model="remarkTemplate"
              :label="t('access.hosts.remarkTemplateLabel')"
              :placeholder="t('access.hosts.remarkTemplatePlaceholder')"
              :supporting-text="t('access.hosts.remarkTemplateHint')"
            />
            <DkSwitch
              v-model="hidden"
              justify="between"
              :label="t('access.hosts.hiddenLabel')"
              :description="t('access.hosts.hiddenDesc')"
            />
          </div>
        </details>
      </div>

      <!-- TAB 4: CLASH (MIHOMO) -->
      <div v-show="activeTab === 'mihomo'" class="nc-tab-pane">
        <DkSelect
          v-model="mihomoIpVersion"
          :label="t('access.hosts.ipVersionLabel')"
          :options="ipVersionOptions"
        />
        <DkSwitch
          v-model="mihomoUdp"
          justify="between"
          :label="t('access.hosts.udpLabel')"
        />
      </div>
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="busy" @click="emit('update:open', false)">
        {{ t('access.common.cancel') }}
      </DkButton>
      <DkButton variant="tonal" icon="shield-check" :loading="busy" @click="runSubmit(true)">
        {{ t('access.common.dryRun') }}
      </DkButton>
      <DkButton variant="filled" icon="check" :loading="busy" @click="runSubmit(false)">
        {{ t('access.common.save') }}
      </DkButton>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-drawer-form {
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
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.nc-grid-3 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px;
}
.nc-impact-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
}
.nc-check-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.nc-check-group__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-check-group__items {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
}
.nc-field-error {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-error);
}
.nc-inline-hint {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-disclosure {
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-inset);
  padding: 10px 12px;
}
.nc-disclosure__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  cursor: pointer;
  list-style: none;
  user-select: none;
}
.nc-disclosure__summary::-webkit-details-marker {
  display: none;
}
.nc-disclosure__title {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
}
.nc-disclosure__chevron {
  color: var(--md-sys-color-on-surface-variant);
  transition: transform var(--dk-duration-fast) var(--dk-ease-out-smooth);
}
.nc-disclosure[open] .nc-disclosure__chevron {
  transform: rotate(180deg);
}
.nc-disclosure__body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--dk-border-subtle);
}
</style>
