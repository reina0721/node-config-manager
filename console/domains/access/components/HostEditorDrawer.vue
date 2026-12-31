<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkDrawer,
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
import type {
  CatalogueCapabilitiesResponse,
  CatalogueCommitResponse,
  CatalogueOverviewResponse,
  CatalogueTransport,
  Format,
  Host,
  HostSecurity,
  IpVersion,
  Security,
  XhttpMode,
} from '../api/accessApi.ts'
import { formatImpactToken, useAccessCatalogueMutations } from '../composables/useAccessCatalogue.ts'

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

const busy = ref(false)
const dryRunResult = ref<CatalogueCommitResponse | null>(null)

// Form state
const node = ref('local')
const remark = ref('')
const description = ref('')
const inbound = ref('')
const addressesText = ref('')
const port = ref('443')
const order = ref('10')
const weight = ref('1')
const tagsText = ref('')
const enabled = ref(true)
const hidden = ref(false)
const remarkTemplate = ref('')
const formatXray = ref(true)
const formatMihomo = ref(true)
const security = ref<HostSecurity>('same')
const sni = ref('')
const fingerprint = ref('')
const alpnSelected = ref<string[]>([])
const pinnedCert = ref('')
const echConfigList = ref('')
const realitySpiderX = ref('')
const realityPublicKey = ref('')
const realityShortId = ref('')
const hostHeader = ref('')
const path = ref('')
const xhttpMode = ref<string>('')
const xhttpExtra = ref('')
const mihomoIpVersion = ref<IpVersion>('dual')
const mihomoUdp = ref(true)
const muxMode = ref<'inherit' | 'on' | 'off'>('inherit')

interface TargetInboundMeta {
  id: string
  label: string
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
        && (!ib.security || c.security === ib.security),
    )
    const sec: Security = ib.security ?? cap?.security ?? 'tls'
    const tr: CatalogueTransport = ib.transport ?? cap?.transport ?? 'raw'
    const defaultPort = ib.port || (ib.listener === 'shared-https' ? 443 : 8443)
    const defaultSni = sec === 'reality' ? props.overview.reality_domain : sec === 'tls' ? props.overview.domain : ''
    list.push({
      id,
      label: `${ib.remark} (${ib.protocol.toUpperCase()} · ${tr})`,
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

const allowedSecurities = computed<HostSecurity[]>(() => {
  const target = selectedTarget.value
  if (!target) return ['same', 'tls']
  const cap = props.capabilities?.combinations.find(
    c => c.transport === target.transport && c.security === target.security,
  )
  if (cap?.allowed_host_securities?.length) {
    return cap.allowed_host_securities
  }
  if (target.security === 'reality') return ['same', 'reality']
  if (target.security === 'tls') return ['same', 'tls']
  return ['same', 'tls', 'none']
})

const securityOptions = computed<DkSegmentOption[]>(() => {
  const allowed = new Set(allowedSecurities.value)
  return [
    { value: 'same', label: t('access.hosts.securitySame'), disabled: !allowed.has('same') },
    { value: 'tls', label: t('access.hosts.securityTls'), disabled: !allowed.has('tls') },
    { value: 'reality', label: t('access.hosts.securityReality'), disabled: !allowed.has('reality') },
    { value: 'none', label: t('access.hosts.securityNone'), disabled: !allowed.has('none') },
  ]
})

const effectiveSecurity = computed<Security>(() => {
  if (security.value === 'same') {
    return selectedTarget.value?.security ?? 'tls'
  }
  return security.value
})

const fingerprintOptions = computed<DkSelectOption[]>(() => {
  const list = effectiveSecurity.value === 'reality'
    ? (props.capabilities?.reality_fingerprints ?? ['chrome', 'firefox', 'ios', 'safari', 'edge', 'android', 'random', 'randomized'])
    : (props.capabilities?.fingerprints ?? ['chrome', 'firefox', 'ios', 'safari', 'edge', 'android', 'qq', '360', 'random', 'randomized'])
  return [
    { value: '', label: t('access.common.inherit') },
    ...list.map(fp => ({ value: fp, label: fp })),
  ]
})

const alpnChoices = computed(() => props.capabilities?.alpns ?? ['h3', 'h2', 'http/1.1'])

const supportsHostHeader = computed(() => {
  const tr = selectedTarget.value?.transport
  return tr === 'xhttp' || tr === 'ws' || tr === 'httpupgrade' || tr === 'raw'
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

function resetFromProps() {
  dryRunResult.value = null
  const h = props.initialHost
  if (h) {
    node.value = h.node || 'local'
    remark.value = h.remark
    description.value = h.description ?? ''
    inbound.value = h.inbound
    addressesText.value = h.addresses.join('\n')
    port.value = String(h.port)
    order.value = String(h.order ?? 10)
    weight.value = String(h.weight ?? 1)
    tagsText.value = (h.tags ?? []).join(', ')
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
  addressesText.value = props.overview.domain || ''
  port.value = String(firstTarget?.defaultPort ?? 443)
  order.value = String(maxOrder + 10)
  weight.value = '10'
  tagsText.value = ''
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

watch(inbound, () => {
  if (!allowedSecurities.value.includes(security.value)) {
    security.value = 'same'
  }
  if (!props.initialHost && selectedTarget.value) {
    port.value = String(selectedTarget.value.defaultPort)
  }
})

watch(supportsHostHeader, (supported) => {
  if (!supported) {
    hostHeader.value = ''
  }
})

watch(effectiveSecurity, (sec) => {
  if (sec === 'reality' && (fingerprint.value === 'qq' || fingerprint.value === '360')) {
    fingerprint.value = 'chrome'
  }
  if (sec !== 'tls') {
    alpnSelected.value = []
    pinnedCert.value = ''
    echConfigList.value = ''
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

function buildPayload(): Host {
  const addresses = addressesText.value
    .split(/[\n,]+/)
    .map(s => s.trim())
    .filter(Boolean)
  const tags = tagsText.value
    .split(/[\n,]+/)
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
  const formats: Format[] = []
  if (formatXray.value) formats.push('xray')
  if (formatMihomo.value) formats.push('mihomo')
  const effSec = effectiveSecurity.value

  return {
    node: node.value.trim() || 'local',
    remark: remark.value.trim(),
    description: description.value.trim(),
    inbound: inbound.value,
    addresses,
    port: Number.parseInt(port.value, 10) || 443,
    order: Number.parseInt(order.value, 10) || 0,
    weight: Number.parseInt(weight.value, 10) || 0,
    tags,
    enabled: enabled.value,
    hidden: hidden.value,
    remark_template: remarkTemplate.value.trim() ? remarkTemplate.value.trim() : null,
    formats: formats.length ? formats : ['xray', 'mihomo'],
    security: security.value,
    sni: effSec === 'none' ? '' : sni.value.trim(),
    fingerprint: effSec === 'none' ? '' : fingerprint.value.trim(),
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

      <DkSection :title="t('access.hosts.sectionBasic')">
        <div class="nc-grid-2">
          <DkField
            v-model="remark"
            :label="t('access.hosts.remarkLabel')"
            :placeholder="t('access.hosts.remarkPlaceholder')"
            required
          />
          <DkSelect
            v-model="inbound"
            :label="t('access.hosts.inboundLabel')"
            :options="inboundOptions"
          />
        </div>
        <div class="nc-grid-2">
          <DkField
            v-model="description"
            :label="t('access.hosts.descriptionLabel')"
            :placeholder="t('access.hosts.descriptionPlaceholder')"
          />
          <DkField
            v-model="node"
            :label="t('access.hosts.nodeLabel')"
            placeholder="local"
            :supporting-text="t('access.hosts.nodeHint')"
          />
        </div>
        <div class="nc-grid-3">
          <DkField v-model="order" type="number" :label="t('access.hosts.orderLabel')" />
          <DkField
            v-model="weight"
            type="number"
            :label="t('access.hosts.weightLabel')"
            :supporting-text="t('access.hosts.weightHint', { share: estimatedWeightShare })"
          />
          <DkField
            v-model="tagsText"
            :label="t('access.hosts.tagsLabel')"
            :placeholder="t('access.hosts.tagsPlaceholder')"
          />
        </div>
        <DkField
          v-model="remarkTemplate"
          :label="t('access.hosts.remarkTemplateLabel')"
          :placeholder="t('access.hosts.remarkTemplatePlaceholder')"
          :supporting-text="t('access.hosts.remarkTemplateHint')"
        />
        <DkSwitch
          v-model="enabled"
          justify="between"
          :label="t('access.hosts.enabledLabel')"
          :description="t('access.hosts.enabledDesc')"
        />
        <DkSwitch
          v-model="hidden"
          justify="between"
          :label="t('access.hosts.hiddenLabel')"
          :description="t('access.hosts.hiddenDesc')"
        />
      </DkSection>

      <DkSection :title="t('access.hosts.sectionEndpoint')">
        <div class="nc-grid-2">
          <DkField
            v-model="addressesText"
            type="textarea"
            :rows="3"
            :label="t('access.hosts.addressesLabel')"
            :placeholder="t('access.hosts.addressesPlaceholder')"
            :supporting-text="t('access.hosts.addressesHint')"
            required
          />
          <DkField
            v-model="port"
            type="number"
            :label="t('access.hosts.portLabel')"
            required
          />
        </div>
        <DkSegmentedControl
          :model-value="security"
          :label="t('access.hosts.securityLabel')"
          :options="securityOptions"
          @update:model-value="v => { security = v as HostSecurity }"
        />
      </DkSection>

      <DkSection v-if="effectiveSecurity !== 'none'" :title="t('access.hosts.sectionTlsReality')">
        <div class="nc-grid-2">
          <DkField
            v-model="sni"
            :label="t('access.hosts.sniLabel')"
            :placeholder="t('access.hosts.sniPlaceholder', { fallback: selectedTarget?.defaultSni || '-' })"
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
      </DkSection>

      <DkSection :title="t('access.hosts.sectionTransport')">
        <div v-if="supportsHostHeader || supportsPath" class="nc-grid-2">
          <DkField
            v-if="supportsHostHeader"
            v-model="hostHeader"
            :label="t('access.hosts.hostHeaderLabel')"
            :placeholder="selectedTarget?.defaultSni || ''"
          />
          <DkField
            v-if="supportsPath"
            v-model="path"
            :label="t('access.hosts.pathLabel')"
            :placeholder="t('access.hosts.pathPlaceholder', { fallback: selectedTarget?.defaultPath || '/' })"
          />
        </div>

        <div class="nc-grid-2">
          <DkSelect
            v-if="isXhttpTransport"
            v-model="xhttpMode"
            :label="t('access.hosts.xhttpModeLabel')"
            :options="xhttpModeOptions"
          />
          <DkSelect
            v-model="mihomoIpVersion"
            :label="t('access.hosts.ipVersionLabel')"
            :options="ipVersionOptions"
          />
        </div>

        <DkField
          v-if="isXhttpTransport"
          v-model="xhttpExtra"
          type="textarea"
          :rows="3"
          :label="t('access.hosts.xhttpExtraLabel')"
          :placeholder="t('access.hosts.xhttpExtraPlaceholder')"
          :supporting-text="t('access.hosts.xhttpExtraHint')"
        />

        <div class="nc-check-group">
          <span class="nc-check-group__label">{{ t('access.hosts.formatsLabel') }}</span>
          <div class="nc-check-group__items">
            <DkCheckbox v-model="formatXray" label="Xray" />
            <DkCheckbox v-model="formatMihomo" label="Mihomo / Clash" />
          </div>
        </div>

        <DkSwitch v-model="mihomoUdp" justify="between" :label="t('access.hosts.udpLabel')" />

        <DkSegmentedControl
          :model-value="muxMode"
          :label="t('access.hosts.muxLabel')"
          :options="muxOptions"
          @update:model-value="v => { muxMode = v as 'inherit' | 'on' | 'off' }"
        />
      </DkSection>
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
  gap: 18px;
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
</style>
