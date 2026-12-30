<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkDrawer,
  DkField,
  DkSection,
  DkSelect,
  DkSwitch,
  useToast,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type {
  CatalogueCapabilitiesResponse,
  CatalogueCommitResponse,
  CatalogueOverviewResponse,
  Inbound,
  InboundStackCapability,
  Protocol,
  TunnelNetwork,
  VlessFlow,
  XhttpMode,
} from '../api/accessApi.ts'
import { formatImpactToken, useAccessCatalogueMutations } from '../composables/useAccessCatalogue.ts'

const props = defineProps<{
  open: boolean
  inboundId: string | null
  initialInbound: Inbound | null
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

const remark = ref('')
const protocol = ref<Protocol>('hysteria2')
const stackKey = ref('')
const port = ref('8444')
const path = ref('')
const fallbackParent = ref('')
const xhttpMode = ref<string>('')
const flow = ref<string>('')
const vlessEncryption = ref(false)
const enabled = ref(true)

// Tunnel fields
const tunnelListen = ref('127.0.0.1')
const tunnelNetwork = ref<TunnelNetwork>('tcp')
const tunnelTarget = ref('')
const tunnelTargetPort = ref('443')
const tunnelSources = ref('127.0.0.1/32')

// Tun fields
const tunNamespace = ref('')
const tunInterface = ref('tun0')
const tunGateway = ref('10.200.0.1/24')
const tunSources = ref('10.200.0.0/24')
const tunDestinations = ref('0.0.0.0/0')

function makeStackKey(cap: InboundStackCapability): string {
  return `${cap.transport}|${cap.security}|${cap.listener}`
}

const protocolOptions = computed<DkSelectOption[]>(() => {
  const seen = new Set<Protocol>()
  const opts: DkSelectOption[] = []
  for (const cap of props.capabilities?.combinations ?? []) {
    if (seen.has(cap.protocol)) continue
    seen.add(cap.protocol)
    opts.push({ value: cap.protocol, label: `${cap.protocol} (${cap.runtime})` })
  }
  return opts
})

const stacksForProtocol = computed<InboundStackCapability[]>(() =>
  (props.capabilities?.combinations ?? []).filter(c => c.protocol === protocol.value),
)

const stackOptions = computed<DkSelectOption[]>(() =>
  stacksForProtocol.value.map(cap => ({
    value: makeStackKey(cap),
    label: `${cap.transport} / ${cap.security} / ${cap.listener}`,
  })),
)

const selectedStack = computed<InboundStackCapability | undefined>(() =>
  stacksForProtocol.value.find(c => makeStackKey(c) === stackKey.value) ?? stacksForProtocol.value[0],
)

const fallbackParentOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = []
  for (const [id, ib] of Object.entries(props.overview.catalogue.inbounds)) {
    if (id === props.inboundId) continue
    if (ib.listener === 'dedicated' && ib.security === 'tls') {
      opts.push({ value: id, label: `${ib.remark} (:${ib.port})` })
    }
  }
  return opts
})

const needsPort = computed(() => selectedStack.value?.listener === 'dedicated')
const needsPath = computed(() => {
  const st = selectedStack.value
  if (!st) return false
  return st.listener === 'shared-https' || st.transport === 'xhttp' || st.transport === 'ws' || st.transport === 'httpupgrade' || st.transport === 'grpc'
})
const needsFallbackParent = computed(() => selectedStack.value?.listener === 'fallback')
const isXhttp = computed(() => selectedStack.value?.transport === 'xhttp')
const isVless = computed(() => protocol.value === 'vless')
const isTunnel = computed(() => protocol.value === 'tunnel')
const isTun = computed(() => protocol.value === 'tun')

const xhttpModeOptions: DkSelectOption[] = [
  { value: '', label: 'auto' },
  { value: 'auto', label: 'auto' },
  { value: 'stream-one', label: 'stream-one' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'packet-up', label: 'packet-up' },
]

const flowOptions: DkSelectOption[] = [
  { value: '', label: 'none' },
  { value: 'none', label: 'none' },
  { value: 'vision', label: 'xtls-rprx-vision' },
]

const tunnelNetworkOptions: DkSelectOption[] = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'both', label: 'TCP + UDP' },
]

function resetForm() {
  dryRunResult.value = null
  tunnelListen.value = '127.0.0.1'
  tunnelNetwork.value = 'tcp'
  tunnelTarget.value = ''
  tunnelTargetPort.value = '443'
  tunnelSources.value = '127.0.0.1/32'
  tunNamespace.value = ''
  tunInterface.value = 'tun0'
  tunGateway.value = '10.200.0.1/24'
  tunSources.value = '10.200.0.0/24'
  tunDestinations.value = '0.0.0.0/0'

  const ib = props.initialInbound
  if (ib) {
    remark.value = ib.remark
    protocol.value = ib.protocol
    const matched = (props.capabilities?.combinations ?? []).find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security)
        && (!ib.listener || c.listener === ib.listener),
    )
    stackKey.value = matched ? makeStackKey(matched) : ''
    port.value = String(ib.port || 0)
    path.value = ib.path || ''
    fallbackParent.value = ib.fallback_parent || ''
    xhttpMode.value = ib.xhttp_mode || ''
    flow.value = ib.flow || ''
    vlessEncryption.value = Boolean(ib.vless_encryption)
    enabled.value = ib.enabled
    if (ib.tunnel) {
      tunnelListen.value = ib.tunnel.listen
      tunnelNetwork.value = ib.tunnel.network
      tunnelTarget.value = ib.tunnel.target
      tunnelTargetPort.value = String(ib.tunnel.target_port)
      tunnelSources.value = ib.tunnel.sources.join('\n')
    }
    if (ib.tun) {
      tunNamespace.value = ib.tun.namespace
      tunInterface.value = ib.tun.interface
      tunGateway.value = ib.tun.gateway.join(', ')
      tunSources.value = ib.tun.sources.join(', ')
      tunDestinations.value = ib.tun.destinations.join(', ')
    }
    return
  }

  remark.value = ''
  const firstCap = props.capabilities?.combinations[0]
  protocol.value = firstCap?.protocol ?? 'hysteria2'
  stackKey.value = firstCap ? makeStackKey(firstCap) : ''
  port.value = '8444'
  path.value = ''
  fallbackParent.value = ''
  xhttpMode.value = ''
  flow.value = ''
  vlessEncryption.value = false
  enabled.value = true
}

watch(() => [props.open, props.inboundId, props.initialInbound], ([isOpen]) => {
  if (isOpen) resetForm()
}, { immediate: true })

watch(
  [protocol, stacksForProtocol],
  ([, stacks]) => {
    if (stacks.length === 0) return
    if (stacks.some(s => makeStackKey(s) === stackKey.value)) return
    const ib = props.initialInbound
    if (ib && ib.protocol === protocol.value) {
      const matched = stacks.find(
        c => (!ib.transport || c.transport === ib.transport)
          && (!ib.security || c.security === ib.security)
          && (!ib.listener || c.listener === ib.listener),
      )
      if (matched) {
        stackKey.value = makeStackKey(matched)
        return
      }
    }
    stackKey.value = makeStackKey(stacks[0]!)
  },
  { immediate: true },
)

function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map(s => s.trim())
    .filter(Boolean)
}

function buildPayload(): Inbound {
  const st = selectedStack.value
  return {
    remark: remark.value.trim(),
    protocol: protocol.value,
    transport: st?.transport ?? null,
    security: st?.security ?? null,
    listener: st?.listener ?? null,
    port: needsPort.value ? (Number.parseInt(port.value, 10) || 0) : 0,
    path: needsPath.value ? path.value.trim() : '',
    fallback_parent: needsFallbackParent.value && fallbackParent.value ? fallbackParent.value : null,
    xhttp_mode: isXhttp.value && xhttpMode.value ? (xhttpMode.value as XhttpMode) : null,
    flow: isVless.value && flow.value ? (flow.value as VlessFlow) : null,
    vless_encryption: isVless.value ? vlessEncryption.value : null,
    enabled: enabled.value,
    expires: props.initialInbound?.expires ?? null,
    tunnel: isTunnel.value
      ? {
          listen: tunnelListen.value.trim(),
          network: tunnelNetwork.value,
          sources: splitList(tunnelSources.value),
          target: tunnelTarget.value.trim(),
          target_port: Number.parseInt(tunnelTargetPort.value, 10) || 443,
        }
      : null,
    tun: isTun.value
      ? {
          namespace: tunNamespace.value.trim(),
          interface: tunInterface.value.trim(),
          gateway: splitList(tunGateway.value),
          sources: splitList(tunSources.value),
          destinations: splitList(tunDestinations.value),
        }
      : null,
  }
}

async function runSubmit(dryRun: boolean) {
  busy.value = true
  try {
    const value = buildPayload()
    const res = await commitEdits(
      [{ kind: 'inbound', id: props.inboundId, value }],
      { dryRun, baseRevision: props.overview.revision },
    )
    if (dryRun) {
      dryRunResult.value = res
    } else {
      toast.success(t('access.inbounds.savedToast', { remark: value.remark }))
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
    :title="inboundId ? t('access.inbounds.drawerEditTitle') : t('access.inbounds.drawerCreateTitle')"
    :subtitle="t('access.inbounds.drawerSubtitle')"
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

      <DkField
        v-model="remark"
        :label="t('access.inbounds.remarkLabel')"
        :placeholder="t('access.inbounds.remarkPlaceholder')"
        required
      />

      <div class="nc-grid-2">
        <DkSelect
          :model-value="protocol"
          :label="t('access.inbounds.protocolLabel')"
          :options="protocolOptions"
          @update:model-value="v => { protocol = v as Protocol }"
        />
        <DkSelect
          v-model="stackKey"
          :label="t('access.inbounds.stackLabel')"
          :options="stackOptions"
        />
      </div>

      <div v-if="needsPort || needsPath" class="nc-grid-2">
        <DkField
          v-if="needsPort"
          v-model="port"
          type="number"
          :label="t('access.inbounds.portLabel')"
          :supporting-text="t('access.inbounds.portHint')"
          required
        />
        <DkField
          v-if="needsPath"
          v-model="path"
          :label="t('access.inbounds.pathLabelInput')"
          placeholder="/api/v1/stream"
          :supporting-text="t('access.inbounds.pathHint')"
        />
      </div>

      <DkSelect
        v-if="needsFallbackParent"
        v-model="fallbackParent"
        :label="t('access.inbounds.fallbackParentLabel')"
        :options="fallbackParentOptions"
      />

      <div v-if="isXhttp || isVless" class="nc-grid-2">
        <DkSelect
          v-if="isXhttp"
          v-model="xhttpMode"
          :label="t('access.inbounds.xhttpModeLabel')"
          :options="xhttpModeOptions"
        />
        <DkSelect
          v-if="isVless"
          v-model="flow"
          :label="t('access.inbounds.flowLabel')"
          :options="flowOptions"
        />
      </div>

      <DkSwitch
        v-if="isVless"
        v-model="vlessEncryption"
        justify="between"
        :label="t('access.inbounds.vlessEncLabel')"
      />

      <DkSection v-if="isTunnel" :title="t('access.inbounds.tunnelSection')">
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
        </div>
        <DkField
          v-model="tunnelSources"
          type="textarea"
          :rows="2"
          :label="t('access.inbounds.tunnelSourcesLabel')"
        />
      </DkSection>

      <DkSection v-if="isTun" :title="t('access.inbounds.tunSection')">
        <div class="nc-grid-2">
          <DkField v-model="tunNamespace" :label="t('access.inbounds.tunNamespaceLabel')" />
          <DkField v-model="tunInterface" :label="t('access.inbounds.tunInterfaceLabel')" />
        </div>
        <DkField v-model="tunGateway" :label="t('access.inbounds.tunGatewayLabel')" />
        <DkField v-model="tunSources" :label="t('access.inbounds.tunSourcesLabel')" />
        <DkField v-model="tunDestinations" :label="t('access.inbounds.tunDestinationsLabel')" />
      </DkSection>

      <DkSwitch v-model="enabled" justify="between" :label="t('access.inbounds.enabledLabel')" />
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
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.nc-impact-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
}
</style>
