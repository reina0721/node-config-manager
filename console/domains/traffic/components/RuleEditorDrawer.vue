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
  BuiltinOutboundView,
  CatalogueCommitResponse,
  CatalogueEdit,
  Inbound,
  Network,
  Rule,
  Upstream,
} from '../api/trafficApi.ts'
import {
  isPoolProtocol,
  upstreamBalancerTag,
  upstreamOutboundTag,
} from '../composables/useTrafficCatalogue.ts'

const props = defineProps<{
  open: boolean
  editingId: string | null
  initialValue: Rule | null
  nextOrder: number
  managedInbounds: Record<string, Inbound>
  builtinOutbounds: readonly BuiltinOutboundView[]
  upstreams: Record<string, Upstream>
  busy: boolean
  onDryRun: (edits: CatalogueEdit[]) => Promise<CatalogueCommitResponse | null>
  onCommit: (edits: CatalogueEdit[]) => Promise<CatalogueCommitResponse | null>
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const { t } = useConsoleI18n()
const toast = useToast()

const PROTOCOL_CHOICES = ['bittorrent', 'http', 'tls', 'quic'] as const

type TargetMode = 'outbound' | 'balancer'

const name = ref('')
const order = ref('10')
const enabled = ref(true)
const targetMode = ref<TargetMode>('outbound')
const outbound = ref('direct')
const balancerTag = ref('')
const selectedInbounds = ref<string[]>([])
const selectedProtocols = ref<string[]>([])
const domainsText = ref('')
const ipsText = ref('')
const sourceIpsText = ref('')
const sourcePorts = ref('')
const usersText = ref('')
const portMin = ref('')
const portMax = ref('')
const network = ref<'any' | Network>('any')
const dryRunResult = ref<CatalogueCommitResponse | null>(null)

const isEditing = computed(() => Boolean(props.editingId))

const targetModeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'outbound', label: t('traffic.routing.drawer.targetModeOutbound') },
  { value: 'balancer', label: t('traffic.routing.drawer.targetModeBalancer') },
])

const networkOptions = computed<DkSegmentOption[]>(() => [
  { value: 'any', label: t('traffic.routing.drawer.networkAny') },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const inboundChoices = computed(() => {
  const list: Array<{ id: string; label: string; detail: string }> = []
  for (const [id, ib] of Object.entries(props.managedInbounds)) {
    list.push({
      id,
      label: ib.remark || id.slice(0, 8),
      detail: `${ib.protocol.toUpperCase()} · ${ib.transport}`,
    })
  }
  return list
})

const outboundOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = []
  const seen = new Set<string>()
  for (const b of props.builtinOutbounds) {
    seen.add(b.tag)
    const suffix = b.enabled ? '' : ` (${t('traffic.common.disabled')})`
    opts.push({ value: b.tag, label: `${b.tag}${suffix}` })
  }
  for (const fallbackTag of ['direct', 'block', 'warp', 'cn-warp']) {
    if (!seen.has(fallbackTag)) {
      opts.push({ value: fallbackTag, label: fallbackTag })
    }
  }
  for (const [id, up] of Object.entries(props.upstreams)) {
    if (isPoolProtocol(up.protocol)) continue
    const tag = upstreamOutboundTag(id)
    const suffix = up.enabled ? '' : ` (${t('traffic.common.disabled')})`
    opts.push({
      value: tag,
      label: `${up.name} [${up.protocol}]${suffix}`,
    })
  }
  return opts
})

const balancerOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = []
  for (const [id, up] of Object.entries(props.upstreams)) {
    if (!isPoolProtocol(up.protocol)) continue
    const tag = upstreamBalancerTag(id)
    const suffix = up.enabled ? '' : ` (${t('traffic.common.disabled')})`
    opts.push({
      value: tag,
      label: `${up.name} [${up.protocol}]${suffix}`,
    })
  }
  return opts
})

watch(
  () => [props.open, props.editingId, props.initialValue] as const,
  ([isOpen]) => {
    if (!isOpen) return
    dryRunResult.value = null
    const init = props.initialValue
    if (init) {
      name.value = init.name
      order.value = String(init.order)
      enabled.value = init.enabled
      if (init.balancer_tag && init.balancer_tag.trim()) {
        targetMode.value = 'balancer'
        balancerTag.value = init.balancer_tag.trim()
        outbound.value = 'direct'
      } else {
        targetMode.value = 'outbound'
        outbound.value = init.outbound || 'direct'
        balancerTag.value = balancerOptions.value[0]?.value ?? ''
      }
      selectedInbounds.value = [...init.inbounds]
      selectedProtocols.value = [...(init.protocols ?? [])]
      domainsText.value = init.domains.join('\n')
      ipsText.value = init.ips.join('\n')
      sourceIpsText.value = (init.source_ips ?? []).join('\n')
      sourcePorts.value = init.source_ports ?? ''
      usersText.value = (init.users ?? []).join('\n')
      portMin.value = init.port_min != null ? String(init.port_min) : ''
      portMax.value = init.port_max != null ? String(init.port_max) : ''
      network.value = init.network ?? 'any'
    } else {
      name.value = ''
      order.value = String(props.nextOrder)
      enabled.value = true
      targetMode.value = 'outbound'
      outbound.value = 'direct'
      balancerTag.value = balancerOptions.value[0]?.value ?? ''
      selectedInbounds.value = []
      selectedProtocols.value = []
      domainsText.value = ''
      ipsText.value = ''
      sourceIpsText.value = ''
      sourcePorts.value = ''
      usersText.value = ''
      portMin.value = ''
      portMax.value = ''
      network.value = 'any'
    }
  },
  { immediate: true },
)

watch(targetMode, (nextMode) => {
  if (nextMode === 'balancer' && !balancerTag.value && balancerOptions.value.length > 0) {
    balancerTag.value = balancerOptions.value[0]!.value
  }
})

watch(
  [
    name,
    order,
    enabled,
    targetMode,
    outbound,
    balancerTag,
    selectedInbounds,
    selectedProtocols,
    domainsText,
    ipsText,
    sourceIpsText,
    sourcePorts,
    usersText,
    portMin,
    portMax,
    network,
  ],
  () => {
    dryRunResult.value = null
  },
  { deep: true },
)

function toggleInbound(id: string, checked: boolean) {
  if (checked) {
    if (!selectedInbounds.value.includes(id)) selectedInbounds.value = [...selectedInbounds.value, id]
  } else {
    selectedInbounds.value = selectedInbounds.value.filter(item => item !== id)
  }
}

function toggleProtocol(proto: string, checked: boolean) {
  if (checked) {
    if (!selectedProtocols.value.includes(proto)) selectedProtocols.value = [...selectedProtocols.value, proto]
  } else {
    selectedProtocols.value = selectedProtocols.value.filter(item => item !== proto)
  }
}

const DOMAIN_MATCHER_PRESETS = [
  'geosite:cn',
  'geosite:category-ads-all',
  'geosite:openai',
] as const

const IP_MATCHER_PRESETS = [
  'geoip:cn',
  'geoip:private',
] as const

function hasListToken(raw: string, token: string): boolean {
  return parseList(raw).includes(token)
}

function toggleDomainPreset(token: string) {
  const list = parseList(domainsText.value)
  if (list.includes(token)) {
    domainsText.value = list.filter(item => item !== token).join('\n')
  } else {
    domainsText.value = [...list, token].join('\n')
  }
}

function toggleIpPreset(token: string) {
  const list = parseList(ipsText.value)
  if (list.includes(token)) {
    ipsText.value = list.filter(item => item !== token).join('\n')
  } else {
    ipsText.value = [...list, token].join('\n')
  }
}

function parseList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map(s => s.trim())
    .filter(Boolean)
}

function buildEditPayload(): CatalogueEdit | null {
  const trimmedName = name.value.trim()
  if (!trimmedName) {
    toast.warning(t('traffic.routing.drawer.errNameRequired'))
    return null
  }
  const parsedOrder = Number.parseInt(order.value, 10)
  if (!Number.isFinite(parsedOrder) || parsedOrder < 0 || parsedOrder > 65535) {
    toast.warning(t('traffic.routing.drawer.errOrderInvalid'))
    return null
  }
  const pMin = portMin.value.trim() ? Number.parseInt(portMin.value, 10) : null
  const pMax = portMax.value.trim() ? Number.parseInt(portMax.value, 10) : null
  if (pMin != null && (!Number.isFinite(pMin) || pMin < 1 || pMin > 65535)) {
    toast.warning(t('traffic.routing.drawer.errPortInvalid'))
    return null
  }
  if (pMax != null && (!Number.isFinite(pMax) || pMax < 1 || pMax > 65535)) {
    toast.warning(t('traffic.routing.drawer.errPortInvalid'))
    return null
  }
  if (pMin != null && pMax != null && pMin > pMax) {
    toast.warning(t('traffic.routing.drawer.errPortRange'))
    return null
  }

  if (targetMode.value === 'balancer' && !balancerTag.value.trim()) {
    toast.warning(t('traffic.routing.drawer.errBalancerRequired'))
    return null
  }

  const trimmedSourcePorts = sourcePorts.value.trim()
  return {
    kind: 'rule',
    id: props.editingId ?? null,
    value: {
      name: trimmedName,
      order: parsedOrder,
      enabled: enabled.value,
      inbounds: selectedInbounds.value,
      domains: parseList(domainsText.value),
      ips: parseList(ipsText.value),
      source_ips: parseList(sourceIpsText.value),
      source_ports: trimmedSourcePorts || null,
      users: parseList(usersText.value),
      protocols: selectedProtocols.value,
      port_min: pMin,
      port_max: pMax,
      network: network.value === 'any' ? null : network.value,
      outbound: targetMode.value === 'outbound' ? outbound.value : '',
      balancer_tag: targetMode.value === 'balancer' ? balancerTag.value.trim() : null,
    },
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
    :title="isEditing ? t('traffic.routing.drawer.editTitle') : t('traffic.routing.drawer.createTitle')"
    :subtitle="t('traffic.routing.drawer.subtitle')"
    width="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-drawer-form">
      <div class="nc-drawer-row-between">
        <DkText variant="caption" tone="muted">{{ t('traffic.routing.drawer.orderHint') }}</DkText>
        <div class="nc-switch-inline">
          <DkText variant="body">{{ t('traffic.common.enabled') }}</DkText>
          <DkSwitch v-model="enabled" :aria-label="t('traffic.common.enabled')" />
        </div>
      </div>

      <DkGrid :cols="2" gap="md">
        <DkField
          v-model="name"
          :label="t('traffic.routing.drawer.nameLabel')"
          :placeholder="t('traffic.routing.drawer.namePlaceholder')"
        />
        <DkField
          v-model="order"
          type="number"
          :label="t('traffic.routing.drawer.orderLabel')"
          placeholder="10"
        />
      </DkGrid>

      <DkSegmentedControl
        :model-value="targetMode"
        name="rule-target-mode"
        :label="t('traffic.routing.drawer.targetModeLabel')"
        :options="targetModeOptions"
        @update:model-value="v => { targetMode = v as TargetMode }"
      />

      <DkSelect
        v-if="targetMode === 'outbound'"
        v-model="outbound"
        :label="t('traffic.routing.drawer.outboundLabel')"
        :options="outboundOptions"
      />
      <template v-else>
        <DkSelect
          v-if="balancerOptions.length > 0"
          v-model="balancerTag"
          :label="t('traffic.routing.drawer.balancerLabel')"
          :options="balancerOptions"
        />
        <DkBanner
          v-else
          tone="info"
          :title="t('traffic.routing.drawer.noBalancerTitle')"
          :description="t('traffic.routing.drawer.noBalancerDesc')"
        />
      </template>

      <!-- INBOUNDS MULTI-SELECT -->
      <div class="nc-matcher-section">
        <div class="nc-matcher-section__head">
          <DkText variant="card-title" as="h3">{{ t('traffic.routing.drawer.inboundsLabel') }}</DkText>
          <DkText variant="caption" tone="muted">{{ t('traffic.routing.drawer.inboundsHint') }}</DkText>
        </div>
        <div class="nc-inbound-grid">
          <label
            v-for="item in inboundChoices"
            :key="item.id"
            class="nc-inbound-item"
          >
            <DkCheckbox
              :model-value="selectedInbounds.includes(item.id)"
              @update:model-value="v => toggleInbound(item.id, Boolean(v))"
            />
            <span class="nc-inbound-item__text">
              <strong>{{ item.label }}</strong>
              <DkText as="span" variant="caption" tone="muted">{{ item.detail }}</DkText>
            </span>
          </label>
        </div>
      </div>

      <div class="nc-preset-field">
        <DkField
          v-model="domainsText"
          type="textarea"
          :rows="3"
          :label="t('traffic.routing.drawer.domainsLabel')"
          :placeholder="t('traffic.routing.drawer.domainsPlaceholder')"
        />
        <div class="nc-preset-chips">
          <DkText as="span" variant="caption" tone="muted">{{ t('traffic.routing.drawer.quickPresetsLabel') }}</DkText>
          <DkButton
            v-for="preset in DOMAIN_MATCHER_PRESETS"
            :key="preset"
            :variant="hasListToken(domainsText, preset) ? 'tonal' : 'text'"
            size="sm"
            @click="toggleDomainPreset(preset)"
          >
            {{ preset }}
          </DkButton>
        </div>
      </div>

      <div class="nc-preset-field">
        <DkField
          v-model="ipsText"
          type="textarea"
          :rows="3"
          :label="t('traffic.routing.drawer.ipsLabel')"
          :placeholder="t('traffic.routing.drawer.ipsPlaceholder')"
        />
        <div class="nc-preset-chips">
          <DkText as="span" variant="caption" tone="muted">{{ t('traffic.routing.drawer.quickPresetsLabel') }}</DkText>
          <DkButton
            v-for="preset in IP_MATCHER_PRESETS"
            :key="preset"
            :variant="hasListToken(ipsText, preset) ? 'tonal' : 'text'"
            size="sm"
            @click="toggleIpPreset(preset)"
          >
            {{ preset }}
          </DkButton>
        </div>
      </div>

      <DkGrid :cols="2" gap="md">
        <DkField
          v-model="portMin"
          type="number"
          :label="t('traffic.routing.drawer.portMinLabel')"
          placeholder="1"
        />
        <DkField
          v-model="portMax"
          type="number"
          :label="t('traffic.routing.drawer.portMaxLabel')"
          placeholder="65535"
        />
      </DkGrid>

      <!-- SOURCE & USER MATCHERS -->
      <DkGrid :cols="2" gap="md">
        <DkField
          v-model="sourceIpsText"
          type="textarea"
          :rows="2"
          :label="t('traffic.routing.drawer.sourceIpsLabel')"
          :placeholder="t('traffic.routing.drawer.sourceIpsPlaceholder')"
        />
        <DkField
          v-model="usersText"
          type="textarea"
          :rows="2"
          :label="t('traffic.routing.drawer.usersLabel')"
          :placeholder="t('traffic.routing.drawer.usersPlaceholder')"
        />
      </DkGrid>

      <DkField
        v-model="sourcePorts"
        :label="t('traffic.routing.drawer.sourcePortsLabel')"
        :placeholder="t('traffic.routing.drawer.sourcePortsPlaceholder')"
      />

      <!-- PROTOCOL MATCHERS -->
      <div class="nc-matcher-section">
        <div class="nc-matcher-section__head">
          <DkText variant="card-title" as="h3">{{ t('traffic.routing.drawer.protocolsLabel') }}</DkText>
          <DkText variant="caption" tone="muted">{{ t('traffic.routing.drawer.protocolsHint') }}</DkText>
        </div>
        <div class="nc-protocol-grid">
          <label
            v-for="proto in PROTOCOL_CHOICES"
            :key="proto"
            class="nc-inbound-item"
          >
            <DkCheckbox
              :model-value="selectedProtocols.includes(proto)"
              @update:model-value="v => toggleProtocol(proto, Boolean(v))"
            />
            <span class="nc-inbound-item__text">
              <strong>{{ proto }}</strong>
            </span>
          </label>
        </div>
      </div>

      <DkSegmentedControl
        :model-value="network"
        name="rule-network"
        :label="t('traffic.routing.drawer.networkLabel')"
        :options="networkOptions"
        @update:model-value="v => { network = v as 'any' | Network }"
      />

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

.nc-preset-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.nc-preset-chips {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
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

.nc-matcher-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-matcher-section__head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
}

.nc-inbound-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
  gap: 8px;
}

.nc-protocol-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(128px, 1fr));
  gap: 8px;
}

.nc-inbound-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
  cursor: pointer;
}

.nc-inbound-item__text {
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
  gap: 2px;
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
