<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { useAuth } from '~/platform/auth'
import {
  reportApiErrorToast,
  useJobTracker,
  useRouteQueryState,
  useScopedQuery,
} from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkField,
  DkIconButton,
  DkKeyValue,
  DkSelect,
  DkSettingGroup,
  DkSettingRow,
  DkStickyActionBar,
  DkSwitch,
  DkTabs,
  DkText,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTabItem,
} from '~/ui'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  applyXrayConfig,
  fetchNodeConfigForXray,
  fetchXraySnapshot,
  previewXrayConfig,
  runDiagnosticAction,
  type SafeAdminActionResult,
  type XrayDnsConfig,
  type XrayDnsQueryStrategy,
  type XrayDnsServer,
  type XrayDomainMatcher,
  type XrayDomainStrategy,
  type XrayLogLevel,
  type XrayRuntimeConfig,
} from '../../api/systemApi.ts'

type XrayWorkbenchTab = 'basic' | 'dns' | 'json'
type XraySlice = 'complete' | 'inbounds' | 'outbounds' | 'routing' | 'dns'

interface DnsServerDraft {
  id: string
  address: string
  port: string
  domainsText: string
  expectIpsText: string
  skip_fallback: boolean
}

interface HostEntryDraft {
  id: string
  domain: string
  target: string
}

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const auth = useAuth()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

function tXray(key: string, params?: Record<string, string | number>): string {
  return t(`infra.xray.${key}`, params)
}

function nextId(): string {
  return Math.random().toString(36).slice(2, 10)
}

const activeTab = useRouteQueryState<XrayWorkbenchTab>('tab', 'basic', {
  allowed: ['basic', 'dns', 'json'],
})

const activeSlice = ref<XraySlice>('complete')

const xrayQuery = useScopedQuery({
  queryKey: ['nodectl', 'xray'],
  queryFn: fetchXraySnapshot,
})

const configQuery = useScopedQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchNodeConfigForXray,
})

const offLock = auth.onStepUpLocked(() => {
  void xrayQuery.refetch()
})
onBeforeUnmount(() => offLock())

// Editable draft state for Config.xray
const logLevel = ref<XrayLogLevel>('warning')
const domainStrategy = ref<XrayDomainStrategy>('IPIfNonMatch')
const domainMatcher = ref<XrayDomainMatcher>('hybrid')
const statsEnabled = ref(true)

const dnsEnabled = ref(false)
const dnsQueryStrategy = ref<XrayDnsQueryStrategy>('UseIP')
const dnsDisableCache = ref(false)
const dnsDisableFallback = ref(false)
const dnsDisableFallbackIfMatch = ref(false)
const dnsTag = ref('')
const dnsServers = ref<DnsServerDraft[]>([])
const dnsHosts = ref<HostEntryDraft[]>([])
const baselineJson = ref('')

function defaultXrayConfig(raw?: XrayRuntimeConfig | null): XrayRuntimeConfig {
  return {
    log_level: raw?.log_level ?? 'warning',
    domain_strategy: raw?.domain_strategy ?? 'IPIfNonMatch',
    domain_matcher: raw?.domain_matcher ?? 'hybrid',
    stats_enabled: raw?.stats_enabled ?? true,
    dns: raw?.dns ?? null,
  }
}

function hydrateDraft(raw?: XrayRuntimeConfig | null) {
  const cfg = defaultXrayConfig(raw)
  logLevel.value = cfg.log_level
  domainStrategy.value = cfg.domain_strategy
  domainMatcher.value = cfg.domain_matcher
  statsEnabled.value = cfg.stats_enabled

  const dns = cfg.dns
  dnsEnabled.value = Boolean(dns?.enabled)
  dnsQueryStrategy.value = dns?.query_strategy ?? 'UseIP'
  dnsDisableCache.value = Boolean(dns?.disable_cache)
  dnsDisableFallback.value = Boolean(dns?.disable_fallback)
  dnsDisableFallbackIfMatch.value = Boolean(dns?.disable_fallback_if_match)
  dnsTag.value = dns?.tag ?? ''
  dnsServers.value = (dns?.servers ?? []).map(s => ({
    id: nextId(),
    address: s.address,
    port: s.port != null ? String(s.port) : '',
    domainsText: (s.domains ?? []).join(', '),
    expectIpsText: (s.expect_ips ?? []).join(', '),
    skip_fallback: Boolean(s.skip_fallback),
  }))
  dnsHosts.value = Object.entries(dns?.hosts ?? {}).map(([domain, target]) => ({
    id: nextId(),
    domain,
    target,
  }))
  baselineJson.value = JSON.stringify(buildXrayConfig())
}

function buildXrayConfig(): XrayRuntimeConfig {
  const servers: XrayDnsServer[] = []
  for (const s of dnsServers.value) {
    const address = s.address.trim()
    if (!address) continue
    const portNum = s.port.trim() ? Number(s.port.trim()) : null
    const domains = s.domainsText
      .split(/[\s,]+/)
      .map(v => v.trim())
      .filter(Boolean)
    const expect_ips = s.expectIpsText
      .split(/[\s,]+/)
      .map(v => v.trim())
      .filter(Boolean)
    servers.push({
      address,
      port: portNum && Number.isInteger(portNum) ? portNum : null,
      domains,
      expect_ips,
      skip_fallback: s.skip_fallback,
    })
  }

  const hosts: Record<string, string> = {}
  for (const row of dnsHosts.value) {
    const k = row.domain.trim()
    const v = row.target.trim()
    if (k && v) {
      hosts[k] = v
    }
  }

  const hasDnsPayload =
    dnsEnabled.value
    || servers.length > 0
    || Object.keys(hosts).length > 0
    || dnsDisableCache.value
    || dnsDisableFallback.value
    || dnsDisableFallbackIfMatch.value
    || Boolean(dnsTag.value.trim())

  const dns: XrayDnsConfig | null = hasDnsPayload
    ? {
        enabled: dnsEnabled.value,
        query_strategy: dnsQueryStrategy.value,
        disable_cache: dnsDisableCache.value,
        disable_fallback: dnsDisableFallback.value,
        disable_fallback_if_match: dnsDisableFallbackIfMatch.value,
        tag: dnsTag.value.trim() || null,
        servers,
        hosts,
      }
    : null

  return {
    log_level: logLevel.value,
    domain_strategy: domainStrategy.value,
    domain_matcher: domainMatcher.value,
    stats_enabled: statsEnabled.value,
    dns,
  }
}

const isDirty = computed(() => {
  if (!baselineJson.value) return false
  return JSON.stringify(buildXrayConfig()) !== baselineJson.value
})

watch(
  () => configQuery.data.value,
  val => {
    if (!val) return
    if (baselineJson.value && isDirty.value) return
    hydrateDraft(val.config.xray ?? null)
  },
  { immediate: true },
)

function resetDraft() {
  hydrateDraft(configQuery.data.value?.config.xray ?? null)
}

const saving = ref(false)

async function saveXrayConfig() {
  const baseCfg = configQuery.data.value?.config
  if (!baseCfg) return
  saving.value = true
  try {
    const nextXray = buildXrayConfig()
    const candidate = {
      ...baseCfg,
      xray: nextXray,
    }
    const preview = await previewXrayConfig({ config: candidate })
    const task = await applyXrayConfig({
      plan: preview.plan,
      confirm: preview.plan,
    })
    toast.success(tXray('saveSubmitted'))
    const status = await jobTracker.pollJob(task.job, 1000, 120)
    if (status.ok === false) {
      toast.error(tXray('saveFailed'), status.message || status.error || undefined)
    } else {
      baselineJson.value = JSON.stringify(nextXray)
      toast.success(tXray('saveApplied'))
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'xray'] }),
      ])
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    saving.value = false
  }
}

// Xray config test diagnostic action
const testingXray = ref(false)
const diagResult = ref<SafeAdminActionResult | null>(null)

async function runXrayConfigTest() {
  testingXray.value = true
  try {
    const res = await runDiagnosticAction({ action: 'xray_config_test' })
    diagResult.value = res
    if (res.ok) {
      toast.success(tXray('testPassToast'))
    } else {
      toast.error(tXray('testFailToast'), res.summary || undefined)
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    testingXray.value = false
  }
}

// Select options
const logLevelOptions: DkSelectOption[] = [
  { value: 'debug', label: 'debug' },
  { value: 'info', label: 'info' },
  { value: 'warning', label: 'warning' },
  { value: 'error', label: 'error' },
  { value: 'none', label: 'none' },
]

const domainStrategyOptions: DkSelectOption[] = [
  { value: 'AsIs', label: 'AsIs' },
  { value: 'IPIfNonMatch', label: 'IPIfNonMatch' },
  { value: 'IPOnDemand', label: 'IPOnDemand' },
]

const domainMatcherOptions: DkSelectOption[] = [
  { value: 'hybrid', label: 'hybrid' },
  { value: 'linear', label: 'linear' },
]

const dnsQueryStrategyOptions: DkSelectOption[] = [
  { value: 'UseIP', label: 'UseIP' },
  { value: 'UseIPv4', label: 'UseIPv4' },
  { value: 'UseIPv6', label: 'UseIPv6' },
  { value: 'UseSystem', label: 'UseSystem' },
]

function addDnsServer(presetAddress = '') {
  dnsServers.value = [
    ...dnsServers.value,
    {
      id: nextId(),
      address: presetAddress,
      port: '',
      domainsText: '',
      expectIpsText: '',
      skip_fallback: false,
    },
  ]
}

function removeDnsServer(id: string) {
  dnsServers.value = dnsServers.value.filter(s => s.id !== id)
}

function addHostEntry() {
  dnsHosts.value = [...dnsHosts.value, { id: nextId(), domain: '', target: '' }]
}

function removeHostEntry(id: string) {
  dnsHosts.value = dnsHosts.value.filter(h => h.id !== id)
}

// Workbench tabs
const workbenchTabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: tXray('tabBasic'), icon: 'sliders' },
  { id: 'dns', label: tXray('tabDns'), icon: 'globe', badge: dnsEnabled.value ? t('system.common.enabled') : undefined },
  { id: 'json', label: tXray('tabJson'), icon: 'code' },
])

// JSON Slice Inspector (5 slices)
const rawConfig = computed<Record<string, unknown> | null>(() => {
  const cfg = xrayQuery.data.value?.configuration
  if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
    return cfg as Record<string, unknown>
  }
  return null
})

const inboundsCount = computed(() => {
  const list = rawConfig.value?.inbounds
  return Array.isArray(list) ? list.length : 0
})

const outboundsCount = computed(() => {
  const list = rawConfig.value?.outbounds
  return Array.isArray(list) ? list.length : 0
})

const rulesCount = computed(() => {
  const routing = rawConfig.value?.routing as { rules?: unknown } | undefined
  return Array.isArray(routing?.rules) ? routing.rules.length : 0
})

const hasDnsSlice = computed(() => Boolean(rawConfig.value?.dns))

const sliceTabs = computed<DkTabItem[]>(() => [
  { id: 'complete', label: tXray('sliceComplete'), icon: 'code' },
  { id: 'inbounds', label: tXray('sliceInbounds'), icon: 'cable', badge: inboundsCount.value || undefined },
  { id: 'outbounds', label: tXray('sliceOutbounds'), icon: 'waypoints', badge: outboundsCount.value || undefined },
  { id: 'routing', label: tXray('sliceRouting'), icon: 'git-branch', badge: rulesCount.value || undefined },
  { id: 'dns', label: tXray('sliceDns'), icon: 'globe', badge: hasDnsSlice.value ? t('system.common.enabled') : undefined },
])

const slicedData = computed<unknown>(() => {
  const cfg = rawConfig.value
  if (!cfg) return null
  if (activeSlice.value === 'inbounds') return cfg.inbounds ?? []
  if (activeSlice.value === 'outbounds') return cfg.outbounds ?? []
  if (activeSlice.value === 'routing') return cfg.routing ?? {}
  if (activeSlice.value === 'dns') return cfg.dns ?? {}
  return cfg
})

const formatted = computed(() =>
  slicedData.value !== null ? JSON.stringify(slicedData.value, null, 2) : '',
)

const contextualJump = computed<{ label: string; to: string; icon: string } | null>(() => {
  if (activeSlice.value === 'inbounds') {
    return { label: tXray('jumpInbounds'), to: '/access/inbounds', icon: 'cable' }
  }
  if (activeSlice.value === 'outbounds') {
    return { label: tXray('jumpOutbounds'), to: '/traffic/egress', icon: 'waypoints' }
  }
  if (activeSlice.value === 'routing') {
    return { label: tXray('jumpRouting'), to: '/traffic/routing', icon: 'git-branch' }
  }
  return null
})

async function onUnlockPlaintext() {
  const ticket = await auth.promptStepUpUnlock()
  if (ticket) {
    await xrayQuery.refetch()
  }
}

async function copyConfig() {
  if (!formatted.value) return
  try {
    await navigator.clipboard.writeText(formatted.value)
    toast.success(t('system.xray.copiedToast'))
  } catch {
    toast.error(t('system.xray.copyFailedToast'))
  }
}

function downloadConfig() {
  if (!formatted.value) return
  const filename = activeSlice.value === 'complete'
    ? 'xray-config.json'
    : `xray-${activeSlice.value}.json`
  const blob = new Blob([formatted.value], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  toast.success(tXray('downloadedToast', { filename }))
}

function refreshAll() {
  void xrayQuery.refetch()
  void configQuery.refetch()
}
</script>

<template>
  <DkWorkPage wide :title="tXray('title')" :description="tXray('description')">
    <template #actions>
      <DkButton
        variant="tonal"
        size="sm"
        icon="check-circle"
        :loading="testingXray"
        @click="runXrayConfigTest"
      >
        {{ tXray('testConfigAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        size="sm"
        icon="refresh-cw"
        :loading="xrayQuery.isFetching.value || configQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('system.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="(xrayQuery.isPending.value && configQuery.isPending.value)"
      :has-data="Boolean(xrayQuery.data.value || configQuery.data.value)"
      :resolved="xrayQuery.isSuccess.value || configQuery.isSuccess.value"
      :error="xrayQuery.error.value ?? configQuery.error.value"
      skeleton-variant="detail"
      show-progress
      @retry="refreshAll"
    >
      <div class="nc-xray-workbench">
        <DkBanner
          v-if="diagResult"
          :tone="diagResult.ok ? 'success' : 'danger'"
          :title="diagResult.ok ? tXray('testPassToast') : tXray('testFailToast')"
          :description="diagResult.summary || diagResult.stderr || diagResult.stdout || undefined"
        />

        <DkTabs
          :model-value="activeTab"
          :items="workbenchTabs"
          :label="tXray('workbenchTabsLabel')"
          @update:model-value="v => { activeTab = v as XrayWorkbenchTab }"
        />

        <!-- TAB 1: BASIC RUNTIME CONFIG -->
        <template v-if="activeTab === 'basic'">
          <DkSettingGroup v-if="xrayQuery.data.value" icon="cpu" :title="t('system.xray.summaryTitle')">
            <template #badge>
              <DkBadge :tone="xrayQuery.data.value.encrypted ? 'info' : 'success'" size="sm">
                {{ xrayQuery.data.value.encrypted ? t('system.xray.encryptedBadge') : t('system.xray.standardBadge') }}
              </DkBadge>
            </template>
            <template #actions>
              <div class="nc-xray-jumps">
                <DkButton variant="tonal" size="sm" icon="cable" @click="router.push('/access/inbounds')">
                  {{ tXray('jumpInbounds') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="waypoints" @click="router.push('/traffic/egress')">
                  {{ tXray('jumpOutbounds') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="git-branch" @click="router.push('/traffic/routing')">
                  {{ tXray('jumpRouting') }}
                </DkButton>
              </div>
            </template>
            <DkKeyValue
              :columns="3"
              :items="[
                { key: 'release', label: t('system.xray.release'), value: xrayQuery.data.value.release, mono: true },
                { key: 'routing', label: t('system.xray.managedRouting'), value: xrayQuery.data.value.managed_routing ? t('system.common.enabled') : t('system.xray.defaultRouting') },
                { key: 'browser', label: t('system.xray.browserAccess'), value: xrayQuery.data.value.browser_access ? t('system.common.enabled') : t('system.common.disabled') },
              ]"
            />
          </DkSettingGroup>

          <DkSettingGroup
            icon="sliders"
            :title="tXray('basicTitle')"
            :description="tXray('basicDesc')"
          >
            <DkSettingRow :title="tXray('logLevelLabel')" :description="tXray('logLevelDesc')">
              <DkSelect
                v-model="logLevel"
                :options="logLevelOptions"
                :aria-label="tXray('logLevelLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('domainStrategyLabel')" :description="tXray('domainStrategyDesc')">
              <DkSelect
                v-model="domainStrategy"
                :options="domainStrategyOptions"
                :aria-label="tXray('domainStrategyLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('domainMatcherLabel')" :description="tXray('domainMatcherDesc')">
              <DkSelect
                v-model="domainMatcher"
                :options="domainMatcherOptions"
                :aria-label="tXray('domainMatcherLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('statsEnabledLabel')" :description="tXray('statsEnabledDesc')">
              <DkSwitch
                v-model="statsEnabled"
                :aria-label="tXray('statsEnabledLabel')"
              />
            </DkSettingRow>
          </DkSettingGroup>
        </template>

        <!-- TAB 2: XRAY DNS CONFIG -->
        <template v-else-if="activeTab === 'dns'">
          <DkSettingGroup
            icon="globe"
            :title="tXray('dnsTitle')"
            :description="tXray('dnsDesc')"
          >
            <DkSettingRow :title="tXray('dnsEnabledLabel')" :description="tXray('dnsEnabledDesc')">
              <DkSwitch
                v-model="dnsEnabled"
                :aria-label="tXray('dnsEnabledLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('dnsQueryStrategyLabel')" :description="tXray('dnsQueryStrategyDesc')">
              <DkSelect
                v-model="dnsQueryStrategy"
                :options="dnsQueryStrategyOptions"
                :aria-label="tXray('dnsQueryStrategyLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('dnsDisableCacheLabel')">
              <DkSwitch
                v-model="dnsDisableCache"
                :aria-label="tXray('dnsDisableCacheLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('dnsDisableFallbackLabel')">
              <DkSwitch
                v-model="dnsDisableFallback"
                :aria-label="tXray('dnsDisableFallbackLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('dnsDisableFallbackIfMatchLabel')">
              <DkSwitch
                v-model="dnsDisableFallbackIfMatch"
                :aria-label="tXray('dnsDisableFallbackIfMatchLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('dnsTagLabel')" :description="tXray('dnsTagDesc')">
              <DkField
                v-model="dnsTag"
                placeholder="dns-in"
                autocomplete="off"
              />
            </DkSettingRow>
          </DkSettingGroup>

          <DkSettingGroup
            icon="server"
            :title="tXray('dnsServersTitle')"
            :description="tXray('dnsServersDesc')"
          >
            <template #actions>
              <div class="nc-xray-jumps">
                <DkButton variant="text" size="sm" @click="addDnsServer('https://1.1.1.1/dns-query')">
                  + Cloudflare DoH
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('https://8.8.8.8/dns-query')">
                  + Google DoH
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('https://9.9.9.9/dns-query')">
                  + Quad9 DoH
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="plus" @click="addDnsServer('')">
                  {{ tXray('addDnsServer') }}
                </DkButton>
              </div>
            </template>

            <div v-if="dnsServers.length === 0" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tXray('dnsServersEmpty') }}</DkText>
            </div>

            <div v-else class="nc-dns-list">
              <div v-for="srv in dnsServers" :key="srv.id" class="nc-dns-card">
                <div class="nc-dns-grid">
                  <DkField
                    v-model="srv.address"
                    :label="tXray('dnsAddressLabel')"
                    placeholder="https://1.1.1.1/dns-query"
                  />
                  <DkField
                    v-model="srv.port"
                    :label="tXray('dnsPortLabel')"
                    placeholder="53"
                  />
                  <DkField
                    v-model="srv.domainsText"
                    :label="tXray('dnsDomainsLabel')"
                    placeholder="geosite:cn, example.com"
                  />
                  <DkField
                    v-model="srv.expectIpsText"
                    :label="tXray('dnsExpectIpsLabel')"
                    placeholder="geoip:cn"
                  />
                </div>
                <div class="nc-dns-card__foot">
                  <label class="nc-inline-switch">
                    <DkSwitch v-model="srv.skip_fallback" :aria-label="tXray('dnsSkipFallbackLabel')" />
                    <span>{{ tXray('dnsSkipFallbackLabel') }}</span>
                  </label>
                  <DkIconButton
                    icon="trash-2"
                    size="sm"
                    :label="tXray('removeEntry')"
                    @click="removeDnsServer(srv.id)"
                  />
                </div>
              </div>
            </div>
          </DkSettingGroup>

          <DkSettingGroup
            icon="list"
            :title="tXray('dnsHostsTitle')"
            :description="tXray('dnsHostsDesc')"
          >
            <template #actions>
              <DkButton variant="tonal" size="sm" icon="plus" @click="addHostEntry">
                {{ tXray('addHostEntry') }}
              </DkButton>
            </template>

            <div v-if="dnsHosts.length === 0" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tXray('dnsHostsEmpty') }}</DkText>
            </div>

            <div v-else class="nc-host-list">
              <div v-for="entry in dnsHosts" :key="entry.id" class="nc-host-row">
                <DkField
                  v-model="entry.domain"
                  :placeholder="tXray('dnsHostDomainPlaceholder')"
                />
                <DkField
                  v-model="entry.target"
                  :placeholder="tXray('dnsHostTargetPlaceholder')"
                />
                <DkIconButton
                  icon="trash-2"
                  size="sm"
                  :label="tXray('removeEntry')"
                  @click="removeHostEntry(entry.id)"
                />
              </div>
            </div>
          </DkSettingGroup>
        </template>

        <!-- TAB 3: ADVANCED JSON SLICE INSPECTOR -->
        <template v-else>
          <DkBanner
            v-if="xrayQuery.data.value?.redacted"
            tone="warning"
            :title="t('system.xray.redactedTitle')"
            :description="t('system.xray.redactedDesc')"
          >
            <template #actions>
              <DkButton variant="filled" size="sm" icon="shield-check" @click="onUnlockPlaintext">
                {{ t('system.xray.unlockPlaintextAction') }}
              </DkButton>
            </template>
          </DkBanner>

          <DkSettingGroup icon="code" :title="t('system.xray.renderedTitle')">
            <template #actions>
              <div class="nc-xray-jumps">
                <DkButton
                  v-if="contextualJump"
                  variant="tonal"
                  size="sm"
                  :icon="contextualJump.icon"
                  @click="router.push(contextualJump.to)"
                >
                  {{ tXray('editSection', { target: contextualJump.label }) }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="copy" :disabled="!formatted" @click="copyConfig">
                  {{ t('system.xray.copyAction') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="download" :disabled="!formatted" @click="downloadConfig">
                  {{ tXray('downloadAction') }}
                </DkButton>
              </div>
            </template>

            <div class="nc-xray-slice-bar">
              <DkTabs
                :model-value="activeSlice"
                :items="sliceTabs"
                :label="tXray('sliceTabsLabel')"
                @update:model-value="v => { activeSlice = v as XraySlice }"
              />
            </div>

            <DkCodeBlock :code="formatted" max-height="620px" />
          </DkSettingGroup>
        </template>
      </div>
    </DkAsyncBoundary>

    <DkStickyActionBar
      :visible="isDirty && activeTab !== 'json'"
      :summary="tXray('unsavedSummary')"
    >
      <template #actions>
        <DkButton variant="text" :disabled="saving" @click="resetDraft">
          {{ tXray('resetAction') }}
        </DkButton>
        <DkButton variant="filled" icon="check" :loading="saving" @click="saveXrayConfig">
          {{ tXray('saveAndApplyAction') }}
        </DkButton>
      </template>
    </DkStickyActionBar>
  </DkWorkPage>
</template>

<style scoped>
.nc-xray-workbench {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nc-xray-jumps {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-xray-slice-bar {
  margin-bottom: 10px;
}

.nc-empty-box {
  padding: 16px;
  text-align: center;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-inset);
}

.nc-dns-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.nc-dns-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface-container-low);
}

.nc-dns-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 10px;
}

.nc-dns-card__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.nc-inline-switch {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--dk-text-sm);
}

.nc-host-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-host-row {
  display: grid;
  grid-template-columns: 1fr 1fr auto;
  align-items: center;
  gap: 8px;
}
</style>
