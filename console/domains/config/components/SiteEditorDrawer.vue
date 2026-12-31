<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkDrawer,
  DkField,
  DkIconButton,
  DkSegmentedControl,
  DkSelect,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
  DkText,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type {
  EdgeBackend,
  EdgeCertRef,
  EdgeLocation,
  EdgeLogPolicy,
  EdgeMatchKind,
  EdgeResponseHeader,
  EdgeSite,
  EdgeSiteKind,
  LoopbackProxyProfile,
  LoopbackProxyProtocol,
  NginxSitesCommitResponse,
  NginxTestResponse,
} from '../api/nginxApi.ts'

type GzipOverrideChoice = 'default' | 'on' | 'off'

interface CustomHeaderDraft {
  id: string
  name: string
  value: string
}

interface LocationDraft {
  id: string
  enabled: boolean
  match_kind: EdgeMatchKind
  path: string
  backendKind: EdgeBackend['kind']
  // static-dir
  root: string
  file: string
  index: string
  spa_fallback: boolean
  cache_control: string
  attachment_filename: string
  max_ranges: string
  legacy_disable_gzip: boolean
  // loopback-proxy
  upstream_port: string
  protocol: LoopbackProxyProtocol
  profile: LoopbackProxyProfile
  strip_prefix: boolean
  websocket: boolean
  streaming: boolean
  max_body_mib: string
  read_timeout_secs: string
  // redirect
  redirect_status: string
  target_url: string
  // status
  status_code: string
  status_content_type: string
  status_body: string
  // advanced location controls
  gzip_override: GzipOverrideChoice
  ip_allow: string
  ip_deny: string
  custom_headers: CustomHeaderDraft[]
}

const props = withDefaults(
  defineProps<{
    open: boolean
    site: EdgeSite | null
    busy: boolean
    defaultDomain: string
    http3Enabled: boolean
    nginxActive?: boolean
    onDryRun: (site: EdgeSite) => Promise<NginxSitesCommitResponse | null>
    onTestDraft?: (site: EdgeSite) => Promise<NginxTestResponse | null>
    onSave: (site: EdgeSite) => Promise<boolean>
  }>(),
  {
    nginxActive: true,
  },
)

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const { t } = useConsoleI18n()

function newUuid(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, ch => {
    const r = Math.floor(Math.random() * 16)
    const v = ch === 'x' ? r : (r & 0x3) | 0x8
    return v.toString(16)
  })
}

function locationToDraft(loc: EdgeLocation): LocationDraft {
  const gzipChoice: GzipOverrideChoice =
    loc.gzip_override === true ? 'on' : loc.gzip_override === false ? 'off' : 'default'
  const base: LocationDraft = {
    id: loc.id,
    enabled: loc.enabled,
    match_kind: loc.match_kind,
    path: loc.path,
    backendKind: loc.backend.kind,
    root: '/var/www/html',
    file: '',
    index: 'index.html',
    spa_fallback: false,
    cache_control: '',
    attachment_filename: '',
    max_ranges: '',
    legacy_disable_gzip: false,
    upstream_port: '8080',
    protocol: 'http',
    profile: 'standard',
    strip_prefix: false,
    websocket: false,
    streaming: false,
    max_body_mib: '',
    read_timeout_secs: '',
    redirect_status: '302',
    target_url: 'https://example.com',
    status_code: '404',
    status_content_type: 'text/plain',
    status_body: '',
    gzip_override: gzipChoice,
    ip_allow: (loc.ip_allow ?? []).join('\n'),
    ip_deny: (loc.ip_deny ?? []).join('\n'),
    custom_headers: (loc.custom_headers ?? []).map(h => ({
      id: newUuid(),
      name: h.name,
      value: h.value,
    })),
  }
  if (loc.backend.kind === 'static-dir') {
    base.root = loc.backend.root
    base.file = loc.backend.file ?? ''
    base.index = loc.backend.index ?? 'index.html'
    base.spa_fallback = Boolean(loc.backend.spa_fallback)
    base.cache_control = loc.backend.cache_control ?? ''
    base.attachment_filename = loc.backend.attachment_filename ?? ''
    base.max_ranges = loc.backend.max_ranges != null ? String(loc.backend.max_ranges) : ''
    base.legacy_disable_gzip = Boolean(loc.backend.disable_gzip)
  } else if (loc.backend.kind === 'loopback-proxy') {
    base.upstream_port = String(loc.backend.upstream_port)
    base.protocol = loc.backend.protocol ?? 'http'
    base.profile = loc.backend.profile ?? 'standard'
    base.strip_prefix = Boolean(loc.backend.strip_prefix)
    base.websocket = Boolean(loc.backend.websocket)
    base.streaming = Boolean(loc.backend.streaming)
    base.max_body_mib = loc.backend.max_body_mib != null ? String(loc.backend.max_body_mib) : ''
    base.read_timeout_secs = loc.backend.read_timeout_secs != null ? String(loc.backend.read_timeout_secs) : ''
  } else if (loc.backend.kind === 'redirect') {
    base.redirect_status = String(loc.backend.status)
    base.target_url = loc.backend.target_url
  } else if (loc.backend.kind === 'status') {
    base.status_code = String(loc.backend.code)
    base.status_content_type = loc.backend.content_type ?? 'text/plain'
    base.status_body = loc.backend.body ?? ''
  }
  return base
}

function createDefaultLocationDraft(): LocationDraft {
  return {
    id: newUuid(),
    enabled: true,
    match_kind: 'prefix',
    path: '/',
    backendKind: 'static-dir',
    root: '/var/www/html',
    file: '',
    index: 'index.html',
    spa_fallback: true,
    cache_control: '',
    attachment_filename: '',
    max_ranges: '',
    legacy_disable_gzip: false,
    upstream_port: '8080',
    protocol: 'http',
    profile: 'standard',
    strip_prefix: false,
    websocket: false,
    streaming: false,
    max_body_mib: '',
    read_timeout_secs: '',
    redirect_status: '302',
    target_url: 'https://',
    status_code: '404',
    status_content_type: 'text/plain',
    status_body: '',
    gzip_override: 'default',
    ip_allow: '',
    ip_deny: '',
    custom_headers: [],
  }
}

const isEdit = computed(() => Boolean(props.site))
const siteId = ref(newUuid())
const enabled = ref(true)
const name = ref('')
const siteKind = ref<EdgeSiteKind>('custom')
const hostnamesText = ref('')
const certificateRef = ref<EdgeCertRef>('domain')
const logPolicy = ref<EdgeLogPolicy>('safe')
const attachSharedInbounds = ref(false)
const http3AltSvc = ref(true)
const locations = ref<LocationDraft[]>([])
const expandedLocId = ref<string | null>(null)
const advancedOpenByLoc = ref<Record<string, boolean>>({})
const validationError = ref<string | null>(null)
const dryRunResult = ref<NginxSitesCommitResponse | null>(null)
const dryRunning = ref(false)
const draftTestResult = ref<NginxTestResponse | null>(null)
const testingDraft = ref(false)

function countAdvancedOverrides(loc: LocationDraft): number {
  let count = 0
  if (loc.backendKind === 'loopback-proxy' && loc.protocol !== 'http') count += 1
  if (loc.gzip_override !== 'default') count += 1
  if (parseIpList(loc.ip_allow).length > 0) count += 1
  if (parseIpList(loc.ip_deny).length > 0) count += 1
  const validHeaders = loc.custom_headers.filter(h => h.name.trim().length > 0 && h.value.trim().length > 0).length
  if (validHeaders > 0) count += validHeaders
  return count
}

function toggleAdvancedControls(locId: string) {
  advancedOpenByLoc.value = {
    ...advancedOpenByLoc.value,
    [locId]: !advancedOpenByLoc.value[locId],
  }
}

function parseIpList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map(item => item.trim())
    .filter(Boolean)
}

function addCustomHeader(loc: LocationDraft) {
  loc.custom_headers = [...loc.custom_headers, { id: newUuid(), name: '', value: '' }]
}

function removeCustomHeader(loc: LocationDraft, headerId: string) {
  loc.custom_headers = loc.custom_headers.filter(h => h.id !== headerId)
}

function hydrateFromProps() {
  validationError.value = null
  dryRunResult.value = null
  draftTestResult.value = null
  advancedOpenByLoc.value = {}
  if (props.site) {
    siteId.value = props.site.id
    enabled.value = props.site.enabled
    name.value = props.site.name
    siteKind.value = props.site.site_kind
    hostnamesText.value = props.site.hostnames.join('\n')
    certificateRef.value = props.site.certificate_ref
    logPolicy.value = props.site.log_policy ?? 'standard'
    attachSharedInbounds.value = props.site.attach_shared_inbounds
    http3AltSvc.value = props.site.http3_alt_svc
    locations.value = (props.site.locations ?? []).map(locationToDraft)
    expandedLocId.value = locations.value[0]?.id ?? null
  } else {
    siteId.value = newUuid()
    enabled.value = true
    name.value = ''
    siteKind.value = 'custom'
    hostnamesText.value = props.defaultDomain ? `app.${props.defaultDomain}` : ''
    certificateRef.value = 'domain'
    logPolicy.value = 'safe'
    attachSharedInbounds.value = false
    http3AltSvc.value = props.http3Enabled
    const initialLoc = createDefaultLocationDraft()
    locations.value = [initialLoc]
    expandedLocId.value = initialLoc.id
  }
}

watch(
  () => [props.open, props.site] as const,
  ([isOpen]) => {
    if (isOpen) hydrateFromProps()
  },
  { immediate: true },
)

function onSiteKindChange(nextKind: string | number | null) {
  if (typeof nextKind !== 'string') return
  siteKind.value = nextKind as EdgeSiteKind
  if (nextKind === 'ip-default') {
    hostnamesText.value = '_'
    certificateRef.value = 'ip'
    attachSharedInbounds.value = false
  }
}

const siteKindOptions = computed<DkSelectOption[]>(() => [
  { value: 'primary', label: t('config.nginx.kind.primary') },
  { value: 'companion', label: t('config.nginx.kind.companion') },
  { value: 'custom', label: t('config.nginx.kind.custom') },
  { value: 'ip-default', label: t('config.nginx.kind.ipDefault') },
])

const certOptions = computed<DkSelectOption[]>(() => [
  { value: 'domain', label: t('config.nginx.cert.domain') },
  { value: 'ip', label: t('config.nginx.cert.ip') },
  { value: 'reject-handshake', label: t('config.nginx.cert.rejectHandshake') },
])

const logPolicyOptions = computed<DkSelectOption[]>(() => [
  { value: 'standard', label: t('config.nginx.logPolicy.standard') },
  { value: 'safe', label: t('config.nginx.logPolicy.safe') },
  { value: 'off', label: t('config.nginx.logPolicy.off') },
])

const matchKindOptions = computed<DkSelectOption[]>(() => [
  { value: 'exact', label: t('config.nginx.matchKind.exact') },
  { value: 'prefix-priority', label: t('config.nginx.matchKind.prefixPriority') },
  { value: 'prefix', label: t('config.nginx.matchKind.prefix') },
])

const backendKindOptions = computed<DkSegmentOption[]>(() => [
  { value: 'static-dir', label: t('config.nginx.backend.staticDir') },
  { value: 'loopback-proxy', label: t('config.nginx.backend.loopbackProxy') },
  { value: 'redirect', label: t('config.nginx.backend.redirect') },
  { value: 'status', label: t('config.nginx.backend.status') },
])

const proxyProfileOptions = computed<DkSelectOption[]>(() => [
  { value: 'standard', label: t('config.nginx.proxyProfile.standard') },
  { value: 'librespeed', label: t('config.nginx.proxyProfile.librespeed') },
  { value: 'openlist', label: t('config.nginx.proxyProfile.openlist') },
])

const proxyProtocolOptions = computed<DkSelectOption[]>(() => [
  { value: 'http', label: t('config.nginx.drawer.protocolHttp') },
  { value: 'https', label: t('config.nginx.drawer.protocolHttps') },
  { value: 'grpc', label: t('config.nginx.drawer.protocolGrpc') },
])

const gzipOverrideOptions = computed<DkSelectOption[]>(() => [
  { value: 'default', label: t('config.nginx.drawer.gzipDefault') },
  { value: 'on', label: t('config.nginx.drawer.gzipOn') },
  { value: 'off', label: t('config.nginx.drawer.gzipOff') },
])

const redirectStatusOptions: DkSelectOption[] = [
  { value: '301', label: '301 Moved Permanently' },
  { value: '302', label: '302 Found' },
  { value: '307', label: '307 Temporary Redirect' },
  { value: '308', label: '308 Permanent Redirect' },
]

const statusCodeOptions: DkSelectOption[] = [
  { value: '200', label: '200 OK' },
  { value: '204', label: '204 No Content' },
  { value: '403', label: '403 Forbidden' },
  { value: '404', label: '404 Not Found' },
  { value: '410', label: '410 Gone' },
  { value: '421', label: '421 Misdirected Request' },
  { value: '451', label: '451 Unavailable For Legal Reasons' },
  { value: '503', label: '503 Service Unavailable' },
]

const contentTypeOptions: DkSelectOption[] = [
  { value: 'text/plain', label: 'text/plain' },
  { value: 'text/html', label: 'text/html' },
  { value: 'application/json', label: 'application/json' },
]

function addLocation() {
  const loc = createDefaultLocationDraft()
  loc.path = '/app/'
  loc.backendKind = 'loopback-proxy'
  locations.value = [...locations.value, loc]
  expandedLocId.value = loc.id
}

function removeLocation(index: number) {
  const next = [...locations.value]
  const [removed] = next.splice(index, 1)
  locations.value = next
  if (removed && expandedLocId.value === removed.id) {
    expandedLocId.value = next[0]?.id ?? null
  }
}

function moveLocation(index: number, delta: -1 | 1) {
  const target = index + delta
  if (target < 0 || target >= locations.value.length) return
  const next = [...locations.value]
  const item = next[index]!
  next[index] = next[target]!
  next[target] = item
  locations.value = next
}

function buildSitePayload(): EdgeSite | null {
  validationError.value = null
  const trimmedName = name.value.trim()
  if (!trimmedName) {
    validationError.value = t('config.nginx.drawer.errNameRequired')
    return null
  }

  const parsedHostnames =
    siteKind.value === 'ip-default'
      ? ['_']
      : hostnamesText.value
          .split(/[\s,]+/)
          .map(s => s.trim().toLowerCase())
          .filter(Boolean)

  if (parsedHostnames.length === 0) {
    validationError.value = t('config.nginx.drawer.errHostnamesRequired')
    return null
  }

  const compiledLocations: EdgeLocation[] = []
  const skipLocations = certificateRef.value === 'reject-handshake'
  for (let idx = 0; !skipLocations && idx < locations.value.length; idx += 1) {
    const loc = locations.value[idx]!
    const cleanPath = loc.path.trim()
    if (!cleanPath.startsWith('/') || cleanPath.includes('..') || cleanPath.includes('//')) {
      validationError.value = t('config.nginx.drawer.errLocationPath', { index: idx + 1 })
      expandedLocId.value = loc.id
      return null
    }

    let backend: EdgeBackend
    if (loc.backendKind === 'static-dir') {
      const root = loc.root.trim()
      if (root !== '/var/www' && !root.startsWith('/var/www/')) {
        validationError.value = t('config.nginx.drawer.errStaticRoot', { index: idx + 1 })
        expandedLocId.value = loc.id
        return null
      }
      const maxRangesNum = loc.max_ranges.trim() ? Number(loc.max_ranges.trim()) : null
      if (maxRangesNum !== null && (!Number.isInteger(maxRangesNum) || maxRangesNum < 1 || maxRangesNum > 255)) {
        validationError.value = t('config.nginx.drawer.errMaxRanges', { index: idx + 1 })
        expandedLocId.value = loc.id
        return null
      }
      backend = {
        kind: 'static-dir',
        root,
        file: loc.match_kind === 'exact' && loc.file.trim() ? loc.file.trim() : null,
        index: loc.index.trim() || 'index.html',
        spa_fallback: loc.spa_fallback,
        cache_control: loc.cache_control.trim() || null,
        attachment_filename: loc.attachment_filename.trim() || null,
        max_ranges: maxRangesNum,
        disable_gzip: loc.gzip_override === 'default' ? loc.legacy_disable_gzip : false,
      }
    } else if (loc.backendKind === 'loopback-proxy') {
      const port = Number(loc.upstream_port.trim())
      if (!Number.isInteger(port) || port < 1024 || port > 65535) {
        validationError.value = t('config.nginx.drawer.errProxyPort', { index: idx + 1 })
        expandedLocId.value = loc.id
        return null
      }
      const maxBody = loc.max_body_mib.trim() !== '' ? Number(loc.max_body_mib.trim()) : null
      if (maxBody !== null && (!Number.isInteger(maxBody) || maxBody < 0)) {
        validationError.value = t('config.nginx.drawer.errMaxBody', { index: idx + 1 })
        expandedLocId.value = loc.id
        return null
      }
      const readTimeout = loc.read_timeout_secs.trim() !== '' ? Number(loc.read_timeout_secs.trim()) : null
      if (readTimeout !== null && (!Number.isInteger(readTimeout) || readTimeout < 5 || readTimeout > 3600)) {
        validationError.value = t('config.nginx.drawer.errReadTimeout', { index: idx + 1 })
        expandedLocId.value = loc.id
        return null
      }
      backend = {
        kind: 'loopback-proxy',
        upstream_port: port,
        protocol: loc.protocol,
        profile: loc.profile,
        strip_prefix: loc.strip_prefix,
        websocket: loc.websocket,
        streaming: loc.streaming,
        max_body_mib: maxBody,
        read_timeout_secs: readTimeout,
      }
    } else if (loc.backendKind === 'redirect') {
      const url = loc.target_url.trim()
      if (!url.startsWith('https://') && !url.startsWith('/')) {
        validationError.value = t('config.nginx.drawer.errRedirectUrl', { index: idx + 1 })
        expandedLocId.value = loc.id
        return null
      }
      backend = {
        kind: 'redirect',
        status: Number(loc.redirect_status) || 302,
        target_url: url,
      }
    } else {
      backend = {
        kind: 'status',
        code: Number(loc.status_code) || 404,
        content_type: loc.status_body.trim() ? loc.status_content_type : null,
        body: loc.status_body.trim() || null,
      }
    }

    const ipAllow = parseIpList(loc.ip_allow)
    const ipDeny = parseIpList(loc.ip_deny)
    const customHeaders: EdgeResponseHeader[] = loc.custom_headers
      .map(h => ({ name: h.name.trim(), value: h.value.trim() }))
      .filter(h => h.name.length > 0 && h.value.length > 0)

    const compiledLocation: EdgeLocation = {
      id: loc.id,
      enabled: loc.enabled,
      match_kind: loc.match_kind,
      path: cleanPath,
      backend,
    }
    if (loc.gzip_override === 'on') {
      compiledLocation.gzip_override = true
    } else if (loc.gzip_override === 'off') {
      compiledLocation.gzip_override = false
    }
    if (ipAllow.length > 0) {
      compiledLocation.ip_allow = ipAllow
    }
    if (ipDeny.length > 0) {
      compiledLocation.ip_deny = ipDeny
    }
    if (customHeaders.length > 0) {
      compiledLocation.custom_headers = customHeaders
    }

    compiledLocations.push(compiledLocation)
  }

  return {
    id: siteId.value,
    enabled: enabled.value,
    name: trimmedName,
    site_kind: siteKind.value,
    hostnames: parsedHostnames,
    certificate_ref: certificateRef.value,
    log_policy: logPolicy.value,
    attach_shared_inbounds: siteKind.value === 'ip-default' ? false : attachSharedInbounds.value,
    http3_alt_svc: http3AltSvc.value,
    locations: compiledLocations,
  }
}

async function handleDryRun() {
  const payload = buildSitePayload()
  if (!payload) return
  dryRunning.value = true
  try {
    dryRunResult.value = await props.onDryRun(payload)
  } finally {
    dryRunning.value = false
  }
}

async function handleTestDraft() {
  if (!props.onTestDraft) return
  const payload = buildSitePayload()
  if (!payload) return
  testingDraft.value = true
  try {
    draftTestResult.value = await props.onTestDraft(payload)
  } finally {
    testingDraft.value = false
  }
}

async function handleSave() {
  const payload = buildSitePayload()
  if (!payload) return
  const ok = await props.onSave(payload)
  if (ok) {
    emit('update:open', false)
  }
}

function matchPrefixBadge(kind: EdgeMatchKind): string {
  if (kind === 'exact') return '='
  if (kind === 'prefix-priority') return '^~'
  return '/'
}

function backendSummary(loc: LocationDraft): string {
  if (loc.backendKind === 'static-dir') return `${loc.root}${loc.file ? `/${loc.file}` : ''}`
  if (loc.backendKind === 'loopback-proxy') return `${loc.protocol}://127.0.0.1:${loc.upstream_port || '?'} (${loc.profile})`
  if (loc.backendKind === 'redirect') return `${loc.redirect_status} → ${loc.target_url}`
  return `HTTP ${loc.status_code}`
}
</script>

<template>
  <DkDrawer
    :open="open"
    width="xl"
    :title="isEdit ? t('config.nginx.drawer.editTitle') : t('config.nginx.drawer.createTitle')"
    :subtitle="t('config.nginx.drawer.subtitle')"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-edge-drawer">
      <DkBanner
        v-if="validationError"
        tone="danger"
        :title="validationError"
      />

      <DkSettingGroup icon="globe" :title="t('config.nginx.drawer.basicSection')">
        <DkSettingRow :title="t('config.nginx.drawer.nameLabel')">
          <DkField
            v-model="name"
            :placeholder="t('config.nginx.drawer.namePlaceholder')"
            autocomplete="off"
          />
        </DkSettingRow>

        <DkSettingRow :title="t('config.nginx.drawer.siteKindLabel')">
          <DkSelect
            :model-value="siteKind"
            :options="siteKindOptions"
            :aria-label="t('config.nginx.drawer.siteKindLabel')"
            @update:model-value="onSiteKindChange"
          />
        </DkSettingRow>

        <DkSettingRow
          :title="t('config.nginx.drawer.hostnamesLabel')"
          :description="t('config.nginx.drawer.hostnamesHint')"
        >
          <DkField
            v-model="hostnamesText"
            type="textarea"
            :rows="2"
            :disabled="siteKind === 'ip-default'"
            :placeholder="t('config.nginx.drawer.hostnamesPlaceholder')"
          />
        </DkSettingRow>

        <DkSettingRow :title="t('config.nginx.drawer.certRefLabel')">
          <DkSelect
            v-model="certificateRef"
            :options="certOptions"
            :aria-label="t('config.nginx.drawer.certRefLabel')"
          />
        </DkSettingRow>

        <DkSettingRow :title="t('config.nginx.drawer.logPolicyLabel')">
          <DkSelect
            v-model="logPolicy"
            :options="logPolicyOptions"
            :aria-label="t('config.nginx.drawer.logPolicyLabel')"
          />
        </DkSettingRow>

        <DkSettingRow
          :title="t('config.nginx.drawer.attachInboundsLabel')"
          :description="`${t('config.nginx.drawer.attachInboundsHint')} · ${props.nginxActive ? t('config.nginx.drawer.attachInboundsActiveNote') : t('config.nginx.drawer.attachInboundsInactiveNote')}`"
        >
          <DkSwitch
            v-model="attachSharedInbounds"
            :disabled="siteKind === 'ip-default'"
            :aria-label="t('config.nginx.drawer.attachInboundsLabel')"
          />
        </DkSettingRow>

        <DkSettingRow
          :title="t('config.nginx.drawer.http3AltSvcLabel')"
          :description="props.http3Enabled ? t('config.nginx.drawer.http3AltSvcHint') : t('config.nginx.drawer.http3GlobalDisabledHint')"
        >
          <DkSwitch
            v-model="http3AltSvc"
            :disabled="!props.http3Enabled"
            :aria-label="t('config.nginx.drawer.http3AltSvcLabel')"
          />
        </DkSettingRow>

        <DkSettingRow :title="t('config.nginx.drawer.enabledLabel')">
          <DkSwitch
            v-model="enabled"
            :aria-label="t('config.nginx.drawer.enabledLabel')"
          />
        </DkSettingRow>
      </DkSettingGroup>

      <DkBanner
        v-if="certificateRef === 'reject-handshake'"
        tone="info"
        :title="t('config.nginx.drawer.rejectHandshakeLocationsTitle')"
        :description="t('config.nginx.drawer.rejectHandshakeLocationsDesc')"
      />

      <DkSettingGroup
        v-else
        icon="git-branch"
        :title="t('config.nginx.drawer.locationsSection', { count: locations.length })"
        :description="t('config.nginx.drawer.locationsHint')"
      >
        <template #actions>
          <DkButton variant="tonal" size="sm" icon="plus" @click="addLocation">
            {{ t('config.nginx.drawer.addLocation') }}
          </DkButton>
        </template>

        <div v-if="locations.length === 0" class="nc-empty-locs">
          <DkText variant="body" tone="muted">{{ t('config.nginx.drawer.emptyLocations') }}</DkText>
        </div>

        <div v-else class="nc-loc-list">
          <div
            v-for="(loc, idx) in locations"
            :key="loc.id"
            class="nc-loc-card"
            :class="{ 'nc-loc-card--expanded': expandedLocId === loc.id }"
          >
            <div class="nc-loc-card__head">
              <div class="nc-loc-card__info">
                <DkIconButton
                  :icon="expandedLocId === loc.id ? 'chevron-up' : 'chevron-down'"
                  size="sm"
                  :label="loc.path || '/'"
                  @click="expandedLocId = expandedLocId === loc.id ? null : loc.id"
                />
                <DkBadge tone="info" size="sm">{{ matchPrefixBadge(loc.match_kind) }}</DkBadge>
                <DkText as="code" variant="mono">{{ loc.path || '/' }}</DkText>
                <DkText as="span" variant="caption" tone="muted" class="nc-loc-card__summary">
                  {{ backendSummary(loc) }}
                </DkText>
              </div>
              <div class="nc-loc-card__controls">
                <DkSwitch
                  v-model="loc.enabled"
                  :aria-label="loc.path || '/'"
                />
                <DkIconButton
                  icon="arrow-up"
                  size="sm"
                  :disabled="idx === 0"
                  :label="t('config.nginx.drawer.moveUp')"
                  @click="moveLocation(idx, -1)"
                />
                <DkIconButton
                  icon="arrow-down"
                  size="sm"
                  :disabled="idx === locations.length - 1"
                  :label="t('config.nginx.drawer.moveDown')"
                  @click="moveLocation(idx, 1)"
                />
                <DkIconButton
                  icon="trash-2"
                  size="sm"
                  :label="t('config.nginx.drawer.removeLocation')"
                  @click="removeLocation(idx)"
                />
              </div>
            </div>

            <div v-if="expandedLocId === loc.id" class="nc-loc-card__body">
              <div class="nc-loc-grid">
                <DkSelect
                  v-model="loc.match_kind"
                  :label="t('config.nginx.drawer.matchKindLabel')"
                  :options="matchKindOptions"
                />
                <DkField
                  v-model="loc.path"
                  :label="t('config.nginx.drawer.pathLabel')"
                  placeholder="/app/"
                  autocomplete="off"
                />
              </div>

              <DkSegmentedControl
                v-model="loc.backendKind"
                :label="t('config.nginx.drawer.backendKindLabel')"
                :options="backendKindOptions"
              />

              <!-- STATIC DIR -->
              <template v-if="loc.backendKind === 'static-dir'">
                <div class="nc-loc-grid">
                  <DkField
                    v-model="loc.root"
                    :label="t('config.nginx.drawer.staticRootLabel')"
                    placeholder="/var/www/html"
                  />
                  <DkField
                    v-model="loc.index"
                    :label="t('config.nginx.drawer.staticIndexLabel')"
                    placeholder="index.html"
                  />
                </div>
                <div class="nc-loc-grid">
                  <DkField
                    v-if="loc.match_kind === 'exact'"
                    v-model="loc.file"
                    :label="t('config.nginx.drawer.staticFileLabel')"
                    placeholder="downloads/test.bin"
                  />
                  <DkField
                    v-model="loc.cache_control"
                    :label="t('config.nginx.drawer.cacheControlLabel')"
                    placeholder="public, max-age=3600"
                  />
                </div>
                <div class="nc-loc-grid">
                  <DkField
                    v-model="loc.attachment_filename"
                    :label="t('config.nginx.drawer.attachmentLabel')"
                    placeholder="test.bin"
                  />
                  <DkField
                    v-model="loc.max_ranges"
                    :label="t('config.nginx.drawer.maxRangesLabel')"
                    placeholder="1"
                  />
                </div>
                <div class="nc-loc-switches">
                  <label class="nc-inline-switch">
                    <DkSwitch v-model="loc.spa_fallback" :aria-label="t('config.nginx.drawer.spaFallbackLabel')" />
                    <span>{{ t('config.nginx.drawer.spaFallbackLabel') }}</span>
                  </label>
                </div>
              </template>

              <!-- LOOPBACK PROXY -->
              <template v-else-if="loc.backendKind === 'loopback-proxy'">
                <div class="nc-loc-grid">
                  <DkField
                    v-model="loc.upstream_port"
                    :label="t('config.nginx.drawer.upstreamPortLabel')"
                    placeholder="8080"
                  />
                  <DkSelect
                    v-model="loc.profile"
                    :label="t('config.nginx.drawer.proxyProfileLabel')"
                    :options="proxyProfileOptions"
                  />
                </div>
                <div class="nc-loc-grid">
                  <DkField
                    v-model="loc.max_body_mib"
                    :label="t('config.nginx.drawer.maxBodyLabel')"
                    :placeholder="t('config.nginx.drawer.maxBodyPlaceholder')"
                  />
                  <DkField
                    v-model="loc.read_timeout_secs"
                    :label="t('config.nginx.drawer.readTimeoutLabel')"
                    placeholder="60"
                  />
                </div>
                <div class="nc-loc-switches">
                  <label class="nc-inline-switch">
                    <DkSwitch v-model="loc.websocket" :aria-label="t('config.nginx.drawer.websocketLabel')" />
                    <span>{{ t('config.nginx.drawer.websocketLabel') }}</span>
                  </label>
                  <label class="nc-inline-switch">
                    <DkSwitch v-model="loc.streaming" :aria-label="t('config.nginx.drawer.streamingLabel')" />
                    <span>{{ t('config.nginx.drawer.streamingLabel') }}</span>
                  </label>
                  <label class="nc-inline-switch">
                    <DkSwitch v-model="loc.strip_prefix" :aria-label="t('config.nginx.drawer.stripPrefixLabel')" />
                    <span>{{ t('config.nginx.drawer.stripPrefixLabel') }}</span>
                  </label>
                </div>
              </template>

              <!-- REDIRECT -->
              <template v-else-if="loc.backendKind === 'redirect'">
                <div class="nc-loc-grid">
                  <DkSelect
                    v-model="loc.redirect_status"
                    :label="t('config.nginx.drawer.redirectStatusLabel')"
                    :options="redirectStatusOptions"
                  />
                  <DkField
                    v-model="loc.target_url"
                    :label="t('config.nginx.drawer.redirectTargetLabel')"
                    placeholder="https://example.com/"
                  />
                </div>
              </template>

              <!-- STATUS -->
              <template v-else>
                <div class="nc-loc-grid">
                  <DkSelect
                    v-model="loc.status_code"
                    :label="t('config.nginx.drawer.statusCodeLabel')"
                    :options="statusCodeOptions"
                  />
                  <DkSelect
                    v-model="loc.status_content_type"
                    :label="t('config.nginx.drawer.contentTypeLabel')"
                    :options="contentTypeOptions"
                  />
                </div>
                <DkField
                  v-model="loc.status_body"
                  :label="t('config.nginx.drawer.statusBodyLabel')"
                  :placeholder="t('config.nginx.drawer.statusBodyPlaceholder')"
                />
              </template>

              <!-- ADVANCED LOCATION CONTROLS -->
              <div class="nc-loc-advanced">
                <div class="nc-loc-advanced__head">
                  <div class="nc-loc-advanced__title">
                    <DkIconButton
                      :icon="advancedOpenByLoc[loc.id] ? 'chevron-up' : 'chevron-down'"
                      size="sm"
                      :label="t('config.nginx.drawer.advancedSection')"
                      @click="toggleAdvancedControls(loc.id)"
                    />
                    <DkText as="span" variant="label">{{ t('config.nginx.drawer.advancedSection') }}</DkText>
                    <DkBadge v-if="countAdvancedOverrides(loc) > 0" tone="info" size="sm">
                      {{ countAdvancedOverrides(loc) }}
                    </DkBadge>
                  </div>
                  <DkButton
                    variant="text"
                    size="sm"
                    @click="toggleAdvancedControls(loc.id)"
                  >
                    {{ advancedOpenByLoc[loc.id] ? t('config.nginx.drawer.advancedHide') : t('config.nginx.drawer.advancedShow') }}
                  </DkButton>
                </div>

                <div v-if="advancedOpenByLoc[loc.id]" class="nc-loc-advanced__body">
                  <div class="nc-loc-grid">
                    <DkSelect
                      v-if="loc.backendKind === 'loopback-proxy'"
                      v-model="loc.protocol"
                      :label="t('config.nginx.drawer.upstreamProtocolLabel')"
                      :options="proxyProtocolOptions"
                    />
                    <DkSelect
                      v-model="loc.gzip_override"
                      :label="t('config.nginx.drawer.gzipOverrideLabel')"
                      :options="gzipOverrideOptions"
                    />
                  </div>

                  <div class="nc-loc-grid">
                    <DkField
                      v-model="loc.ip_allow"
                      type="textarea"
                      :rows="2"
                      :label="t('config.nginx.drawer.ipAllowLabel')"
                      :placeholder="t('config.nginx.drawer.ipListPlaceholder')"
                      :supporting-text="t('config.nginx.drawer.ipListHint')"
                    />
                    <DkField
                      v-model="loc.ip_deny"
                      type="textarea"
                      :rows="2"
                      :label="t('config.nginx.drawer.ipDenyLabel')"
                      :placeholder="t('config.nginx.drawer.ipListPlaceholder')"
                      :supporting-text="t('config.nginx.drawer.ipListHint')"
                    />
                  </div>

                  <div class="nc-headers-block">
                    <div class="nc-headers-block__head">
                      <DkText as="span" variant="label">{{ t('config.nginx.drawer.customHeadersLabel') }}</DkText>
                      <DkButton variant="tonal" size="sm" icon="plus" @click="addCustomHeader(loc)">
                        {{ t('config.nginx.drawer.addHeaderAction') }}
                      </DkButton>
                    </div>
                    <DkText v-if="loc.custom_headers.length === 0" as="p" variant="caption" tone="muted" class="nc-headers-empty">
                      {{ t('config.nginx.drawer.customHeadersEmpty') }}
                    </DkText>
                    <div v-else class="nc-headers-list">
                      <div
                        v-for="hdr in loc.custom_headers"
                        :key="hdr.id"
                        class="nc-header-row"
                      >
                        <DkField
                          v-model="hdr.name"
                          :label="t('config.nginx.drawer.headerNameLabel')"
                          :placeholder="t('config.nginx.drawer.headerNamePlaceholder')"
                          autocomplete="off"
                        />
                        <DkField
                          v-model="hdr.value"
                          :label="t('config.nginx.drawer.headerValueLabel')"
                          :placeholder="t('config.nginx.drawer.headerValuePlaceholder')"
                          autocomplete="off"
                        />
                        <DkIconButton
                          icon="trash-2"
                          size="sm"
                          class="nc-header-row__remove"
                          :label="t('config.nginx.drawer.removeHeaderAction')"
                          @click="removeCustomHeader(loc, hdr.id)"
                        />
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </DkSettingGroup>

      <DkBanner
        v-if="dryRunResult"
        :tone="dryRunResult.route_map.conflicts.some(c => c.severity === 'error') ? 'danger' : 'info'"
        :title="t('config.nginx.drawer.dryRunTitle', { count: dryRunResult.changes.length })"
        :description="dryRunResult.impact_actions.join(' · ') || t('config.nginx.drawer.dryRunNoImpact')"
      />

      <DkBanner
        v-if="draftTestResult"
        :tone="draftTestResult.ok ? (draftTestResult.skipped ? 'info' : 'success') : 'danger'"
        :title="
          draftTestResult.ok
            ? (draftTestResult.skipped ? t('config.nginx.preview.testSkippedTitle') : t('config.nginx.preview.testPassTitle'))
            : t('config.nginx.preview.testFailTitle')
        "
        :description="t('config.nginx.preview.testMeta', { summary: draftTestResult.summary, code: draftTestResult.exit_code, ms: draftTestResult.duration_ms })"
      />

      <DkCodeBlock
        v-if="draftTestResult && (draftTestResult.stderr || draftTestResult.stdout)"
        :code="[draftTestResult.stderr, draftTestResult.stdout].filter(Boolean).join('\n')"
        max-height="160px"
      />
    </div>

    <template #footer>
      <div class="nc-drawer-footer">
        <DkButton variant="text" :disabled="busy || dryRunning || testingDraft" @click="emit('update:open', false)">
          {{ t('config.common.cancel') }}
        </DkButton>
        <div class="nc-drawer-footer__right">
          <DkButton
            v-if="onTestDraft"
            variant="tonal"
            icon="check-circle"
            :loading="testingDraft"
            :disabled="busy || dryRunning"
            @click="handleTestDraft"
          >
            {{ t('config.nginx.drawer.testDraftAction') }}
          </DkButton>
          <DkButton variant="tonal" icon="search" :loading="dryRunning" :disabled="busy || testingDraft" @click="handleDryRun">
            {{ t('config.nginx.drawer.dryRunAction') }}
          </DkButton>
          <DkButton variant="filled" icon="check" :loading="busy" :disabled="dryRunning || testingDraft" @click="handleSave">
            {{ t('config.nginx.drawer.saveAction') }}
          </DkButton>
        </div>
      </div>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-edge-drawer {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nc-empty-locs {
  padding: 16px;
  text-align: center;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-inset);
}

.nc-loc-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.nc-loc-card {
  border: 1px solid var(--md-sys-color-outline-variant);
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  overflow: hidden;
}

.nc-loc-card--expanded {
  border-color: var(--md-sys-color-primary);
}

.nc-loc-card__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
}

.nc-loc-card__info {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 8px;
}

.nc-loc-card__summary {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.nc-loc-card__controls {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.nc-loc-card__body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface);
}

.nc-loc-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}

.nc-loc-switches {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  padding-top: 4px;
}

.nc-inline-switch {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface);
}

.nc-loc-advanced {
  border: 1px solid var(--md-sys-color-outline-variant);
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  overflow: hidden;
}

.nc-loc-advanced__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
}

.nc-loc-advanced__title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.nc-loc-advanced__body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface);
}

.nc-headers-block {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-headers-block__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.nc-headers-empty {
  margin: 0;
}

.nc-headers-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-header-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) auto;
  align-items: end;
  gap: 8px;
}

.nc-header-row__remove {
  margin-bottom: 4px;
}

.nc-drawer-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
}

.nc-drawer-footer__right {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
</style>
