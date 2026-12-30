<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { HighSecSessionBanner } from '~/platform/auth'
import { reportApiErrorToast, useJobTracker, useRouteQueryState } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkField,
  DkMasterDetailLayout,
  DkMeter,
  DkSegmentedControl,
  DkSettingGroup,
  DkSettingRow,
  DkStickyActionBar,
  DkSwitch,
  DkTabs,
  DkText,
  DkVerticalTabs,
  DkWorkPage,
  useToast,
  type DkSegmentOption,
  type DkTableColumn,
  type DkVerticalTabItem,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { onBeforeRouteLeave } from 'vue-router'
import {
  applyNodeConfig,
  checkNodeConfig,
  fetchConfigRevisions,
  fetchNodeConfig,
  previewNodeConfig,
  rollbackConfigRevision,
  type ConfigPreviewResponse,
  type ConfigResponse,
  type ConfigRevisionItem,
} from '../../api/configApi.ts'

type SectionId =
  | 'node'
  | 'ports'
  | 'transport'
  | 'tls'
  | 'clients'
  | 'vless'
  | 'warp'
  | 'cn_warp'
  | 'website'
  | 'web_services'
  | 'distribution'
  | 'auth_portal'
  | 'policy'

const ALL_SECTIONS: ReadonlyArray<{ id: SectionId; category: string; icon: string; fields: string[] }> = [
  { id: 'node', category: 'core', icon: 'globe', fields: ['node.domain', 'node.reality_domain', 'node.aliases', 'node.ipv4', 'node.ipv6', 'shared_console'] },
  { id: 'ports', category: 'network', icon: 'sliders', fields: ['ports.http', 'ports.https', 'ports.reality'] },
  { id: 'transport', category: 'network', icon: 'radio', fields: ['transport.xhttp.path', 'transport.xhttp.mode', 'transport.xhttp.socket', 'transport.ws.path', 'transport.ws.socket', 'transport.reality.path', 'transport.reality.mode'] },
  { id: 'tls', category: 'network', icon: 'lock', fields: ['tls.http2', 'tls.http3', 'tls.alt_svc_max_age', 'tls.domain_cert_dir', 'tls.ip_cert_dir'] },
  { id: 'clients', category: 'clients', icon: 'git-branch', fields: ['clients.xhttp_weight', 'clients.ws_weight', 'clients.reality_weight', 'clients.fingerprint_weights'] },
  { id: 'vless', category: 'clients', icon: 'shield-check', fields: ['vless.encryption'] },
  { id: 'distribution', category: 'clients', icon: 'download', fields: ['distribution.enabled'] },
  { id: 'auth_portal', category: 'clients', icon: 'key', fields: ['auth_portal.root_domain', 'auth_portal.prefix'] },
  { id: 'warp', category: 'addons', icon: 'shield', fields: ['warp.enabled', 'warp.config_file', 'warp.take_over_default_route'] },
  { id: 'cn_warp', category: 'addons', icon: 'network', fields: ['cn_warp.enabled', 'cn_warp.interface', 'cn_warp.config_file', 'cn_warp.routing_table', 'cn_warp.rule_priority', 'cn_warp.socket_mark', 'cn_warp.geodata_dir'] },
  { id: 'website', category: 'addons', icon: 'layout-grid', fields: ['website.root', 'website.reserved_paths'] },
  { id: 'web_services', category: 'addons', icon: 'layers', fields: ['web_services.enabled', 'web_services.librespeed_port', 'web_services.openlist_port', 'web_services.download_size_mib', 'web_services.openlist_data_dir', 'web_services.openlist_files_dir'] },
  { id: 'policy', category: 'addons', icon: 'lock', fields: ['policy.protect_default_route', 'policy.require_tls13', 'policy.require_http2', 'policy.require_http3'] },
]

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const query = useQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchNodeConfig,
})

const revisionsQ = useQuery({
  queryKey: ['nodectl', 'config-revisions'],
  queryFn: fetchConfigRevisions,
})

const activeSection = useRouteQueryState<SectionId>('section', 'node', {
  allowed: ALL_SECTIONS.map(s => s.id),
})
const activeView = useRouteQueryState<'editor' | 'diff' | 'revisions'>('view', 'editor', {
  allowed: ['editor', 'diff', 'revisions'],
})

const searchQuery = ref('')
const categoryFilter = ref<'all' | 'core' | 'network' | 'clients' | 'addons'>('all')
const editorMode = ref<'form' | 'raw'>('form')
const rawJsonText = ref('{}')
const draft = ref<ConfigResponse['config'] | null>(null)
const baseline = ref<ConfigResponse['config'] | null>(null)
const staleOnDisk = ref(false)
const previewResult = ref<ConfigPreviewResponse | null>(null)
const busy = ref(false)
const applyDialogOpen = ref(false)
const rollbackTarget = ref<ConfigRevisionItem | null>(null)

function deepClone<T>(val: T): T {
  return JSON.parse(JSON.stringify(val)) as T
}

function getByPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj
  for (const part of path.split('.')) {
    if (!cur || typeof cur !== 'object') return undefined
    cur = (cur as Record<string, unknown>)[part]
  }
  return cur
}

function setByPath(obj: unknown, path: string, value: unknown): void {
  const parts = path.split('.')
  let cur = obj as Record<string, unknown>
  for (let i = 0; i < parts.length - 1; i += 1) {
    const k = parts[i]!
    if (!cur[k] || typeof cur[k] !== 'object') cur[k] = {}
    cur = cur[k] as Record<string, unknown>
  }
  cur[parts[parts.length - 1]!] = value
}

const localDiffs = computed(() => {
  if (!draft.value || !baseline.value) return []
  const rows: Array<{ field: string; before: string; after: string; protected: boolean }> = []
  const safeSet = new Set(query.data.value?.policy.safe_editable_fields ?? [])
  for (const sec of ALL_SECTIONS) {
    for (const field of sec.fields) {
      const a = JSON.stringify(getByPath(baseline.value, field) ?? null)
      const b = JSON.stringify(getByPath(draft.value, field) ?? null)
      if (a !== b) {
        rows.push({
          field,
          before: a,
          after: b,
          protected: !safeSet.has(field),
        })
      }
    }
  }
  return rows
})

const isDirty = computed(() => {
  if (!draft.value || !baseline.value) return false
  return JSON.stringify(draft.value) !== JSON.stringify(baseline.value)
})

const loadedRevision = ref<string | null>(null)

watch(
  () => query.data.value,
  (val) => {
    if (!val) return
    if (draft.value && isDirty.value) {
      if (loadedRevision.value && val.revision !== loadedRevision.value) {
        staleOnDisk.value = true
      }
      return
    }
    draft.value = deepClone(val.config)
    baseline.value = deepClone(val.config)
    loadedRevision.value = val.revision
    rawJsonText.value = JSON.stringify(val.config, null, 2)
    staleOnDisk.value = false
    previewResult.value = null
  },
  { immediate: true },
)

watch(editorMode, (mode) => {
  if (mode === 'raw' && draft.value) {
    rawJsonText.value = JSON.stringify(draft.value, null, 2)
  }
})

onBeforeRouteLeave(() => {
  if (!isDirty.value) return true
  return window.confirm(t('config.node.leaveConfirm'))
})

const categoryOptions = computed<DkSegmentOption[]>(() => [
  { value: 'all', label: t('config.node.catAll') },
  { value: 'core', label: t('config.node.catCore') },
  { value: 'network', label: t('config.node.catNetwork') },
  { value: 'clients', label: t('config.node.catClients') },
  { value: 'addons', label: t('config.node.catAddons') },
])

const modeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'form', label: t('config.node.modeForm') },
  { value: 'raw', label: t('config.node.modeRaw') },
])

const viewTabs = computed(() => [
  { id: 'editor', label: t('config.node.viewEditor'), icon: 'sliders' },
  { id: 'diff', label: t('config.node.viewDiff'), icon: 'git-branch', badge: localDiffs.value.length || undefined },
  { id: 'revisions', label: t('config.node.viewRevisions'), icon: 'archive', badge: revisionsQ.data.value?.revisions.length || undefined },
])

function sectionDirtyCount(secId: SectionId): number {
  const sec = ALL_SECTIONS.find(s => s.id === secId)
  if (!sec || !draft.value || !baseline.value) return 0
  return sec.fields.filter(f => JSON.stringify(getByPath(draft.value, f)) !== JSON.stringify(getByPath(baseline.value, f))).length
}

const navItems = computed<DkVerticalTabItem[]>(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return ALL_SECTIONS
    .filter((sec) => {
      if (categoryFilter.value !== 'all' && sec.category !== categoryFilter.value) return false
      if (!q) return true
      const label = t(`config.node.sec.${sec.id}`).toLowerCase()
      return sec.id.includes(q) || label.includes(q) || sec.fields.some(f => f.toLowerCase().includes(q))
    })
    .map((sec) => {
      const dirtyCount = sectionDirtyCount(sec.id)
      return {
        id: sec.id,
        label: t(`config.node.sec.${sec.id}`),
        icon: sec.icon,
        badge: dirtyCount > 0 ? String(dirtyCount) : undefined,
      }
    })
})

function isFieldProtected(path: string): boolean {
  const safeSet = new Set(query.data.value?.policy.safe_editable_fields ?? [])
  return !safeSet.has(path)
}

function isFieldDirty(path: string): boolean {
  if (!draft.value || !baseline.value) return false
  return JSON.stringify(getByPath(draft.value, path)) !== JSON.stringify(getByPath(baseline.value, path))
}

function resetField(path: string) {
  if (!draft.value || !baseline.value) return
  setByPath(draft.value, path, deepClone(getByPath(baseline.value, path)))
  previewResult.value = null
}

function resetDraft() {
  if (!query.data.value) return
  draft.value = deepClone(query.data.value.config)
  baseline.value = deepClone(query.data.value.config)
  loadedRevision.value = query.data.value.revision
  rawJsonText.value = JSON.stringify(query.data.value.config, null, 2)
  staleOnDisk.value = false
  previewResult.value = null
}

function applyRawJsonToDraft() {
  try {
    const parsed = JSON.parse(rawJsonText.value) as ConfigResponse['config']
    draft.value = parsed
    previewResult.value = null
    editorMode.value = 'form'
  } catch {
    toast.warning(t('config.node.rawJsonInvalid'))
  }
}

const weightTotal = computed(() => {
  if (!draft.value) return 100
  return (
    Number(draft.value.clients.xhttp_weight || 0)
    + Number(draft.value.clients.ws_weight || 0)
    + Number(draft.value.clients.reality_weight || 0)
  )
})

const aliasesText = computed({
  get: () => (draft.value?.node.aliases ?? []).join(', '),
  set: (v: string) => {
    if (!draft.value) return
    draft.value.node.aliases = v.split(',').map(s => s.trim()).filter(Boolean)
  },
})

const reservedPathsText = computed({
  get: () => (draft.value?.website.reserved_paths ?? []).join(', '),
  set: (v: string) => {
    if (!draft.value) return
    draft.value.website.reserved_paths = v.split(',').map(s => s.trim()).filter(Boolean)
  },
})

const fingerprintText = computed({
  get: () => Object.entries(draft.value?.clients.fingerprint_weights ?? {}).map(([k, w]) => `${k}=${w}`).join(', '),
  set: (v: string) => {
    if (!draft.value) return
    const next: Record<string, number> = {}
    for (const part of v.split(',')) {
      const [k, rawW] = part.split('=').map(s => s.trim())
      const num = Number(rawW)
      if (k && Number.isFinite(num) && num > 0) next[k] = Math.round(num)
    }
    draft.value.clients.fingerprint_weights = next
  },
})

function toggleOptionalBlock(block: 'vless' | 'cn_warp' | 'web_services' | 'distribution' | 'auth_portal', enable: boolean) {
  if (!draft.value) return
  if (block === 'cn_warp') {
    const existing = draft.value.cn_warp ?? (baseline.value?.cn_warp ? deepClone(baseline.value.cn_warp) : null)
    if (existing) {
      draft.value.cn_warp = { ...existing, enabled: enable }
    } else if (enable) {
      draft.value.cn_warp = {
        enabled: true,
        interface: 'warp-cn',
        config_file: '/etc/usque-cn/config.json',
        routing_table: 5271,
        rule_priority: 15271,
        socket_mark: 5271,
        geodata_dir: '/var/lib/nodectl-geodata/202612290344',
      }
    } else {
      draft.value.cn_warp = null
    }
    return
  }
  if (block === 'web_services') {
    const existing = draft.value.web_services ?? (baseline.value?.web_services ? deepClone(baseline.value.web_services) : null)
    if (existing) {
      draft.value.web_services = { ...existing, enabled: enable }
    } else if (enable) {
      draft.value.web_services = {
        enabled: true,
        librespeed_port: 8989,
        openlist_port: 5244,
        openlist_data_dir: '/var/lib/nodectl-openlist',
        openlist_files_dir: '/var/lib/nodectl-openlist-files',
        download_size_mib: 256,
      }
    } else {
      draft.value.web_services = null
    }
    return
  }
  if (!enable) {
    draft.value[block] = null
    return
  }
  if (block === 'vless') draft.value.vless = { encryption: true }
  else if (block === 'distribution') draft.value.distribution = { enabled: true }
  else if (block === 'auth_portal') draft.value.auth_portal = { root_domain: draft.value.node.domain, prefix: 'auth' }
}

function ensurePolicyBlock() {
  if (!draft.value || !query.data.value) return
  if (!draft.value.policy) {
    draft.value.policy = deepClone(query.data.value.policy)
  }
}

async function onPreview() {
  if (!draft.value) return
  if (weightTotal.value !== 100) {
    toast.warning(t('config.node.weightTotalWarning', { total: weightTotal.value }))
    return
  }
  busy.value = true
  try {
    previewResult.value = await previewNodeConfig({ config: draft.value })
    activeView.value = 'diff'
    toast.success(t('config.node.previewReady'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onPreflightCheck() {
  if (!previewResult.value) return
  busy.value = true
  try {
    const task = await checkNodeConfig({ plan: previewResult.value.plan })
    void jobTracker.pollJob(task.job)
    toast.success(t('config.node.checkSubmitted'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmApply() {
  if (!previewResult.value) return
  const appliedSnapshot = draft.value ? deepClone(draft.value) : null
  busy.value = true
  try {
    const task = await applyNodeConfig({
      plan: previewResult.value.plan,
      confirm: previewResult.value.plan,
    })
    applyDialogOpen.value = false
    toast.success(t('config.node.applySubmitted'))
    previewResult.value = null
    void jobTracker.pollJob(task.job, 1200, 300).then(async (status) => {
      if (status.ok === false) {
        const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
        toast.error(
          t('config.node.applyFailedTitle'),
          failedStep || status.message || status.error || undefined,
        )
      } else if (status.ok === true && appliedSnapshot) {
        baseline.value = appliedSnapshot
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'config-revisions'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
      ])
    }).catch((err: unknown) => {
      reportApiErrorToast(err)
    })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmRollback() {
  if (!rollbackTarget.value) return
  const target = rollbackTarget.value.id
  busy.value = true
  try {
    const task = await rollbackConfigRevision({ release: target, confirm: target })
    rollbackTarget.value = null
    void jobTracker.pollJob(task.job)
    toast.success(t('config.node.rollbackSubmitted'))
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'config-revisions'] }),
    ])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

const diffColumns = computed<DkTableColumn<{ field: string; before: string; after: string; protected: boolean }>[]>(() => [
  { key: 'field', label: t('config.node.diffColField'), minWidth: '200px' },
  { key: 'before', label: t('config.node.diffColBefore'), minWidth: '150px' },
  { key: 'after', label: t('config.node.diffColAfter'), minWidth: '150px' },
  { key: 'protected', label: t('config.node.diffColLevel'), width: '120px' },
])

const revisionColumns = computed<DkTableColumn<ConfigRevisionItem>[]>(() => [
  { key: 'id', label: t('config.node.revColId'), minWidth: '260px' },
  { key: 'status', label: t('config.node.revColStatus'), width: '150px' },
  { key: 'actions', label: t('config.node.revColAction'), width: '140px', align: 'right' },
])
</script>

<template>
  <DkWorkPage wide :title="t('config.node.title')" :description="t('config.node.description')">
    <template #actions>
      <DkBadge v-if="query.data.value" tone="info" size="sm">
        {{ t('config.node.presetBadge', { preset: query.data.value.preset }) }}
      </DkBadge>
      <DkSegmentedControl
        v-if="activeView === 'editor'"
        v-model="editorMode"
        name="config-editor-mode"
        hide-label
        :label="t('config.node.modeForm')"
        :options="modeOptions"
      />
      <DkButton variant="tonal" size="sm" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('config.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <div v-if="draft" class="nc-config-workbench">
        <HighSecSessionBanner />

        <DkBanner
          v-if="staleOnDisk"
          tone="warning"
          :title="t('config.node.revision')"
          :description="t('config.node.staleRevisionBanner')"
        />

        <DkTabs v-model="activeView" :items="viewTabs" :label="t('config.node.title')" />

        <!-- VIEW 1: EDITOR (Master-Detail 13 sections OR Editable Raw JSON) -->
        <template v-if="activeView === 'editor'">
          <DkSettingGroup
            v-if="editorMode === 'raw'"
            icon="code"
            :title="t('config.node.rawJsonLabel')"
          >
            <DkField v-model="rawJsonText" type="textarea" :rows="22" class="nc-raw-textarea" />
            <div class="nc-inline-actions">
              <DkButton variant="filled" size="sm" @click="applyRawJsonToDraft">
                {{ t('config.node.rawJsonApply') }}
              </DkButton>
            </div>
          </DkSettingGroup>

          <DkMasterDetailLayout
            v-else
            master-width="276px"
            :master-aria-label="t('config.node.masterTitle')"
            :master-title="t('config.node.masterTitle')"
            :master-group-label="t('config.node.masterGroup')"
            master-group-icon="sliders"
          >
            <template #master-header>
              <div class="nc-master-controls">
                <DkField
                  v-model="searchQuery"
                  data-dk-search
                  type="search"
                  :placeholder="t('config.node.searchPlaceholder')"
                />
                <DkSegmentedControl
                  v-model="categoryFilter"
                  name="config-category-filter"
                  hide-label
                  :label="t('config.node.catAll')"
                  :options="categoryOptions"
                />
              </div>
            </template>

            <template #master>
              <DkVerticalTabs
                :model-value="activeSection"
                :items="navItems"
                :label="t('config.node.masterGroup')"
                @update:model-value="(val: string) => { activeSection = val as SectionId }"
              />
            </template>

            <template #detail>
              <!-- 1. node -->
              <DkSettingGroup v-if="activeSection === 'node'" icon="globe" :title="t('config.node.sec.node')">
                <DkSettingRow :title="t('config.node.domainLabel')" :description="t('config.node.domainDesc')">
                  <div class="nc-field-ctrl">
                    <DkField v-model="draft.node.domain" />
                    <DkButton v-if="isFieldDirty('node.domain')" variant="text" size="sm" @click="resetField('node.domain')">{{ t('config.common.resetField') }}</DkButton>
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.realityDomainLabel')" :description="t('config.node.realityDomainDesc')">
                  <div class="nc-field-ctrl">
                    <DkField v-model="draft.node.reality_domain" />
                    <DkButton v-if="isFieldDirty('node.reality_domain')" variant="text" size="sm" @click="resetField('node.reality_domain')">{{ t('config.common.resetField') }}</DkButton>
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.aliases')">
                  <DkField v-model="aliasesText" placeholder="alt1.example.com, alt2.example.com" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.ipv4Label')" :description="t('config.node.ipv4Desc')">
                  <DkField v-model="draft.node.ipv4" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.ipv6Label')" :description="t('config.node.ipv6Desc')">
                  <DkField v-model="draft.node.ipv6" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.sharedConsoleLabel')" :description="t('config.node.sharedConsoleDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge v-if="isFieldProtected('shared_console')" tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
                    <DkSwitch :model-value="Boolean(draft.shared_console)" :aria-label="t('config.node.sharedConsoleLabel')" @update:model-value="v => { if (draft) draft.shared_console = v }" />
                  </div>
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 2. ports -->
              <DkSettingGroup v-else-if="activeSection === 'ports'" icon="sliders" :title="t('config.node.sec.ports')">
                <DkSettingRow :title="t('config.node.httpPortLabel')" :description="t('config.node.httpPortDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
                    <DkField :model-value="String(draft.ports.http)" type="number" @update:model-value="v => { if (draft) draft.ports.http = Number(v) || 80 }" />
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.httpsPortLabel')" :description="t('config.node.httpsPortDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
                    <DkField :model-value="String(draft.ports.https)" type="number" @update:model-value="v => { if (draft) draft.ports.https = Number(v) || 443 }" />
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.realityPortLabel')" :description="t('config.node.realityPortDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="warning" size="sm">{{ t('config.node.protectedBadge') }}</DkBadge>
                    <DkField :model-value="String(draft.ports.reality)" type="number" @update:model-value="v => { if (draft) draft.ports.reality = Number(v) || 8443 }" />
                  </div>
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 3. transport -->
              <DkSettingGroup v-else-if="activeSection === 'transport'" icon="radio" :title="t('config.node.sec.transport')">
                <DkSettingRow :title="t('config.node.field.xhttpPath')"><DkField v-model="draft.transport.xhttp.path" /></DkSettingRow>
                <DkSettingRow :title="t('config.node.field.xhttpMode')"><DkField v-model="draft.transport.xhttp.mode" /></DkSettingRow>
                <DkSettingRow :title="t('config.node.field.xhttpSocket')" :description="t('config.node.immutableBoundaryDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
                    <DkField :model-value="draft.transport.xhttp.socket" readonly disabled />
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.wsPath')"><DkField v-model="draft.transport.ws.path" /></DkSettingRow>
                <DkSettingRow :title="t('config.node.field.wsSocket')" :description="t('config.node.immutableBoundaryDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
                    <DkField :model-value="draft.transport.ws.socket" readonly disabled />
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.realityPath')"><DkField v-model="draft.transport.reality.path" /></DkSettingRow>
                <DkSettingRow :title="t('config.node.field.realityMode')"><DkField v-model="draft.transport.reality.mode" /></DkSettingRow>
              </DkSettingGroup>

              <!-- 4. tls -->
              <DkSettingGroup v-else-if="activeSection === 'tls'" icon="lock" :title="t('config.node.sec.tls')">
                <DkSettingRow :title="t('config.node.http2Label')" :description="t('config.node.http2Desc')">
                  <DkSwitch v-model="draft.tls.http2" :aria-label="t('config.node.http2Label')" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.http3Label')" :description="t('config.node.http3Desc')">
                  <DkSwitch v-model="draft.tls.http3" :aria-label="t('config.node.http3Label')" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.altSvcMaxAge')">
                  <DkField :model-value="String(draft.tls.alt_svc_max_age)" type="number" @update:model-value="v => { if (draft) draft.tls.alt_svc_max_age = Number(v) || 86400 }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.certDirLabel')" :description="t('config.node.immutableBoundaryDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
                    <DkField :model-value="draft.tls.domain_cert_dir" readonly disabled />
                  </div>
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.ipCertDir')" :description="t('config.node.immutableBoundaryDesc')">
                  <div class="nc-field-ctrl">
                    <DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge>
                    <DkField :model-value="draft.tls.ip_cert_dir" readonly disabled />
                  </div>
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 5. clients -->
              <DkSettingGroup v-else-if="activeSection === 'clients'" icon="git-branch" :title="t('config.node.sec.clients')">
                <DkMeter :label="t('config.node.xhttpWeightDesc', { total: weightTotal })" :value="Math.min(100, weightTotal)" :max="100" />
                <DkSettingRow :title="t('config.node.xhttpWeightLabel')">
                  <DkField :model-value="String(draft.clients.xhttp_weight)" type="number" @update:model-value="v => { if (draft) draft.clients.xhttp_weight = Number(v) || 0 }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.wsWeightLabel')">
                  <DkField :model-value="String(draft.clients.ws_weight)" type="number" @update:model-value="v => { if (draft) draft.clients.ws_weight = Number(v) || 0 }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.realityWeightLabel')">
                  <DkField :model-value="String(draft.clients.reality_weight)" type="number" @update:model-value="v => { if (draft) draft.clients.reality_weight = Number(v) || 0 }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.fingerprints')">
                  <DkField v-model="fingerprintText" placeholder="chrome=5, firefox=3, ios=2, qq=1" />
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 6. vless -->
              <DkSettingGroup v-else-if="activeSection === 'vless'" icon="shield-check" :title="t('config.node.sec.vless')">
                <DkSettingRow :title="t('config.node.field.vlessEncryption')">
                  <DkSwitch :model-value="Boolean(draft.vless?.encryption)" :aria-label="t('config.node.field.vlessEncryption')" @update:model-value="v => toggleOptionalBlock('vless', v)" />
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 7. distribution -->
              <DkSettingGroup v-else-if="activeSection === 'distribution'" icon="download" :title="t('config.node.sec.distribution')">
                <DkSettingRow :title="t('config.node.field.distributionEnabled')">
                  <DkSwitch :model-value="Boolean(draft.distribution?.enabled)" :aria-label="t('config.node.field.distributionEnabled')" @update:model-value="v => toggleOptionalBlock('distribution', v)" />
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 8. auth_portal -->
              <DkSettingGroup v-else-if="activeSection === 'auth_portal'" icon="key" :title="t('config.node.sec.auth_portal')">
                <DkSettingRow :title="t('config.node.enableModule')">
                  <DkSwitch :model-value="Boolean(draft.auth_portal)" :aria-label="t('config.node.enableModule')" @update:model-value="v => toggleOptionalBlock('auth_portal', v)" />
                </DkSettingRow>
                <template v-if="draft.auth_portal">
                  <DkSettingRow :title="t('config.node.field.authPortalRoot')"><DkField v-model="draft.auth_portal.root_domain" /></DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.authPortalPrefix')"><DkField v-model="draft.auth_portal.prefix" /></DkSettingRow>
                </template>
              </DkSettingGroup>

              <!-- 9. warp -->
              <DkSettingGroup v-else-if="activeSection === 'warp'" icon="shield" :title="t('config.node.sec.warp')">
                <DkSettingRow :title="t('config.node.warpEnabledLabel')" :description="t('config.node.warpEnabledDesc')">
                  <DkSwitch v-model="draft.warp.enabled" :aria-label="t('config.node.warpEnabledLabel')" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.warpConfigFile')" :description="t('config.node.immutableBoundaryDesc')">
                  <template #badges><DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge></template>
                  <DkField :model-value="draft.warp.config_file" readonly />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.warpTakeOver')">
                  <DkSwitch v-model="draft.warp.take_over_default_route" :aria-label="t('config.node.field.warpTakeOver')" />
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 10. cn_warp -->
              <DkSettingGroup v-else-if="activeSection === 'cn_warp'" icon="network" :title="t('config.node.sec.cn_warp')">
                <DkSettingRow :title="t('config.node.field.cnWarpEnabled')">
                  <DkSwitch :model-value="Boolean(draft.cn_warp?.enabled)" :aria-label="t('config.node.field.cnWarpEnabled')" @update:model-value="v => toggleOptionalBlock('cn_warp', v)" />
                </DkSettingRow>
                <template v-if="draft.cn_warp?.enabled">
                  <DkSettingRow :title="t('config.node.field.cnWarpIface')"><DkField v-model="draft.cn_warp.interface" /></DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.cnWarpTable')"><DkField :model-value="String(draft.cn_warp.routing_table)" type="number" @update:model-value="v => { const n = Number(v); if (draft?.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.routing_table = n }" /></DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.cnWarpPriority')"><DkField :model-value="String(draft.cn_warp.rule_priority)" type="number" @update:model-value="v => { const n = Number(v); if (draft?.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.rule_priority = n }" /></DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.cnWarpMark')"><DkField :model-value="String(draft.cn_warp.socket_mark)" type="number" @update:model-value="v => { const n = Number(v); if (draft?.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.socket_mark = n }" /></DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.cnWarpGeodata')" :description="t('config.node.immutableBoundaryDesc')">
                    <template #badges><DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge></template>
                    <DkField :model-value="draft.cn_warp.geodata_dir" readonly />
                  </DkSettingRow>
                </template>
              </DkSettingGroup>

              <!-- 11. website -->
              <DkSettingGroup v-else-if="activeSection === 'website'" icon="layout-grid" :title="t('config.node.sec.website')">
                <DkSettingRow :title="t('config.node.websiteRootLabel')" :description="t('config.node.immutableBoundaryDesc')">
                  <template #badges><DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge></template>
                  <DkField :model-value="draft.website.root" readonly />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.reservedPaths')" :description="t('config.node.immutableBoundaryDesc')">
                  <template #badges><DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge></template>
                  <DkField :model-value="reservedPathsText" readonly />
                </DkSettingRow>
              </DkSettingGroup>

              <!-- 12. web_services -->
              <DkSettingGroup v-else-if="activeSection === 'web_services'" icon="layers" :title="t('config.node.sec.web_services')">
                <DkBanner
                  tone="info"
                  :title="t('config.node.webServicesCamouflageTitle')"
                  :description="t('config.node.webServicesCamouflageDesc', { domain: draft.node.domain, realityDomain: draft.node.reality_domain })"
                />
                <DkSettingRow :title="t('config.node.field.webServicesEnabled')" :description="t('config.node.field.webServicesEnabledDesc')">
                  <DkSwitch :model-value="Boolean(draft.web_services?.enabled)" :aria-label="t('config.node.field.webServicesEnabled')" @update:model-value="v => toggleOptionalBlock('web_services', v)" />
                </DkSettingRow>
                <template v-if="draft.web_services?.enabled">
                  <DkSettingRow :title="t('config.node.field.librespeedPort')" :description="t('config.node.field.librespeedPortDesc')">
                    <DkField :model-value="String(draft.web_services.librespeed_port)" type="number" @update:model-value="v => { const n = Number(v); if (draft?.web_services && v !== '' && Number.isFinite(n)) draft.web_services.librespeed_port = n }" />
                  </DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.openlistPort')" :description="t('config.node.field.openlistPortDesc')">
                    <DkField :model-value="String(draft.web_services.openlist_port)" type="number" @update:model-value="v => { const n = Number(v); if (draft?.web_services && v !== '' && Number.isFinite(n)) draft.web_services.openlist_port = n }" />
                  </DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.downloadSize')" :description="t('config.node.field.downloadSizeDesc')">
                    <DkField :model-value="String(draft.web_services.download_size_mib)" type="number" @update:model-value="v => { const n = Number(v); if (draft?.web_services && v !== '' && Number.isFinite(n)) draft.web_services.download_size_mib = n }" />
                  </DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.openlistDataDir')" :description="t('config.node.immutableBoundaryDesc')">
                    <template #badges><DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge></template>
                    <DkField :model-value="draft.web_services.openlist_data_dir" readonly />
                  </DkSettingRow>
                  <DkSettingRow :title="t('config.node.field.openlistFilesDir')" :description="t('config.node.immutableBoundaryDesc')">
                    <template #badges><DkBadge tone="neutral" size="sm">{{ t('config.node.immutableBadge') }}</DkBadge></template>
                    <DkField :model-value="draft.web_services.openlist_files_dir" readonly />
                  </DkSettingRow>
                </template>
              </DkSettingGroup>

              <!-- 13. policy -->
              <DkSettingGroup v-else icon="lock" :title="t('config.node.sec.policy')">
                <DkSettingRow :title="t('config.node.field.policyProtectRoute')">
                  <DkSwitch :model-value="(draft.policy ?? query.data.value?.policy)?.protect_default_route ?? true" :aria-label="t('config.node.field.policyProtectRoute')" @update:model-value="v => { ensurePolicyBlock(); if (draft?.policy) draft.policy.protect_default_route = v }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.policyRequireTls13')">
                  <DkSwitch :model-value="(draft.policy ?? query.data.value?.policy)?.require_tls13 ?? true" :aria-label="t('config.node.field.policyRequireTls13')" @update:model-value="v => { ensurePolicyBlock(); if (draft?.policy) draft.policy.require_tls13 = v }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.policyRequireHttp2')">
                  <DkSwitch :model-value="(draft.policy ?? query.data.value?.policy)?.require_http2 ?? true" :aria-label="t('config.node.field.policyRequireHttp2')" @update:model-value="v => { ensurePolicyBlock(); if (draft?.policy) draft.policy.require_http2 = v }" />
                </DkSettingRow>
                <DkSettingRow :title="t('config.node.field.policyRequireHttp3')">
                  <DkSwitch :model-value="(draft.policy ?? query.data.value?.policy)?.require_http3 ?? false" :aria-label="t('config.node.field.policyRequireHttp3')" @update:model-value="v => { ensurePolicyBlock(); if (draft?.policy) draft.policy.require_http3 = v }" />
                </DkSettingRow>
              </DkSettingGroup>
            </template>
          </DkMasterDetailLayout>
        </template>

        <!-- VIEW 2: CHANGES & DIFF -->
        <DkSettingGroup
          v-else-if="activeView === 'diff'"
          icon="git-branch"
          :title="previewResult ? t('config.node.planReadyTitle', { count: previewResult.changes.length }) : t('config.node.viewDiff')"
        >
          <template #actions>
            <DkButton variant="tonal" size="sm" :disabled="!previewResult || busy" @click="onPreflightCheck">
              {{ t('config.node.checkButton') }}
            </DkButton>
          </template>
          <DkDataTable
            :rows="previewResult ? previewResult.changes.map(c => ({ field: c.field, before: JSON.stringify(c.before), after: JSON.stringify(c.after), protected: c.protected })) : localDiffs"
            :columns="diffColumns"
            row-key="field"
            :empty-title="t('config.node.noFieldDiff')"
          >
            <template #cell-field="{ row }">
              <DkText as="code" variant="mono">{{ row.field }}</DkText>
            </template>
            <template #cell-before="{ row }">
              <DkText as="code" variant="mono" tone="muted">{{ row.before }}</DkText>
            </template>
            <template #cell-after="{ row }">
              <DkText as="code" variant="mono">{{ row.after }}</DkText>
            </template>
            <template #cell-protected="{ row }">
              <DkBadge :tone="row.protected ? 'warning' : 'success'" size="sm">
                {{ row.protected ? t('config.node.protectedBadge') : t('config.node.safeBadge') }}
              </DkBadge>
            </template>
          </DkDataTable>
        </DkSettingGroup>

        <!-- VIEW 3: REVISIONS & ROLLBACK -->
        <DkSettingGroup
          v-else
          icon="archive"
          :title="t('config.node.revisionsTitle')"
          :description="t('config.node.revisionsDesc')"
        >
          <DkDataTable
            :rows="revisionsQ.data.value?.revisions ?? []"
            :columns="revisionColumns"
            row-key="id"
            :loading="revisionsQ.isFetching.value"
            :empty-title="t('config.node.noFieldDiff')"
          >
            <template #cell-id="{ row }">
              <DkText as="code" variant="mono">{{ row.id }}</DkText>
            </template>
            <template #cell-status="{ row }">
              <DkBadge v-if="row.current" tone="success" size="sm">{{ t('config.node.revCurrent') }}</DkBadge>
              <DkBadge v-else-if="row.previous" tone="info" size="sm">{{ t('config.node.revPrevious') }}</DkBadge>
              <span v-else>—</span>
            </template>
            <template #cell-actions="{ row }">
              <DkButton
                v-if="!row.current"
                variant="tonal"
                size="sm"
                icon="rotate-ccw"
                @click="rollbackTarget = row"
              >
                {{ t('config.node.revRollback') }}
              </DkButton>
            </template>
          </DkDataTable>
        </DkSettingGroup>

        <DkStickyActionBar :visible="isDirty || Boolean(previewResult)">
          <template #summary>
            <span>{{ previewResult ? t('config.node.pendingApplySummary', { count: previewResult.changes.length }) : t('config.node.unsavedSummary', { count: localDiffs.length }) }}</span>
          </template>
          <template #actions>
            <DkButton variant="tonal" :disabled="busy" @click="resetDraft">
              {{ t('config.node.reset') }}
            </DkButton>
            <DkButton variant="tonal" :loading="busy" @click="onPreview">
              {{ t('config.node.previewButton') }}
            </DkButton>
            <DkButton variant="filled" :disabled="!previewResult" :loading="busy" @click="applyDialogOpen = true">
              {{ t('config.node.applyButton') }}
            </DkButton>
          </template>
        </DkStickyActionBar>

        <DkConfirmDangerDialog
          v-model:open="applyDialogOpen"
          :title="t('config.node.applyConfirmTitle')"
          :description="t('config.node.applyConfirmDesc', { count: previewResult?.changes.length ?? 0 })"
          :require-reason="false"
          :confirm-label="t('config.node.applyButton')"
          :cancel-label="t('config.common.cancel')"
          :loading="busy"
          @confirm="onConfirmApply"
        />

        <DkConfirmDangerDialog
          :open="Boolean(rollbackTarget)"
          :title="t('config.node.rollbackConfirmTitle')"
          :description="t('config.node.rollbackConfirmDesc', { id: rollbackTarget?.id ?? '' })"
          :confirm-keyword="rollbackTarget?.id || 'rollback'"
          :require-reason="false"
          :confirm-label="t('config.node.revRollback')"
          :cancel-label="t('config.common.cancel')"
          :loading="busy"
          @update:open="v => { if (!v) rollbackTarget = null }"
          @confirm="onConfirmRollback"
        />
      </div>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-config-workbench {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nc-master-controls {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.nc-field-ctrl {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-raw-textarea {
  width: 100%;
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  padding: 12px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface-container-lowest);
  color: var(--md-sys-color-on-surface);
  resize: vertical;
}
.nc-inline-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 10px;
}
</style>
