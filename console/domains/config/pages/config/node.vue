<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { HighSecSessionBanner } from '~/platform/auth'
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
  DkConfirmDangerDialog,
  DkDataTable,
  DkDialog,
  DkField,
  DkMasterDetailLayout,
  DkSegmentedControl,
  DkSettingGroup,
  DkStickyActionBar,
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
import { onBeforeRouteLeave, useRoute, useRouter } from 'vue-router'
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
import ConfigAddonSections from '../../components/ConfigAddonSections.vue'
import ConfigClientSections from '../../components/ConfigClientSections.vue'
import ConfigCoreSections from '../../components/ConfigCoreSections.vue'
import ConfigWorkspaceTabs, { type ConfigWorkspaceTab } from '../../components/ConfigWorkspaceTabs.vue'
import PresetDefaultsDialog from '../../components/PresetDefaultsDialog.vue'
import WebServicesOverview from '../../components/WebServicesOverview.vue'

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

type SectionTier = 'common' | 'advanced'

const ALL_SECTIONS: ReadonlyArray<{ id: SectionId; category: string; tier: SectionTier; icon: string; fields: string[] }> = [
  { id: 'node', category: 'core', tier: 'common', icon: 'globe', fields: ['node.domain', 'node.reality_domain', 'node.aliases', 'node.ipv4', 'node.ipv6', 'shared_console'] },
  { id: 'tls', category: 'network', tier: 'common', icon: 'lock', fields: ['tls.http2', 'tls.http3', 'tls.alt_svc_max_age', 'tls.domain_cert_dir', 'tls.ip_cert_dir'] },
  { id: 'warp', category: 'addons', tier: 'common', icon: 'shield', fields: ['warp.enabled', 'warp.config_file', 'warp.take_over_default_route'] },
  { id: 'cn_warp', category: 'addons', tier: 'common', icon: 'network', fields: ['cn_warp.enabled', 'cn_warp.interface', 'cn_warp.config_file', 'cn_warp.routing_table', 'cn_warp.rule_priority', 'cn_warp.socket_mark', 'cn_warp.geodata_dir'] },
  { id: 'web_services', category: 'addons', tier: 'common', icon: 'layers', fields: ['web_services.enabled', 'web_services.librespeed_port', 'web_services.openlist_port', 'web_services.download_size_mib', 'web_services.openlist_data_dir', 'web_services.openlist_files_dir'] },
  { id: 'distribution', category: 'clients', tier: 'common', icon: 'download', fields: ['distribution.enabled'] },
  { id: 'ports', category: 'network', tier: 'advanced', icon: 'sliders', fields: ['ports.http', 'ports.https', 'ports.reality'] },
  { id: 'transport', category: 'network', tier: 'advanced', icon: 'radio', fields: ['transport.xhttp.path', 'transport.xhttp.mode', 'transport.xhttp.socket', 'transport.ws.path', 'transport.ws.socket', 'transport.reality.path', 'transport.reality.mode'] },
  { id: 'clients', category: 'clients', tier: 'advanced', icon: 'git-branch', fields: ['clients.xhttp_weight', 'clients.ws_weight', 'clients.reality_weight', 'clients.fingerprint_weights'] },
  { id: 'vless', category: 'clients', tier: 'advanced', icon: 'shield-check', fields: ['vless.encryption'] },
  { id: 'auth_portal', category: 'clients', tier: 'advanced', icon: 'key', fields: ['auth_portal.root_domain', 'auth_portal.prefix'] },
  { id: 'website', category: 'addons', tier: 'advanced', icon: 'layout-grid', fields: ['website.root', 'website.reserved_paths'] },
  { id: 'policy', category: 'addons', tier: 'advanced', icon: 'lock', fields: ['policy.protect_default_route', 'policy.require_tls13', 'policy.require_http2', 'policy.require_http3'] },
]

type CoreSectionId = 'node' | 'ports' | 'transport' | 'tls'
type ClientSectionId = 'clients' | 'vless' | 'distribution' | 'auth_portal'
type AddonSectionId = 'warp' | 'cn_warp' | 'website' | 'web_services' | 'policy'

const CORE_SECTIONS = new Set<SectionId>(['node', 'ports', 'transport', 'tls'])
const CLIENT_SECTIONS = new Set<SectionId>(['clients', 'vless', 'distribution', 'auth_portal'])

const { t } = useConsoleI18n()
const route = useRoute()
const router = useRouter()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()
const guideBannerDismissed = ref(false)

const query = useScopedQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchNodeConfig,
})

const revisionsQ = useScopedQuery({
  queryKey: ['nodectl', 'config-revisions'],
  queryFn: fetchConfigRevisions,
})

const activeSection = useRouteQueryState<SectionId>('section', 'node', {
  allowed: ALL_SECTIONS.map(s => s.id),
})
const activeCoreSection = computed<CoreSectionId | null>(() =>
  CORE_SECTIONS.has(activeSection.value) ? (activeSection.value as CoreSectionId) : null,
)
const activeClientSection = computed<ClientSectionId | null>(() =>
  CLIENT_SECTIONS.has(activeSection.value) ? (activeSection.value as ClientSectionId) : null,
)
const activeAddonSection = computed<AddonSectionId>(() =>
  (!CORE_SECTIONS.has(activeSection.value) && !CLIENT_SECTIONS.has(activeSection.value))
    ? (activeSection.value as AddonSectionId)
    : 'policy',
)
const hasExplicitSection = Boolean(route.query.section)
const activeView = useRouteQueryState<'web' | 'editor' | 'diff' | 'revisions'>(
  'view',
  hasExplicitSection ? 'editor' : 'web',
  {
    allowed: ['web', 'editor', 'diff', 'revisions'],
  },
)

const activeWorkspaceTab = computed<ConfigWorkspaceTab>(() =>
  activeView.value === 'web' ? 'web' : 'node',
)

function onWorkspaceTabSelect(tab: ConfigWorkspaceTab) {
  if (tab === 'web') {
    activeView.value = 'web'
  } else if (tab === 'node' && activeView.value === 'web') {
    activeView.value = 'editor'
  }
}

function jumpToEditorSection(sec: SectionId) {
  activeSection.value = sec
  activeView.value = 'editor'
}

const searchQuery = ref('')
const categoryFilter = ref<'all' | 'core' | 'network' | 'clients' | 'addons'>('all')
const editorMode = ref<'form' | 'raw'>('form')
const rawJsonText = ref('{}')
const draft = ref<ConfigResponse['config'] | null>(null)
const baseline = ref<ConfigResponse['config'] | null>(null)
const staleOnDisk = ref(false)
const previewResult = ref<ConfigPreviewResponse | null>(null)
const previewedDraftSnapshot = ref<string | null>(null)
const busy = ref(false)
const applyDialogOpen = ref(false)
const presetDefaultsDialogOpen = ref(false)
const rollbackTarget = ref<ConfigRevisionItem | null>(null)
const activePresetId = computed(() => query.data.value?.preset ?? '')

// Reka UI AlertDialog-backed navigation guard replacing native `window.confirm`.
const leaveDialogOpen = ref(false)
let pendingLeaveResolver: ((allow: boolean) => void) | null = null

function resolveLeaveDecision(allow: boolean) {
  leaveDialogOpen.value = false
  const resolver = pendingLeaveResolver
  pendingLeaveResolver = null
  resolver?.(allow)
}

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
    previewedDraftSnapshot.value = null
  },
  { immediate: true },
)

watch(
  () => (draft.value ? JSON.stringify(draft.value) : null),
  (snapshot) => {
    if (previewResult.value && snapshot !== previewedDraftSnapshot.value) {
      previewResult.value = null
      previewedDraftSnapshot.value = null
    }
  },
)

watch(editorMode, (mode) => {
  if (mode === 'raw' && draft.value) {
    rawJsonText.value = JSON.stringify(draft.value, null, 2)
  }
})

onBeforeRouteLeave(() => {
  if (!isDirty.value) return true
  leaveDialogOpen.value = true
  return new Promise<boolean>((resolve) => {
    pendingLeaveResolver = resolve
  })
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

function buildNavItems(tier: SectionTier): DkVerticalTabItem[] {
  const q = searchQuery.value.trim().toLowerCase()
  return ALL_SECTIONS
    .filter((sec) => {
      if (sec.tier !== tier) return false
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
}

const commonNavItems = computed<DkVerticalTabItem[]>(() => buildNavItems('common'))
const advancedNavItems = computed<DkVerticalTabItem[]>(() => buildNavItems('advanced'))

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
  previewedDraftSnapshot.value = null
}

function resetDraft() {
  if (!query.data.value) return
  draft.value = deepClone(query.data.value.config)
  baseline.value = deepClone(query.data.value.config)
  loadedRevision.value = query.data.value.revision
  rawJsonText.value = JSON.stringify(query.data.value.config, null, 2)
  staleOnDisk.value = false
  previewResult.value = null
  previewedDraftSnapshot.value = null
}

function applyRawJsonToDraft() {
  try {
    const parsed = JSON.parse(rawJsonText.value) as ConfigResponse['config']
    draft.value = parsed
    previewResult.value = null
    previewedDraftSnapshot.value = null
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
    const snapshot = JSON.stringify(draft.value)
    previewResult.value = await previewNodeConfig({ config: draft.value })
    previewedDraftSnapshot.value = snapshot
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
    previewedDraftSnapshot.value = null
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
    toast.success(t('config.node.rollbackSubmitted'))
    void jobTracker.pollJob(task.job, 1200, 300).then(async (status) => {
      if (status.ok === false) {
        const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
        toast.error(
          t('config.node.rollbackFailedTitle'),
          failedStep || status.message || status.error || undefined,
        )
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
      <DkButton
        v-if="Boolean(activePresetId)"
        variant="tonal"
        size="sm"
        icon="sparkles"
        :disabled="busy"
        @click="presetDefaultsDialogOpen = true"
      >
        {{ t('config.node.applyPresetDefaults') }}
      </DkButton>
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
        <ConfigWorkspaceTabs
          :active="activeWorkspaceTab"
          @select="onWorkspaceTabSelect"
        />

        <HighSecSessionBanner />

        <DkBanner
          v-if="!guideBannerDismissed"
          tone="info"
          :title="t('config.node.guideTitle')"
          :description="t('config.node.guideDesc')"
        >
          <template #actions>
            <div class="nc-guide-actions">
              <DkButton variant="tonal" size="sm" icon="server" @click="router.push('/access/hosts')">
                {{ t('config.node.guideHosts') }}
              </DkButton>
              <DkButton variant="tonal" size="sm" icon="cable" @click="router.push('/access/inbounds')">
                {{ t('config.node.guideInbounds') }}
              </DkButton>
              <DkButton variant="tonal" size="sm" icon="shield" @click="router.push('/traffic/egress')">
                {{ t('config.node.guideEgress') }}
              </DkButton>
              <DkButton variant="tonal" size="sm" icon="git-branch" @click="router.push('/traffic/routing')">
                {{ t('config.node.guideRouting') }}
              </DkButton>
              <DkButton variant="text" size="sm" @click="guideBannerDismissed = true">
                {{ t('config.node.guideDismiss') }}
              </DkButton>
            </div>
          </template>
        </DkBanner>

        <DkBanner
          v-if="staleOnDisk"
          tone="warning"
          :title="t('config.node.revision')"
          :description="t('config.node.staleRevisionBanner')"
        />

        <!-- VIEW 0: FIRST-CLASS 443 CAMOUFLAGE & WEB SERVICES OVERVIEW -->
        <WebServicesOverview
          v-if="activeView === 'web'"
          :draft="draft"
          @toggle-web-services="en => toggleOptionalBlock('web_services', en)"
          @open-section="sec => jumpToEditorSection(sec)"
        />

        <template v-else>
          <div class="nc-view-toolbar">
            <DkTabs v-model="activeView" :items="viewTabs" :label="t('config.node.title')" />
            <div class="nc-view-toolbar__right">
              <DkSegmentedControl
                v-if="activeView === 'editor'"
                v-model="editorMode"
                name="config-editor-mode"
                hide-label
                :label="t('config.node.editorModeLabel')"
                :options="modeOptions"
              />
            </div>
          </div>

          <!-- VIEW 1: EDITOR (Master-Detail 13 sections OR Editable Raw JSON) -->
          <template v-if="activeView === 'editor'">
            <DkSettingGroup
              v-if="editorMode === 'raw'"
              icon="code"
              :title="t('config.node.rawJsonLabel')"
            >
              <DkField
                v-model="rawJsonText"
                type="textarea"
                :rows="22"
                :aria-label="t('config.node.rawJsonLabel')"
                class="nc-raw-textarea"
              />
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
                    :label="t('config.node.categoryFilterLabel')"
                    :options="categoryOptions"
                  />
                </div>
              </template>

              <template #master>
                <div class="nc-nav-groups">
                  <div v-if="commonNavItems.length > 0" class="nc-nav-group">
                    <div class="nc-nav-group__header">
                      {{ t('config.node.navGroupCommon') }}
                    </div>
                    <DkVerticalTabs
                      :model-value="activeSection"
                      :items="commonNavItems"
                      :label="t('config.node.navGroupCommon')"
                      @update:model-value="(val: string) => { activeSection = val as SectionId }"
                    />
                  </div>
                  <div v-if="advancedNavItems.length > 0" class="nc-nav-group">
                    <div class="nc-nav-group__header">
                      {{ t('config.node.navGroupAdvanced') }}
                    </div>
                    <DkVerticalTabs
                      :model-value="activeSection"
                      :items="advancedNavItems"
                      :label="t('config.node.navGroupAdvanced')"
                      @update:model-value="(val: string) => { activeSection = val as SectionId }"
                    />
                  </div>
                </div>
              </template>

              <template #detail>
                <ConfigCoreSections
                  v-if="activeCoreSection"
                  v-model:draft="draft"
                  :section="activeCoreSection"
                  :is-field-protected="isFieldProtected"
                  :is-field-dirty="isFieldDirty"
                  @reset-field="resetField"
                />
                <ConfigClientSections
                  v-else-if="activeClientSection"
                  v-model:draft="draft"
                  :section="activeClientSection"
                  :weight-total="weightTotal"
                  @toggle-optional="(b, en) => toggleOptionalBlock(b, en)"
                />
                <ConfigAddonSections
                  v-else
                  v-model:draft="draft"
                  :section="activeAddonSection"
                  :fallback-policy="query.data.value?.policy"
                  @toggle-optional="(b, en) => toggleOptionalBlock(b, en)"
                  @ensure-policy="ensurePolicyBlock"
                />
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
              :empty-title="t('config.node.revisionsEmptyTitle')"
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
        </template>

        <DkStickyActionBar :visible="isDirty || Boolean(previewResult)">
          <template #summary>
            <span>
              {{
                previewResult
                  ? t('config.node.pendingApplySummary', { count: previewResult.changes.length })
                  : activeView === 'editor'
                    ? t('config.node.unsavedEditorSummary', { count: localDiffs.length })
                    : t('config.node.unsavedSummary', { count: localDiffs.length })
              }}
            </span>
          </template>
          <template #actions>
            <DkButton variant="tonal" :disabled="busy" @click="resetDraft">
              {{ t('config.node.reset') }}
            </DkButton>
            <DkButton
              v-if="!previewResult"
              variant="filled"
              icon="git-branch"
              :loading="busy"
              @click="onPreview"
            >
              {{ t('config.node.previewAndApplyButton') }}
            </DkButton>
            <template v-else>
              <DkButton variant="tonal" :loading="busy" @click="onPreview">
                {{ t('config.node.previewButton') }}
              </DkButton>
              <DkButton variant="filled" :loading="busy" @click="applyDialogOpen = true">
                {{ t('config.node.applyButton') }}
              </DkButton>
            </template>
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

        <PresetDefaultsDialog
          v-model:open="presetDefaultsDialogOpen"
          :preset-id="activePresetId"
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

        <DkDialog
          :open="leaveDialogOpen"
          :title="t('config.node.leaveConfirmTitle')"
          :description="t('config.node.leaveConfirm')"
          size="sm"
          tier="confirm"
          alert
          @update:open="v => { if (!v) resolveLeaveDecision(false) }"
        >
          <template #footer>
            <DkButton variant="text" @click="resolveLeaveDecision(false)">
              {{ t('config.node.leaveStayAction') }}
            </DkButton>
            <DkButton variant="danger" @click="resolveLeaveDecision(true)">
              {{ t('config.node.leaveDiscardAction') }}
            </DkButton>
          </template>
        </DkDialog>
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
.nc-view-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  min-block-size: 44px;
}
.nc-view-toolbar__right {
  display: flex;
  align-items: center;
  margin-inline-start: auto;
  flex-shrink: 0;
}
.nc-master-controls {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.nc-raw-textarea :deep(.dk-field__control--textarea) {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  line-height: 1.55;
  resize: vertical;
}
.nc-inline-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 10px;
}
.nc-guide-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.nc-nav-groups {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-nav-group {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.nc-nav-group__header {
  padding: 2px 10px;
  font-size: var(--dk-text-xs);
  font-weight: 600;
  letter-spacing: 0.04em;
  color: var(--md-sys-color-on-surface-variant);
  text-transform: uppercase;
}
</style>
