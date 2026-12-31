<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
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
  DkConfirmDangerDialog,
  DkDataTable,
  DkField,
  DkFilterChips,
  DkIconButton,
  DkSelect,
  DkSettingGroup,
  DkStatCard,
  DkSwitch,
  DkTabs,
  DkText,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTabItem,
  type DkTableColumn,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  commitNginxSites,
  fetchNginxOverview,
  fetchNginxRendered,
  reloadNginxConfig,
  testNginxConfig,
  type EdgeCertRef,
  type EdgeConfig,
  type EdgeEdit,
  type EdgeMatchKind,
  type EdgeSite,
  type EdgeSiteKind,
  type Effective443Route,
  type EffectiveRouteSource,
  type NginxSitesCommitResponse,
  type NginxTestResponse,
  type RouteConflict,
} from '../../api/nginxApi.ts'
import ConfigWorkspaceTabs from '../../components/ConfigWorkspaceTabs.vue'
import SiteEditorDrawer from '../../components/SiteEditorDrawer.vue'
import TlsCertTab from '../../components/TlsCertTab.vue'

type NginxTab = 'sites' | 'routes' | 'tls' | 'preview'

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const activeTab = useRouteQueryState<NginxTab>('tab', 'sites', {
  allowed: ['sites', 'routes', 'tls', 'preview'],
})

const overviewQuery = useScopedQuery({
  queryKey: ['nodectl', 'nginx-overview'],
  queryFn: fetchNginxOverview,
})

const overview = computed(() => overviewQuery.data.value)
const sites = computed<EdgeSite[]>(() => overview.value?.edge.sites ?? [])
const routeMap = computed(() => overview.value?.route_map)
const conflicts = computed<RouteConflict[]>(() => routeMap.value?.conflicts ?? [])
const errorConflictsCount = computed(() => conflicts.value.filter(c => c.severity === 'error').length)

const mainTabs = computed<DkTabItem[]>(() => [
  { id: 'sites', label: t('config.nginx.tabs.sites'), icon: 'globe', badge: sites.value.length || undefined },
  {
    id: 'routes',
    label: t('config.nginx.tabs.routes'),
    icon: 'git-branch',
    badge: conflicts.value.length > 0 ? conflicts.value.length : undefined,
  },
  { id: 'tls', label: t('config.nginx.tabs.tls'), icon: 'shield-check' },
  { id: 'preview', label: t('config.nginx.tabs.preview'), icon: 'file-code' },
])

// Commit helper
const committing = ref(false)

async function runDryRunEdits(edits: EdgeEdit[]): Promise<NginxSitesCommitResponse | null> {
  try {
    return await commitNginxSites({
      base_revision: overview.value?.revision ?? null,
      dry_run: true,
      edits,
    })
  } catch (err) {
    reportApiErrorToast(err)
    return null
  }
}

async function runCommitEdits(edits: EdgeEdit[]): Promise<boolean> {
  committing.value = true
  try {
    const res = await commitNginxSites({
      base_revision: overview.value?.revision ?? null,
      dry_run: false,
      edits,
    })
    if (res.job) {
      const status = await jobTracker.pollJob(res.job)
      if (status.ok === false) {
        toast.error(status.error || t('config.nginx.commitFailed'))
        return false
      }
    }
    toast.success(t('config.nginx.commitSuccess'))
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'nginx-overview'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'nginx-rendered'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
    ])
    return true
  } catch (err) {
    reportApiErrorToast(err)
    return false
  } finally {
    committing.value = false
  }
}

// Tab 1: Sites table & editor drawer (compact 6-column layout prevents horizontal clipping at 1015px-1440px)
const siteColumns = computed<DkTableColumn<EdgeSite>[]>(() => [
  { key: 'name', label: t('config.nginx.sites.colName'), minWidth: '148px' },
  { key: 'hostnames', label: t('config.nginx.sites.colHostnames'), minWidth: '132px' },
  { key: 'cert', label: t('config.nginx.sites.colCert'), width: '88px' },
  { key: 'routing', label: t('config.nginx.sites.colRouting'), width: '112px' },
  { key: 'enabled', label: t('config.nginx.sites.colEnabled'), width: '64px', align: 'center' },
  { key: 'actions', label: t('config.nginx.sites.colActions'), width: '136px', align: 'right', sticky: 'right' },
])

function isCompanionAffected(site: EdgeSite): boolean {
  if (site.site_kind === 'companion') return true
  return (site.locations ?? []).some(
    loc => loc.backend.kind === 'loopback-proxy'
      && (loc.backend.profile === 'librespeed' || loc.backend.profile === 'openlist'),
  )
}

const drawerOpen = ref(false)
const editingSite = ref<EdgeSite | null>(null)
const deleteTarget = ref<EdgeSite | null>(null)
const resetDialogOpen = ref(false)

function openCreateSite() {
  editingSite.value = null
  drawerOpen.value = true
}

function openEditSite(site: EdgeSite) {
  editingSite.value = site
  drawerOpen.value = true
}

async function handleSiteDryRun(site: EdgeSite): Promise<NginxSitesCommitResponse | null> {
  return runDryRunEdits([{ kind: 'upsert-site', site }])
}

async function handleSiteTestDraft(site: EdgeSite): Promise<NginxTestResponse | null> {
  const currentEdge = overview.value?.edge
  if (!currentEdge) return null
  const existingIdx = currentEdge.sites.findIndex(s => s.id === site.id)
  const nextSites = existingIdx >= 0
    ? currentEdge.sites.map((s, idx) => (idx === existingIdx ? site : s))
    : [...currentEdge.sites, site]
  const draftEdge: EdgeConfig = {
    ...currentEdge,
    sites: nextSites,
  }
  try {
    const res = await testNginxConfig({ draft_edge: draftEdge })
    if (res.ok) {
      toast.success(res.skipped ? t('config.nginx.preview.testSkippedToast') : t('config.nginx.preview.testPassToast'))
    } else {
      toast.error(t('config.nginx.preview.testFailToast'), res.summary || undefined)
    }
    return res
  } catch (err) {
    reportApiErrorToast(err)
    return null
  }
}

async function handleSiteSave(site: EdgeSite): Promise<boolean> {
  return runCommitEdits([{ kind: 'upsert-site', site }])
}

function siteIndex(siteId: string): number {
  return sites.value.findIndex(s => s.id === siteId)
}

async function moveSiteOrder(siteId: string, delta: -1 | 1) {
  const idx = siteIndex(siteId)
  const target = idx + delta
  if (idx < 0 || target < 0 || target >= sites.value.length) return
  const order = sites.value.map(s => s.id)
  const moving = order[idx]!
  order[idx] = order[target]!
  order[target] = moving
  await runCommitEdits([{ kind: 'reorder-sites', order }])
}

const reloadingNginx = ref(false)

async function runNginxReload() {
  reloadingNginx.value = true
  try {
    const res = await reloadNginxConfig()
    if (res.ok) {
      toast.success(res.skipped ? t('config.nginx.reloadSkippedToast') : t('config.nginx.reloadSuccessToast'))
      await queryClient.invalidateQueries({ queryKey: ['nodectl', 'nginx-overview'] })
    } else {
      toast.error(t('config.nginx.reloadFailToast'), res.error_detail || res.summary || undefined)
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    reloadingNginx.value = false
  }
}

async function toggleSiteEnabled(site: EdgeSite, nextEnabled: boolean) {
  await runCommitEdits([{ kind: 'toggle-site', id: site.id, enabled: nextEnabled }])
}

async function toggleWebServicesEnabled(nextEnabled: boolean) {
  await runCommitEdits([{ kind: 'set-web-services-enabled', enabled: nextEnabled }])
}

async function confirmDeleteSite() {
  if (!deleteTarget.value) return
  const ok = await runCommitEdits([{ kind: 'delete-site', id: deleteTarget.value.id }])
  if (ok) deleteTarget.value = null
}

async function confirmResetDefaults() {
  const ok = await runCommitEdits([{ kind: 'reset-defaults' }])
  if (ok) resetDialogOpen.value = false
}

function siteKindLabel(kind: EdgeSiteKind): string {
  if (kind === 'primary') return t('config.nginx.kind.primary')
  if (kind === 'companion') return t('config.nginx.kind.companion')
  if (kind === 'ip-default') return t('config.nginx.kind.ipDefault')
  return t('config.nginx.kind.custom')
}

function siteKindTone(kind: EdgeSiteKind): 'primary' | 'info' | 'neutral' | 'warning' {
  if (kind === 'primary') return 'primary'
  if (kind === 'companion') return 'info'
  if (kind === 'ip-default') return 'warning'
  return 'neutral'
}

function certLabel(cert: EdgeCertRef): string {
  if (cert === 'domain') return t('config.nginx.cert.domainShort')
  if (cert === 'ip') return t('config.nginx.cert.ipShort')
  return t('config.nginx.cert.rejectShort')
}

function certTone(cert: EdgeCertRef): 'success' | 'info' | 'danger' {
  if (cert === 'domain') return 'success'
  if (cert === 'ip') return 'info'
  return 'danger'
}

function logPolicyLabel(policy?: string | null): string {
  if (policy === 'safe') return t('config.nginx.logPolicy.safe')
  if (policy === 'off') return t('config.nginx.logPolicy.off')
  return t('config.nginx.logPolicy.standard')
}

// Tab 2: Effective Port-443 Route Map
type RouteRow = Effective443Route & { _rowKey: string }

const routeHostFilter = ref<string[]>([])
const routeSearch = ref('')

const routeHostOptions = computed<string[]>(() => {
  const hosts = new Set<string>()
  for (const r of routeMap.value?.routes ?? []) {
    hosts.add(r.hostname)
  }
  return [...hosts].toSorted()
})

const filteredRoutes = computed<RouteRow[]>(() => {
  const q = routeSearch.value.trim().toLowerCase()
  const hostSet = routeHostFilter.value.length > 0 ? new Set(routeHostFilter.value) : null
  return (routeMap.value?.routes ?? [])
    .filter(r => {
      if (hostSet && !hostSet.has(r.hostname)) return false
      if (!q) return true
      return (
        r.hostname.toLowerCase().includes(q)
        || r.path.toLowerCase().includes(q)
        || r.site_name.toLowerCase().includes(q)
        || r.target_summary.toLowerCase().includes(q)
      )
    })
    .map((r, idx) => ({
      ...r,
      _rowKey: `${r.hostname}:${r.match_kind}:${r.path}:${r.source}:${idx}`,
    }))
})

const routeColumns = computed<DkTableColumn<RouteRow>[]>(() => [
  { key: 'hostname', label: t('config.nginx.routes.colHostname'), minWidth: '132px' },
  { key: 'precedence', label: t('config.nginx.routes.colPrecedence'), width: '88px' },
  { key: 'path', label: t('config.nginx.routes.colPath'), minWidth: '124px' },
  { key: 'source', label: t('config.nginx.routes.colSource'), width: '132px' },
  { key: 'target', label: t('config.nginx.routes.colTarget'), minWidth: '148px' },
  { key: 'actions', label: t('config.nginx.routes.colActions'), width: '96px', align: 'right' },
])

function matchSymbol(kind: EdgeMatchKind): string {
  if (kind === 'exact') return '='
  if (kind === 'prefix-priority') return '^~'
  return '/'
}

function sourceLabel(source: EffectiveRouteSource): string {
  switch (source) {
    case 'system-console':
      return t('config.nginx.routes.source.systemConsole')
    case 'system-acme':
      return t('config.nginx.routes.source.systemAcme')
    case 'system-share':
      return t('config.nginx.routes.source.systemShare')
    case 'system-auth-portal':
      return t('config.nginx.routes.source.systemAuthPortal')
    case 'shared-inbound':
      return t('config.nginx.routes.source.sharedInbound')
    case 'edge-location':
      return t('config.nginx.routes.source.edgeLocation')
    default:
      return t('config.nginx.routes.source.siteDefault')
  }
}

function sourceTone(source: EffectiveRouteSource): 'primary' | 'info' | 'warning' | 'neutral' {
  if (source.startsWith('system-')) return 'warning'
  if (source === 'shared-inbound') return 'primary'
  if (source === 'edge-location') return 'info'
  return 'neutral'
}

function jumpFromRoute(row: RouteRow) {
  if (row.source === 'shared-inbound') {
    void router.push('/access/inbounds')
    return
  }
  if (row.site_id) {
    const found = sites.value.find(s => s.id === row.site_id)
    if (found) {
      openEditSite(found)
    }
  }
}

// Tab 4: nginx.conf Preview & nginx -t
const previewSiteId = ref('')
const renderedQuery = useScopedQuery({
  queryKey: computed(() => ['nodectl', 'nginx-rendered', previewSiteId.value || 'all']),
  queryFn: () => fetchNginxRendered(previewSiteId.value || null),
  enabled: computed(() => activeTab.value === 'preview'),
})

watch(activeTab, next => {
  if (next === 'preview') {
    void renderedQuery.refetch()
  }
})

const previewSiteOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('config.nginx.preview.allSites') },
  ...sites.value.map(s => ({
    value: s.id,
    label: `${s.name} (${s.hostnames.join(', ')})`,
  })),
])

const testingNginx = ref(false)
const nginxTestResult = ref<NginxTestResponse | null>(null)

async function runNginxTest() {
  testingNginx.value = true
  try {
    const res = await testNginxConfig({})
    nginxTestResult.value = res
    if (res.ok) {
      toast.success(res.skipped ? t('config.nginx.preview.testSkippedToast') : t('config.nginx.preview.testPassToast'))
    } else {
      toast.error(t('config.nginx.preview.testFailToast'), res.summary || undefined)
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    testingNginx.value = false
  }
}

async function copyNginxConf() {
  const conf = renderedQuery.data.value?.nginx_conf
  if (!conf) return
  try {
    await navigator.clipboard.writeText(conf)
    toast.success(t('config.nginx.preview.copiedToast'))
  } catch {
    toast.error(t('config.nginx.preview.copyFailedToast'))
  }
}

function downloadNginxConf() {
  const conf = renderedQuery.data.value?.nginx_conf
  if (!conf) return
  const filename = previewSiteId.value ? `nginx-site-${previewSiteId.value.slice(0, 8)}.conf` : 'nginx.conf'
  const blob = new Blob([conf], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  toast.success(t('config.nginx.preview.downloadedToast', { filename }))
}

function refreshAll() {
  void overviewQuery.refetch()
  if (activeTab.value === 'preview') {
    void renderedQuery.refetch()
  }
}
</script>

<template>
  <DkWorkPage wide :title="t('config.nginx.title')" :description="t('config.nginx.description')">
    <template #actions>
      <div
        v-if="overview"
        class="nc-header-toggle"
        :title="t('config.nginx.webServicesToggleTooltip')"
      >
        <DkSwitch
          :model-value="overview.web_services_enabled"
          :disabled="committing"
          :label="t('config.nginx.webServicesToggleLabel')"
          @update:model-value="v => toggleWebServicesEnabled(Boolean(v))"
        />
      </div>
      <DkButton
        variant="tonal"
        size="sm"
        icon="rotate-cw"
        :loading="reloadingNginx"
        :disabled="committing || !overview?.nginx_service_active"
        :title="overview && !overview.nginx_service_active ? t('config.nginx.reloadDisabledTooltip') : undefined"
        @click="runNginxReload"
      >
        {{ t('config.nginx.reloadAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        size="sm"
        icon="refresh-cw"
        :loading="overviewQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('config.common.refresh') }}
      </DkButton>
    </template>

    <ConfigWorkspaceTabs active="web" />

    <DkAsyncBoundary
      :loading="overviewQuery.isPending.value || overviewQuery.isFetching.value"
      :has-data="Boolean(overview)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      skeleton-variant="queue"
      show-progress
      @retry="refreshAll"
    >
      <div class="nc-nginx-page">
        <DkBanner
          v-if="overview && !overview.nginx_service_active"
          tone="warning"
          :title="t('config.nginx.nginxInactiveTitle')"
          :description="t('config.nginx.nginxInactiveDesc')"
        />

        <!-- KPI SUMMARY STRIP -->
        <div v-if="overview" class="nc-kpi-strip">
          <DkStatCard
            :label="t('config.nginx.kpi.entryPort')"
            :value="`${overview.https_port}`"
            :hint="[overview.http2 ? 'HTTP/2' : '', overview.http3 ? 'HTTP/3' : ''].filter(Boolean).join(' · ') || 'TLS 1.3'"
            icon="globe"
          />
          <DkStatCard
            :label="t('config.nginx.kpi.serviceStatus')"
            :value="overview.nginx_service_active ? t('config.nginx.kpi.active') : t('config.nginx.kpi.inactive')"
            :hint="t('config.nginx.kpi.templateVersion', { version: overview.template_version })"
            icon="activity"
          />
          <DkStatCard
            :label="t('config.nginx.kpi.sitesCount')"
            :value="`${sites.length}`"
            :hint="t('config.nginx.kpi.enabledHint', { count: sites.filter(s => s.enabled).length })"
            icon="layers"
          />
          <DkStatCard
            :label="t('config.nginx.kpi.conflictsCount')"
            :value="`${conflicts.length}`"
            :hint="errorConflictsCount > 0 ? t('config.nginx.kpi.blockingErrors', { count: errorConflictsCount }) : t('config.nginx.kpi.cleanHint')"
            icon="shield-check"
            interactive
            @click="activeTab = 'routes'"
          />
        </div>

        <DkTabs
          :model-value="activeTab"
          :items="mainTabs"
          :label="t('config.nginx.tabsLabel')"
          @update:model-value="v => { activeTab = v as NginxTab }"
        />

        <!-- TAB 1: VIRTUAL HOSTS & LOCATIONS -->
        <template v-if="activeTab === 'sites'">
          <DkBanner
            v-if="overview && !overview.web_services_enabled"
            tone="info"
            :title="t('config.nginx.webServicesOffBannerTitle')"
            :description="t('config.nginx.webServicesOffBannerDesc')"
          />

          <DkBanner
            v-if="conflicts.length > 0"
            :tone="errorConflictsCount > 0 ? 'danger' : 'warning'"
            :title="t('config.nginx.conflictsAlertTitle', { count: conflicts.length })"
            :description="t('config.nginx.conflictsAlertDesc')"
          >
            <template #actions>
              <DkButton variant="tonal" size="sm" icon="git-branch" @click="activeTab = 'routes'">
                {{ t('config.nginx.viewRouteMapAction') }}
              </DkButton>
            </template>
          </DkBanner>

          <DkSettingGroup
            icon="globe"
            :title="t('config.nginx.sites.sectionTitle')"
            :description="t('config.nginx.sites.sectionDesc')"
          >
            <template #actions>
              <div class="nc-toolbar-actions">
                <DkButton variant="tonal" size="sm" icon="rotate-ccw" :disabled="committing" @click="resetDialogOpen = true">
                  {{ t('config.nginx.sites.resetDefaults') }}
                </DkButton>
                <DkButton variant="filled" size="sm" icon="plus" :disabled="committing" @click="openCreateSite">
                  {{ t('config.nginx.sites.addSite') }}
                </DkButton>
              </div>
            </template>

            <DkDataTable
              :rows="sites"
              :columns="siteColumns"
              row-key="id"
              :loading="overviewQuery.isFetching.value"
              :empty-title="t('config.nginx.sites.emptyTitle')"
              :empty-description="t('config.nginx.sites.emptyDesc')"
            >
              <template #cell-name="{ row }">
                <div
                  class="nc-cell-stack"
                  :class="{ 'nc-site-dimmed': overview && !overview.web_services_enabled && row.site_kind === 'companion' }"
                >
                  <div class="nc-site-title-row">
                    <strong class="nc-ellipsis" :title="row.name">{{ row.name }}</strong>
                    <DkBadge :tone="siteKindTone(row.site_kind)" size="sm">
                      {{ siteKindLabel(row.site_kind) }}
                    </DkBadge>
                    <DkBadge
                      v-if="overview && !overview.web_services_enabled && isCompanionAffected(row)"
                      tone="neutral"
                      size="sm"
                    >
                      {{ t('config.nginx.companionOffBadge') }}
                    </DkBadge>
                  </div>
                  <DkText as="span" variant="caption" tone="muted" class="nc-ellipsis" :title="logPolicyLabel(row.log_policy)">
                    {{ logPolicyLabel(row.log_policy) }}
                    <template v-if="row.http3_alt_svc"> · H3 Alt-Svc</template>
                  </DkText>
                </div>
              </template>

              <template #cell-hostnames="{ row }">
                <div
                  class="nc-chip-wrap"
                  :class="{ 'nc-site-dimmed': overview && !overview.web_services_enabled && row.site_kind === 'companion' }"
                >
                  <DkBadge v-for="host in row.hostnames" :key="host" tone="neutral" size="sm" class="nc-host-badge" :title="host">
                    <span class="nc-ellipsis">{{ host }}</span>
                  </DkBadge>
                </div>
              </template>

              <template #cell-cert="{ row }">
                <DkBadge :tone="certTone(row.certificate_ref)" size="sm">
                  {{ certLabel(row.certificate_ref) }}
                </DkBadge>
              </template>

              <template #cell-routing="{ row }">
                <div class="nc-cell-stack">
                  <DkBadge tone="info" size="sm">
                    {{ t('config.nginx.sites.locationsCount', { count: row.locations?.length ?? 0 }) }}
                  </DkBadge>
                  <DkBadge :tone="row.attach_shared_inbounds ? 'primary' : 'neutral'" size="sm">
                    {{ row.attach_shared_inbounds ? t('config.nginx.sites.sharedMounted') : t('config.nginx.sites.sharedOff') }}
                  </DkBadge>
                </div>
              </template>

              <template #cell-enabled="{ row }">
                <DkSwitch
                  :model-value="row.enabled"
                  :disabled="committing"
                  :aria-label="row.name"
                  @update:model-value="v => toggleSiteEnabled(row, Boolean(v))"
                />
              </template>

              <template #cell-actions="{ row }">
                <div class="nc-row-actions">
                  <DkIconButton
                    icon="arrow-up"
                    size="sm"
                    :disabled="committing || siteIndex(row.id) <= 0"
                    :label="t('config.nginx.sites.moveUpAction')"
                    @click="moveSiteOrder(row.id, -1)"
                  />
                  <DkIconButton
                    icon="arrow-down"
                    size="sm"
                    :disabled="committing || siteIndex(row.id) < 0 || siteIndex(row.id) >= sites.length - 1"
                    :label="t('config.nginx.sites.moveDownAction')"
                    @click="moveSiteOrder(row.id, 1)"
                  />
                  <DkIconButton
                    icon="pencil"
                    size="sm"
                    :label="t('config.nginx.sites.editAction')"
                    @click="openEditSite(row)"
                  />
                  <DkIconButton
                    icon="trash-2"
                    size="sm"
                    :label="t('config.nginx.sites.deleteAction')"
                    @click="deleteTarget = row"
                  />
                </div>
              </template>
            </DkDataTable>
          </DkSettingGroup>
        </template>

        <!-- TAB 2: EFFECTIVE PORT-443 ROUTE MAP -->
        <template v-else-if="activeTab === 'routes'">
          <div v-if="conflicts.length > 0" class="nc-conflict-stack">
            <DkBanner
              v-for="(conflict, idx) in conflicts"
              :key="`${conflict.kind}-${conflict.hostname}-${conflict.path}-${idx}`"
              :tone="conflict.severity === 'error' ? 'danger' : 'warning'"
              :title="`${conflict.hostname}${conflict.path} · ${conflict.kind}`"
              :description="`${conflict.source_a} ↔ ${conflict.source_b} (${conflict.detail_code})`"
            />
          </div>

          <DkSettingGroup
            icon="git-branch"
            :title="t('config.nginx.routes.sectionTitle')"
            :description="t('config.nginx.routes.sectionDesc')"
          >
            <div class="nc-route-filters">
              <DkFilterChips
                v-if="routeHostOptions.length > 0"
                v-model="routeHostFilter"
                :label="t('config.nginx.routes.allHosts')"
                :options="routeHostOptions"
              />
              <DkField
                v-model="routeSearch"
                :placeholder="t('config.nginx.routes.searchPlaceholder')"
                class="nc-route-search"
              />
            </div>

            <DkDataTable
              :rows="filteredRoutes"
              :columns="routeColumns"
              row-key="_rowKey"
              :empty-title="t('config.nginx.routes.emptyTitle')"
              :empty-description="t('config.nginx.routes.emptyDesc')"
            >
              <template #cell-hostname="{ row }">
                <div class="nc-cell-stack">
                  <DkText as="code" variant="mono" class="nc-ellipsis" :title="row.hostname">{{ row.hostname }}</DkText>
                  <DkText as="span" variant="caption" tone="muted" class="nc-ellipsis" :title="row.site_name">{{ row.site_name }}</DkText>
                </div>
              </template>

              <template #cell-precedence="{ row }">
                <div class="nc-row-badges">
                  <DkBadge tone="neutral" size="sm">#{{ row.priority_rank }}</DkBadge>
                  <DkBadge tone="info" size="sm">{{ matchSymbol(row.match_kind) }}</DkBadge>
                </div>
              </template>

              <template #cell-path="{ row }">
                <DkText as="code" variant="mono" class="nc-ellipsis" :title="row.path">{{ row.path }}</DkText>
              </template>

              <template #cell-source="{ row }">
                <div class="nc-row-badges">
                  <DkBadge :tone="sourceTone(row.source)" size="sm">
                    {{ sourceLabel(row.source) }}
                  </DkBadge>
                  <DkBadge v-if="row.locked" tone="neutral" size="sm">
                    {{ t('config.nginx.routes.lockedBadge') }}
                  </DkBadge>
                </div>
              </template>

              <template #cell-target="{ row }">
                <DkText as="code" variant="mono" class="nc-mono-break">{{ row.target_summary }}</DkText>
              </template>

              <template #cell-actions="{ row }">
                <DkButton
                  v-if="row.source === 'shared-inbound'"
                  variant="text"
                  size="sm"
                  icon="cable"
                  @click="jumpFromRoute(row)"
                >
                  {{ t('config.nginx.routes.editInbound') }}
                </DkButton>
                <DkButton
                  v-else-if="!row.locked && row.site_id"
                  variant="text"
                  size="sm"
                  icon="pencil"
                  @click="jumpFromRoute(row)"
                >
                  {{ t('config.nginx.routes.editSite') }}
                </DkButton>
                <DkText v-else as="span" variant="caption" tone="muted">—</DkText>
              </template>
            </DkDataTable>
          </DkSettingGroup>
        </template>

        <!-- TAB 3: TLS & ACME CERTIFICATES -->
        <template v-else-if="activeTab === 'tls'">
          <TlsCertTab :certificates="overview?.certificates" />
        </template>

        <!-- TAB 4: NGINX.CONF PREVIEW & TEST -->
        <template v-else>
          <DkSettingGroup
            icon="file-code"
            :title="t('config.nginx.preview.sectionTitle')"
            :description="t('config.nginx.preview.sectionDesc')"
          >
            <template #actions>
              <div class="nc-toolbar-actions">
                <DkButton
                  variant="filled"
                  size="sm"
                  icon="check-circle"
                  :loading="testingNginx"
                  @click="runNginxTest"
                >
                  {{ t('config.nginx.preview.testAction') }}
                </DkButton>
                <DkButton
                  variant="tonal"
                  size="sm"
                  icon="copy"
                  :disabled="!renderedQuery.data.value?.nginx_conf"
                  @click="copyNginxConf"
                >
                  {{ t('config.nginx.preview.copyAction') }}
                </DkButton>
                <DkButton
                  variant="tonal"
                  size="sm"
                  icon="download"
                  :disabled="!renderedQuery.data.value?.nginx_conf"
                  @click="downloadNginxConf"
                >
                  {{ t('config.nginx.preview.downloadAction') }}
                </DkButton>
              </div>
            </template>

            <div class="nc-preview-toolbar">
              <DkSelect
                v-model="previewSiteId"
                :options="previewSiteOptions"
                :aria-label="t('config.nginx.preview.siteFilterLabel')"
                class="nc-preview-select"
              />
              <div v-if="renderedQuery.data.value" class="nc-row-badges">
                <DkBadge tone="info" size="sm">
                  {{ t('config.nginx.preview.lineCount', { count: renderedQuery.data.value.line_count }) }}
                </DkBadge>
                <DkBadge tone="neutral" size="sm">
                  SHA-256: {{ renderedQuery.data.value.sha256.slice(0, 12) }}
                </DkBadge>
              </div>
            </div>

            <DkBanner
              v-if="nginxTestResult"
              :tone="nginxTestResult.ok ? (nginxTestResult.skipped ? 'info' : 'success') : 'danger'"
              :title="
                nginxTestResult.ok
                  ? (nginxTestResult.skipped ? t('config.nginx.preview.testSkippedTitle') : t('config.nginx.preview.testPassTitle'))
                  : t('config.nginx.preview.testFailTitle')
              "
              :description="t('config.nginx.preview.testMeta', { summary: nginxTestResult.summary, code: nginxTestResult.exit_code, ms: nginxTestResult.duration_ms })"
              class="nc-test-banner"
            />

            <DkCodeBlock
              v-if="nginxTestResult && (nginxTestResult.stderr || nginxTestResult.stdout)"
              :code="[nginxTestResult.stderr, nginxTestResult.stdout].filter(Boolean).join('\n')"
              max-height="180px"
              class="nc-test-output"
            />

            <DkAsyncBoundary
              :loading="renderedQuery.isPending.value || renderedQuery.isFetching.value"
              :has-data="Boolean(renderedQuery.data.value)"
              :resolved="renderedQuery.isSuccess.value"
              :error="renderedQuery.error.value"
              skeleton-variant="detail"
              @retry="renderedQuery.refetch()"
            >
              <DkCodeBlock
                :code="renderedQuery.data.value?.nginx_conf ?? ''"
                max-height="620px"
              />
            </DkAsyncBoundary>
          </DkSettingGroup>
        </template>
      </div>
    </DkAsyncBoundary>

    <SiteEditorDrawer
      v-model:open="drawerOpen"
      :site="editingSite"
      :busy="committing"
      :default-domain="overview?.domain ?? ''"
      :http3-enabled="Boolean(overview?.http3)"
      :nginx-active="Boolean(overview?.nginx_service_active)"
      :on-dry-run="handleSiteDryRun"
      :on-test-draft="handleSiteTestDraft"
      :on-save="handleSiteSave"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="t('config.nginx.sites.deleteTitle')"
      :description="t('config.nginx.sites.deleteDesc', { name: deleteTarget?.name ?? '' })"
      :require-reason="false"
      :confirm-label="t('config.nginx.sites.deleteAction')"
      :cancel-label="t('config.common.cancel')"
      :loading="committing"
      @update:open="v => { if (!v) deleteTarget = null }"
      @confirm="confirmDeleteSite"
    />

    <DkConfirmDangerDialog
      :open="resetDialogOpen"
      :title="t('config.nginx.sites.resetTitle')"
      :description="t('config.nginx.sites.resetDesc')"
      :require-reason="false"
      :confirm-label="t('config.nginx.sites.resetDefaults')"
      :cancel-label="t('config.common.cancel')"
      :loading="committing"
      @update:open="v => { resetDialogOpen = v }"
      @confirm="confirmResetDefaults"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-nginx-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nc-header-toggle {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--dk-surface-card);
}

.nc-kpi-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 960px) {
  .nc-kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 560px) {
  .nc-kpi-strip {
    grid-template-columns: minmax(0, 1fr);
  }
}

.nc-ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
  max-width: 100%;
}

.nc-host-badge {
  max-width: 100%;
  overflow: hidden;
}

.nc-toolbar-actions {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.nc-cell-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  min-width: 0;
}

.nc-chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.nc-row-badges {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
  flex-shrink: 0;
  white-space: nowrap;
}

.nc-site-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  max-width: 100%;
}

.nc-site-dimmed {
  opacity: 0.56;
}

.nc-conflict-stack {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-route-filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}

.nc-route-search {
  min-width: 240px;
  max-width: 340px;
}

.nc-mono-break {
  word-break: break-all;
}

.nc-preview-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}

.nc-preview-select {
  min-width: 240px;
}

.nc-test-banner,
.nc-test-output {
  margin-bottom: 12px;
}
</style>
