<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { parseEntityQuickJump, type components, type NavContribution, type NavGroup } from '~/sdk'
import { ReauthModal, StepUpModal, useAuth } from '~/platform/auth'
import { useApiClient, useFleetContext, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBreadcrumbs,
  DkButton,
  DkCommandPalette,
  DkIcon,
  DkIconButton,
  DkInsetCanvas,
  DkKbd,
  DkNavItem,
  DkSelect,
  DkTooltip,
  type DkBreadcrumbItem,
  type DkPaletteCommand,
} from '~/ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useRuntimeConfig } from '#imports'
import SidebarNavigation from '~/platform/shell/components/SidebarNavigation.vue'
import {
  useConsoleKernel,
  useOverlaySafetyGuard,
  useShellShortcuts,
  useShellUiStore,
} from '~/platform/shell'

useShellShortcuts()
useOverlaySafetyGuard()

const runtimeConfig = useRuntimeConfig()
const CONSOLE_VERSION = String(runtimeConfig.public.consoleVersion || 'v0.0.0')
const basePrefix = computed(() => String(runtimeConfig.app.baseURL || '/').replace(/\/+$/, ''))

function withBase(path: string): string {
  const normalized = path.startsWith('/') ? path : `/${path}`
  return basePrefix.value ? `${basePrefix.value}${normalized}` : normalized
}

const route = useRoute()
const router = useRouter()
const shellUi = useShellUiStore()
const auth = useAuth()
const fleet = useFleetContext()
const jobTracker = useJobTracker()
const { t, locale, supportedLocales, localeLabels } = useConsoleI18n()
const { navItems, commands, resolveEntityPath } = useConsoleKernel()

const localeOptions = supportedLocales.map(value => ({ value, label: localeLabels[value] }))
const peerOptions = computed(() => fleet.peerOptions.value.map(p => ({ value: p.id, label: p.label })))
const narrow = ref(false)
const phone = ref(false)
const topbarScrolled = ref(false)
const isMac = ref(false)
const sidebarCollapsed = computed(() => (phone.value ? false : narrow.value ? !shellUi.mobileSidebarOpen : shellUi.sidebarCollapsed))
const mobileDrawerOpen = computed(() => phone.value && shellUi.mobileSidebarOpen)

function syncTopbarScroll() {
  if (typeof window === 'undefined') return
  topbarScrolled.value = window.scrollY > 6
}

let narrowMql: MediaQueryList | null = null
let phoneMql: MediaQueryList | null = null
let desktopMql: MediaQueryList | null = null
let wasNarrow = false
let stopAfterEach: (() => void) | null = null

function onMediaChange() {
  const nextNarrow = Boolean(narrowMql?.matches)
  const nextPhone = Boolean(phoneMql?.matches)
  const isDesktop = Boolean(desktopMql?.matches)
  narrow.value = nextNarrow
  phone.value = nextPhone
  if (!nextNarrow && (wasNarrow || isDesktop)) {
    shellUi.autoExpandForDesktop()
  }
  wasNarrow = nextNarrow
}

function onGlobalKeydown(ev: KeyboardEvent) {
  if (ev.key === 'Escape' && mobileDrawerOpen.value) {
    shellUi.setMobileSidebar(false)
  }
}

onMounted(() => {
  isMac.value = /mac|iphone|ipad/i.test(navigator.platform || navigator.userAgent)
  narrowMql = window.matchMedia('(max-width: 1024px)')
  phoneMql = window.matchMedia('(max-width: 700px)')
  desktopMql = window.matchMedia('(min-width: 1280px)')
  onMediaChange()
  narrowMql.addEventListener('change', onMediaChange)
  phoneMql.addEventListener('change', onMediaChange)
  desktopMql.addEventListener('change', onMediaChange)
  window.addEventListener('scroll', syncTopbarScroll, { passive: true })
  window.addEventListener('keydown', onGlobalKeydown)
  syncTopbarScroll()
  if (!route.path.startsWith('/settings')) {
    shellUi.rememberWorkspaceRoute(route.fullPath)
  }
  stopAfterEach = router.afterEach((to) => {
    if (!to.path.startsWith('/settings')) {
      shellUi.rememberWorkspaceRoute(to.fullPath)
    }
    if (phone.value) {
      shellUi.setMobileSidebar(false)
    }
  })
})
onBeforeUnmount(() => {
  narrowMql?.removeEventListener('change', onMediaChange)
  phoneMql?.removeEventListener('change', onMediaChange)
  desktopMql?.removeEventListener('change', onMediaChange)
  window.removeEventListener('scroll', syncTopbarScroll)
  window.removeEventListener('keydown', onGlobalKeydown)
  stopAfterEach?.()
})

type CanonicalNavGroup = 'workspace' | 'proxy' | 'infra'

const NAV_GROUP_ORDER: readonly CanonicalNavGroup[] = [
  'workspace',
  'proxy',
  'infra',
]

function normalizeNavGroup(group: NavGroup): CanonicalNavGroup {
  if (group === 'workspace') return 'workspace'
  if (group === 'proxy' || group === 'access' || group === 'traffic') return 'proxy'
  return 'infra'
}

const groupedNav = computed(() => {
  const groups: Array<{ group: CanonicalNavGroup; label: string; items: NavContribution[] }> = []
  for (const g of NAV_GROUP_ORDER) {
    const items = navItems
      .filter(i => normalizeNavGroup(i.group) === g)
      .toSorted((a, b) => (a.order !== b.order ? a.order - b.order : a.id.localeCompare(b.id)))
    if (items.length > 0) {
      groups.push({ group: g, label: t(`shell.group.${g}`), items })
    }
  }
  return groups
})

function matchScoreForNavItem(item: NavContribution): number {
  const [targetPath = '/', targetQuery] = item.to.split('?')
  if (targetPath === '/') return route.path === '/' ? 1000 : 0
  if (targetQuery) {
    if (route.path !== targetPath) return 0
    const params = new URLSearchParams(targetQuery)
    for (const [k, v] of params.entries()) {
      const actual = route.query[k]
      if (Array.isArray(actual) ? !actual.includes(v) : actual !== v) return 0
    }
    return 2000 + targetPath.length
  }
  if (route.path === targetPath) return 1500 + targetPath.length
  if (route.path.startsWith(`${targetPath}/`)) return 1200 + targetPath.length
  if (item.matchPaths) {
    let best = 0
    for (const p of item.matchPaths) {
      if (route.path === p) best = Math.max(best, 1400 + p.length)
      else if (route.path.startsWith(`${p}/`)) best = Math.max(best, 1100 + p.length)
    }
    if (best > 0) return best
  }
  return 0
}

const activeNavMatch = computed(() => {
  let best: { group: { group: CanonicalNavGroup; label: string; items: NavContribution[] }; item: NavContribution; score: number } | null = null
  for (const group of groupedNav.value) {
    for (const item of group.items) {
      const score = matchScoreForNavItem(item)
      if (score > 0 && (!best || score > best.score)) {
        best = { group, item, score }
      }
    }
  }
  if (best) return best

  // Fallback: match by first route segment (e.g. /config/presets -> /config/node, /operations/* -> operations nav)
  const firstSegment = route.path.split('/').filter(Boolean)[0]
  if (!firstSegment) return null
  const prefix = `/${firstSegment}/`
  const exactPrefix = `/${firstSegment}`
  for (const group of groupedNav.value) {
    const fallbackItem = group.items.find((item) => {
      const [targetPath = '/'] = item.to.split('?')
      return targetPath === exactPrefix || targetPath.startsWith(prefix)
    })
    if (fallbackItem) {
      return { group, item: fallbackItem, score: 100 }
    }
  }
  return null
})

const activeGroup = computed(() => activeNavMatch.value?.group)
const activeNavItem = computed(() => activeNavMatch.value?.item)

const topbarCrumbs = computed<DkBreadcrumbItem[]>(() => {
  if (route.path.startsWith('/settings')) {
    return [{ label: t('shell.settings.title') }]
  }
  if (!activeGroup.value) return []
  if (!activeNavItem.value) return [{ label: activeGroup.value.label }]
  const groupLabel = activeGroup.value.label.trim()
  const itemLabel = t(activeNavItem.value.labelKey).trim()
  if (
    activeGroup.value.items.length === 1
    || groupLabel.toLowerCase() === itemLabel.toLowerCase()
  ) {
    return [{ label: itemLabel }]
  }
  return [{ label: groupLabel }, { label: itemLabel }]
})

const SETTINGS_PALETTE_SECTIONS = [
  { id: 'appearance', icon: 'palette' },
  { id: 'layout', icon: 'layout-grid' },
  { id: 'motion', icon: 'sparkles' },
  { id: 'language', icon: 'globe' },
  { id: 'preferences', icon: 'sliders' },
  { id: 'shortcuts', icon: 'keyboard' },
  { id: 'diagnostics', icon: 'activity' },
] as const

const paletteCommands = computed<DkPaletteCommand[]>(() => {
  const navByPath = new Map<string, NavContribution>()
  for (const item of navItems) {
    navByPath.set(item.to, item)
  }

  const coveredPaths = new Set<string>()
  const explicitCommands: DkPaletteCommand[] = commands.map((c) => {
    if (c.to) coveredPaths.add(c.to)
    const matchedNav = c.to ? navByPath.get(c.to) : undefined
    const groupLabel = c.subtitleKey
      ? t(c.subtitleKey)
      : matchedNav
        ? t(`shell.group.${normalizeNavGroup(matchedNav.group)}`)
        : undefined
    return {
      id: c.id,
      label: t(c.titleKey),
      group: groupLabel,
      icon: c.icon,
      keywords: c.keywords ? [...c.keywords] : undefined,
      shortcut: c.shortcut,
      highSec: c.requiresStepUp,
    }
  })

  const autoNavCommands: DkPaletteCommand[] = navItems
    .filter(item => !coveredPaths.has(item.to))
    .map(item => ({
      id: `nav:${item.id}`,
      label: t(item.labelKey),
      group: t(`shell.group.${normalizeNavGroup(item.group)}`),
      icon: item.icon,
      keywords: [item.group, item.id, ...item.to.split('/').filter(Boolean)],
    }))

  const actionCommands: DkPaletteCommand[] = [
    {
      id: 'action:toggle-theme',
      label: t('shell.toggleTheme'),
      group: t('shell.settings.groupConsole'),
      icon: auth.isDark.value ? 'sun' : 'moon',
      keywords: ['theme', 'dark', 'light', 'appearance'],
    },
    ...(auth.sudoModeOff.value
      ? []
      : [
          {
            id: 'action:toggle-step-up',
            label: auth.stepUpUnlocked.value ? t('shell.clickToLockHighSec') : t('auth.stepUpLocked'),
            group: t('shell.settings.groupConsole'),
            icon: auth.stepUpUnlocked.value ? 'lock' : 'unlock',
            keywords: ['sudo', 'unlock', 'lock', 'security', 'highsec'],
            highSec: !auth.stepUpUnlocked.value,
          },
        ]),
  ]

  return [
    ...explicitCommands,
    ...autoNavCommands,
    ...actionCommands,
    ...SETTINGS_PALETTE_SECTIONS.map(sec => ({
      id: `settings:${sec.id}`,
      label: `${t('shell.settings.title')} · ${t(`shell.settings.nav.${sec.id}`)}`,
      group: t('shell.settings.groupConsole'),
      icon: sec.icon,
      keywords: ['settings', sec.id],
    })),
  ]
})

async function onSelectCommand(cmd: DkPaletteCommand) {
  if (cmd.id === 'action:toggle-theme') {
    await onToggleTheme()
    return
  }
  if (cmd.id === 'action:toggle-step-up') {
    if (auth.stepUpUnlocked.value) await auth.lockStepUp()
    else await auth.promptStepUpUnlock()
    return
  }
  if (cmd.id.startsWith('nav:')) {
    const navId = cmd.id.slice('nav:'.length)
    const target = navItems.find(item => item.id === navId)
    if (target) await router.push(target.to)
    return
  }
  if (cmd.id.startsWith('settings:')) {
    const sec = cmd.id.slice('settings:'.length)
    await router.push(`/settings/${sec}`)
    return
  }
  const orig = commands.find(c => c.id === cmd.id)
  if (!orig) return
  if (orig.run) await orig.run()
  else if (orig.to) await router.push(orig.to)
}

function onQuickJump(query: string) {
  const refObj = parseEntityQuickJump(query)
  if (!refObj) return
  const resolved = resolveEntityPath(refObj)
  if (resolved) void router.push(resolved)
}

async function onToggleTheme() {
  await auth.updateVisualSettings({ themeType: auth.isDark.value ? 'light' : 'dark' })
}

async function onLocaleChange(next: string) {
  await auth.updateVisualSettings({ locale: next as 'zh-Hans' | 'en' })
}

async function onSignOut() {
  await auth.logout()
  await router.push('/login')
}

function jobKindLabel(kind: string): string {
  switch (kind) {
    case 'dns_tls_provision':
      return t('shell.jobs.dnsTlsProvision')
    case 'config_apply':
      return t('shell.jobs.configApply')
    case 'config_check':
      return t('shell.jobs.configCheck')
    case 'config_rollback':
      return t('shell.jobs.configRollback')
    case 'backup_restore':
      return t('shell.jobs.backupRestore')
    case 'setup_initialize':
      return t('shell.jobs.setupInitialize')
    case 'op_restart':
      return t('shell.jobs.opRestart')
    case 'op_reload':
      return t('shell.jobs.opReload')
    case 'op_start':
      return t('shell.jobs.opStart')
    case 'op_stop':
      return t('shell.jobs.opStop')
    case 'op_render':
      return t('shell.jobs.opRender')
    case 'self_update':
      return t('shell.jobs.selfUpdate')
    default:
      return kind
  }
}

const latestTrackedJob = computed(() => jobTracker.jobs.value[0] ?? null)

const hasVersionsRoute = computed(
  () =>
    navItems.some(i => i.to === '/operations/versions')
    || commands.some(c => c.to === '/operations/versions'),
)
const updateCheckQuery = useQuery({
  queryKey: ['nodectl', 'versions-check'],
  queryFn: () =>
    useApiClient().get<components['schemas']['UpdateCheckResponse']>('/versions/check'),
  enabled: computed(() => auth.authenticated.value && hasVersionsRoute.value),
  staleTime: 10 * 60 * 1000,
  retry: false,
})
const availableUpdateTag = computed(() =>
  updateCheckQuery.data.value?.update_available ? updateCheckQuery.data.value.latest_tag : null,
)
</script>

<template>
  <div
    class="dk-shell"
    :class="{
      'dk-shell--collapsed': sidebarCollapsed,
      'dk-shell--phone': phone,
      'dk-shell--drawer-open': mobileDrawerOpen,
    }"
  >
    <div
      v-if="mobileDrawerOpen"
      class="dk-nav-backdrop"
      aria-hidden="true"
      @click="shellUi.setMobileSidebar(false)"
    />
    <aside class="dk-sidebar" :aria-label="t('shell.navigation')">
      <DkNavItem
        tone="brand"
        :href="withBase('/')"
        label="nodectl Console"
        :compact="sidebarCollapsed"
        class="dk-sidebar__brand"
        @navigate="() => router.push('/')"
      >
        <span class="dk-sidebar__logo">
          <DkIcon name="server" :size="18" />
        </span>
        <div v-if="!sidebarCollapsed" class="dk-sidebar__brand-text">
          <span class="dk-sidebar__brand-title">nodectl <small>{{ CONSOLE_VERSION }}</small></span>
          <span class="dk-sidebar__brand-sub">{{ t('shell.brandSubtitle') }}</span>
        </div>
      </DkNavItem>

      <SidebarNavigation
        :label="t('shell.navigation')"
        :groups="groupedNav"
        :active-group="activeGroup?.group"
        :active-id="activeNavItem?.id"
        :compact="sidebarCollapsed"
      />

      <div class="dk-sidebar__footer">
        <DkNavItem
          v-if="availableUpdateTag && hasVersionsRoute"
          tone="sidebar"
          :href="withBase('/operations/versions')"
          :label="t('shell.updateAvailableBadge', { version: availableUpdateTag })"
          icon="download"
          :current="route.path === '/operations/versions'"
          :compact="sidebarCollapsed"
          @navigate="() => router.push('/operations/versions')"
        />
        <DkNavItem
          tone="sidebar"
          :href="withBase('/settings/appearance')"
          :label="t('shell.settings.title')"
          icon="sliders"
          :current="route.path.startsWith('/settings')"
          :compact="sidebarCollapsed"
          @navigate="() => router.push('/settings/appearance')"
        />
        <DkNavItem
          tone="sidebar"
          :href="withBase('/login')"
          :label="t('auth.signOut')"
          icon="log-out"
          :compact="sidebarCollapsed"
          @navigate="onSignOut"
        />
      </div>
    </aside>

    <div class="dk-workspace">
      <header class="dk-topbar" :class="{ 'dk-topbar--scrolled': topbarScrolled }">
        <div class="dk-topbar__left">
          <DkIconButton
            icon="panel-left"
            :label="t('shell.toggleSidebar')"
            @click="shellUi.toggleSidebar(narrow)"
          />
          <DkBreadcrumbs
            v-if="topbarCrumbs.length"
            :items="topbarCrumbs"
            :label="t('shell.navigation')"
          />
        </div>

        <div class="dk-topbar__right">
          <div v-if="latestTrackedJob" class="dk-topbar-job" role="status" aria-live="polite">
            <DkButton
              variant="tonal"
              size="sm"
              icon="activity"
              @click="router.push({ path: '/operations/jobs', query: { id: latestTrackedJob.id } })"
            >
              <span>{{ jobKindLabel(latestTrackedJob.kind) }}</span>
              <DkBadge
                :tone="latestTrackedJob.ok === true ? 'success' : latestTrackedJob.ok === false ? 'danger' : 'info'"
                size="sm"
              >
                {{ latestTrackedJob.ok === true ? t('shell.jobs.done') : latestTrackedJob.ok === false ? t('shell.jobs.failed') : t('shell.jobs.running') }}
              </DkBadge>
            </DkButton>
            <DkIconButton
              icon="x"
              size="sm"
              :label="t('shell.close')"
              @click="jobTracker.dismissJob(latestTrackedJob.id)"
            />
          </div>

          <DkSelect
            v-if="peerOptions.length > 1"
            appearance="compact"
            icon="network"
            :model-value="fleet.currentPeer.value"
            :options="peerOptions"
            :label="t('data.peerSelector')"
            @update:model-value="fleet.setActivePeer"
          />

          <DkButton
            variant="tonal"
            size="sm"
            icon="search"
            @click="shellUi.setPaletteOpen(true)"
          >
            <span>{{ t('shell.searchPlaceholder') }}</span>
            <DkKbd size="xs">{{ isMac ? '⌘ K' : 'Ctrl K' }}</DkKbd>
          </DkButton>

          <template v-if="!auth.sudoModeOff.value">
            <DkTooltip v-if="auth.stepUpUnlocked.value" :label="t('shell.clickToLockHighSec')">
              <DkButton
                variant="success"
                size="sm"
                icon="unlock"
                class="dk-tabular"
                @click="auth.lockStepUp()"
              >
                <span>{{ t('auth.stepUpActive', { seconds: auth.stepUpRemainingSeconds.value }) }}</span>
              </DkButton>
            </DkTooltip>
            <DkButton
              v-else
              variant="tonal"
              size="sm"
              icon="lock"
              @click="auth.promptStepUpUnlock()"
            >
              <span>{{ t('auth.stepUpLocked') }}</span>
            </DkButton>
          </template>

          <DkSelect
            appearance="compact"
            icon="globe"
            :model-value="locale"
            :options="localeOptions"
            :label="t('i18n.switchLanguage')"
            @update:model-value="onLocaleChange"
          />

          <DkIconButton
            data-dk-tool-trigger="appearance"
            :icon="auth.isDark.value ? 'sun' : 'moon'"
            :label="t('shell.toggleTheme')"
            @click="onToggleTheme"
          />
        </div>
      </header>

      <DkInsetCanvas>
        <slot />
      </DkInsetCanvas>
    </div>

    <DkCommandPalette
      v-model:open="shellUi.paletteOpen"
      :commands="paletteCommands"
      :label="t('shell.paletteLabel')"
      :execute-label="t('shell.paletteExecute')"
      :clear-label="t('shell.paletteClear')"
      :syntax-label="t('shell.paletteSyntax')"
      :can-quick-jump="q => Boolean(parseEntityQuickJump(q))"
      :empty-text="t('shell.paletteEmpty')"
      @select="onSelectCommand"
      @quick-jump="onQuickJump"
    />
    <ReauthModal />
    <StepUpModal />
  </div>
</template>

<style scoped>
.dk-shell {
  display: grid;
  grid-template-columns: 244px minmax(0, 1fr);
  min-height: 100dvh;
  background: var(--dk-surface-canvas);
  color: var(--md-sys-color-on-surface);
}
.dk-shell--collapsed {
  grid-template-columns: 74px minmax(0, 1fr);
}
.dk-sidebar {
  background: var(--dk-sidebar-surface);
  color: var(--dk-sidebar-on-surface);
  box-shadow: var(--dk-sidebar-shadow);
  display: flex;
  flex-direction: column;
  padding: 14px 10px 12px;
  gap: 12px;
  position: sticky;
  top: 0;
  height: 100dvh;
}
.dk-sidebar__brand {
  display: flex;
  align-items: center;
  gap: 10px;
}
.dk-sidebar__logo {
  width: 34px;
  height: 34px;
  flex-shrink: 0;
  border-radius: var(--dk-radius-md);
  display: grid;
  place-items: center;
  background: var(--dk-sidebar-logo-bg);
  color: var(--dk-sidebar-logo-fg);
}
.dk-sidebar__brand-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
}
.dk-sidebar__brand-title {
  font-size: var(--dk-text-lg);
  font-weight: 700;
}
.dk-sidebar__brand-title small {
  font-size: var(--dk-text-3xs);
  color: var(--dk-sidebar-brand-tag);
}
.dk-sidebar__brand-sub {
  font-size: var(--dk-text-2xs);
  color: var(--dk-sidebar-muted);
}
.dk-sidebar__footer {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-top: 10px;
  border-top: 1px solid color-mix(in srgb, var(--dk-sidebar-muted) 18%, transparent);
}
.dk-workspace {
  min-width: 0;
  display: flex;
  flex-direction: column;
  --dk-workspace-gutter: clamp(16px, 2.4vw, 36px);
}
.dk-topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 54px;
  padding: 8px var(--dk-workspace-gutter);
  background: var(--dk-surface-canvas);
  transition: box-shadow 180ms ease, background-color 180ms ease;
}
.dk-topbar--scrolled {
  background: color-mix(in srgb, var(--dk-surface-canvas) 88%, transparent);
  backdrop-filter: blur(12px);
  box-shadow: 0 1px 0 var(--md-sys-color-outline-variant);
}
.dk-topbar__left,
.dk-topbar__right {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.dk-topbar__right {
  flex-shrink: 0;
  white-space: nowrap;
}
.dk-topbar-job {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}
.dk-nav-backdrop {
  position: fixed;
  inset: 0;
  z-index: 39;
  background: rgba(0, 0, 0, 0.42);
  backdrop-filter: blur(2px);
}
.dk-shell--phone {
  grid-template-columns: minmax(0, 1fr);
}
.dk-shell--phone .dk-sidebar {
  position: fixed;
  inset: 0 auto 0 0;
  width: 260px;
  z-index: 40;
  transform: translateX(-100%);
  transition: transform 220ms cubic-bezier(0.2, 0, 0, 1);
}
.dk-shell--phone.dk-shell--drawer-open .dk-sidebar {
  transform: translateX(0);
}
</style>
