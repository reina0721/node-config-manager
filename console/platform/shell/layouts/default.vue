<script setup lang="ts">
import { parseEntityQuickJump, type NavContribution, type NavGroup } from '~/sdk'
import { ReauthModal, StepUpModal, useAuth } from '~/platform/auth'
import { useFleetContext } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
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

const route = useRoute()
const router = useRouter()
const shellUi = useShellUiStore()
const auth = useAuth()
const fleet = useFleetContext()
const { t, locale, supportedLocales, localeLabels } = useConsoleI18n()
const { navItems, commands, resolveEntityPath } = useConsoleKernel()

const localeOptions = supportedLocales.map(value => ({ value, label: localeLabels[value] }))
const peerOptions = computed(() => fleet.peerOptions.value.map(p => ({ value: p.id, label: p.label })))
const narrow = ref(false)
const topbarScrolled = ref(false)
const sidebarCollapsed = computed(() => (narrow.value ? !shellUi.mobileSidebarOpen : shellUi.sidebarCollapsed))

function syncTopbarScroll() {
  if (typeof window === 'undefined') return
  topbarScrolled.value = window.scrollY > 6
}

onMounted(() => {
  narrow.value = window.matchMedia('(max-width: 1024px)').matches
  window.addEventListener('scroll', syncTopbarScroll, { passive: true })
  syncTopbarScroll()
})
onBeforeUnmount(() => {
  window.removeEventListener('scroll', syncTopbarScroll)
})

const NAV_GROUP_ORDER: readonly NavGroup[] = [
  'workspace',
  'access',
  'traffic',
  'operations',
  'config',
  'system',
]

const groupedNav = computed(() => {
  const groups: Array<{ group: NavGroup; label: string; items: NavContribution[] }> = []
  for (const g of NAV_GROUP_ORDER) {
    const items = navItems.filter(i => i.group === g)
    if (items.length > 0) {
      groups.push({ group: g, label: t(`shell.group.${g}`), items })
    }
  }
  return groups
})

function isActiveRoute(to: string): boolean {
  if (to === '/') return route.path === '/'
  return route.path === to || route.path.startsWith(`${to}/`)
}

const activeGroup = computed(() =>
  groupedNav.value.find(group => group.items.some(item => isActiveRoute(item.to))),
)
const activeNavItem = computed(() => activeGroup.value?.items.find(item => isActiveRoute(item.to)))

const topbarCrumbs = computed<DkBreadcrumbItem[]>(() => {
  if (route.path.startsWith('/settings')) {
    return [{ label: t('shell.settings.title') }]
  }
  if (!activeGroup.value) return []
  return activeNavItem.value
    ? [{ label: activeGroup.value.label }, { label: t(activeNavItem.value.labelKey) }]
    : [{ label: activeGroup.value.label }]
})

const paletteCommands = computed<DkPaletteCommand[]>(() =>
  commands.map(c => ({
    id: c.id,
    label: t(c.titleKey),
    group: c.subtitleKey ? t(c.subtitleKey) : undefined,
    icon: c.icon,
    keywords: c.keywords ? [...c.keywords] : undefined,
    shortcut: c.shortcut,
    highSec: c.requiresStepUp,
  })),
)

async function onSelectCommand(cmd: DkPaletteCommand) {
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
</script>

<template>
  <div class="dk-shell" :class="{ 'dk-shell--collapsed': sidebarCollapsed }">
    <aside class="dk-sidebar" :aria-label="t('shell.navigation')">
      <DkNavItem
        tone="brand"
        href="/"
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
          tone="sidebar"
          href="/settings/appearance"
          :label="t('shell.settings.title')"
          icon="sliders"
          :active="route.path.startsWith('/settings')"
          :compact="sidebarCollapsed"
          @navigate="() => router.push('/settings/appearance')"
        />
        <DkNavItem
          tone="sidebar"
          href="/login"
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
            <DkKbd size="xs">Ctrl K</DkKbd>
          </DkButton>

          <DkTooltip v-if="auth.stepUpUnlocked.value" :label="t('shell.clickToLock')">
            <DkButton
              variant="success"
              size="sm"
              icon="unlock"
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

          <DkSelect
            appearance="compact"
            icon="globe"
            :model-value="locale"
            :options="localeOptions"
            :label="t('i18n.switchLanguage')"
            @update:model-value="onLocaleChange"
          />

          <DkIconButton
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
  padding-top: 8px;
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
}
.dk-topbar__left,
.dk-topbar__right {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
</style>
