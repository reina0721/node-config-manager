<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { parseEntityQuickJump, type NavContribution, type NavGroup } from '~/sdk'
import { useAuth } from '~/platform/auth'
import { useConsoleI18n } from '~/platform/i18n'
import { DkCommandPalette, useToast, type DkPaletteCommand } from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useConsoleKernel } from '../registry.ts'
import { useShellUiStore } from '../stores/shellUi.ts'

const router = useRouter()
const queryClient = useQueryClient()
const auth = useAuth()
const toast = useToast()
const shellUi = useShellUiStore()
const { t, locale } = useConsoleI18n()
const { navItems, commands, resolveEntityPath } = useConsoleKernel()

function normalizeNavGroup(group: NavGroup): 'workspace' | 'proxy' | 'infra' {
  if (group === 'workspace') return 'workspace'
  if (group === 'proxy' || group === 'access' || group === 'traffic') return 'proxy'
  return 'infra'
}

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
      group: t('shell.paletteQuickActions'),
      icon: auth.isDark.value ? 'sun' : 'moon',
      keywords: ['theme', 'dark', 'light', 'appearance', '主题', '浅色', '深色'],
    },
    {
      id: 'action:toggle-language',
      label: t('shell.toggleLanguage'),
      group: t('shell.paletteQuickActions'),
      icon: 'globe',
      keywords: ['language', 'locale', 'i18n', 'english', 'chinese', '语言', '中文', '英文'],
    },
    {
      id: 'action:refresh-page',
      label: t('shell.refreshCurrentPage'),
      group: t('shell.paletteQuickActions'),
      icon: 'refresh-cw',
      keywords: ['refresh', 'reload', 'refetch', '刷新', '重新加载'],
    },
    ...(auth.sudoModeOff.value
      ? []
      : [
          {
            id: 'action:toggle-step-up',
            label: auth.stepUpUnlocked.value ? t('shell.clickToLockHighSec') : t('auth.stepUpLocked'),
            group: t('shell.paletteQuickActions'),
            icon: auth.stepUpUnlocked.value ? 'lock' : 'unlock',
            keywords: ['sudo', 'unlock', 'lock', 'security', 'highsec', '高危', '解锁'],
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
      keywords: ['settings', sec.id, '设置', '外观'],
    })),
  ]
})

async function onSelectCommand(cmd: DkPaletteCommand) {
  if (cmd.id === 'action:toggle-theme') {
    await auth.updateVisualSettings({ themeType: auth.isDark.value ? 'light' : 'dark' })
    return
  }
  if (cmd.id === 'action:toggle-language') {
    const nextLocale = locale.value === 'zh-Hans' ? 'en' : 'zh-Hans'
    await auth.updateVisualSettings({ locale: nextLocale })
    return
  }
  if (cmd.id === 'action:refresh-page') {
    await queryClient.invalidateQueries({ refetchType: 'active' })
    toast.success(t('shell.refreshCurrentPageToast'))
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
</script>

<template>
  <DkCommandPalette
    v-model:open="shellUi.paletteOpen"
    :commands="paletteCommands"
    :label="t('shell.paletteLabel')"
    :placeholder="t('shell.searchPlaceholder')"
    :execute-label="t('shell.paletteExecute')"
    :clear-label="t('shell.paletteClear')"
    :syntax-label="t('shell.paletteSyntax')"
    :can-quick-jump="q => Boolean(parseEntityQuickJump(q))"
    :empty-text="t('shell.paletteEmpty')"
    @select="onSelectCommand"
    @quick-jump="onQuickJump"
  />
</template>
