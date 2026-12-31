export { SUPPORTED_LOCALES, type SupportedLocale } from '~/ui/tokens/types.ts'

export type ConsoleLocale = 'zh-Hans' | 'en'
export const CONSOLE_LOCALES: readonly ConsoleLocale[] = ['zh-Hans', 'en'] as const

export type EntityRef =
  | { readonly kind: 'release'; readonly releaseId: string }
  | { readonly kind: 'job'; readonly jobId: string }
  | { readonly kind: 'peer'; readonly peerId: string }
  | { readonly kind: 'client'; readonly clientId: string }
  | { readonly kind: 'preset'; readonly presetId: string }
  | { readonly kind: 'host'; readonly hostId: string }
  | { readonly kind: 'inbound'; readonly inboundId: string }

export function parseEntityQuickJump(input: string): EntityRef | null {
  const value = input.trim()
  const rel = /^rel:([a-f0-9]{8,64})$/i.exec(value)
  if (rel?.[1]) return { kind: 'release', releaseId: rel[1] }
  const job = /^job:([a-f0-9]{8,64})$/i.exec(value)
  if (job?.[1]) return { kind: 'job', jobId: job[1] }
  const peer = /^peer:([a-zA-Z0-9_-]+)$/i.exec(value)
  if (peer?.[1]) return { kind: 'peer', peerId: peer[1] }
  const preset = /^preset:([a-z0-9_-]+)$/i.exec(value)
  if (preset?.[1]) return { kind: 'preset', presetId: preset[1] }
  const host = /^host:([a-f0-9-]{8,64})$/i.exec(value)
  if (host?.[1]) return { kind: 'host', hostId: host[1] }
  const inbound = /^inbound:([a-zA-Z0-9_-]{2,64})$/i.exec(value)
  if (inbound?.[1]) return { kind: 'inbound', inboundId: inbound[1] }
  return null
}

export type HostProfile = 'console'
export type CapabilityRef = `${string}@${number}`

export interface ExtensionPointSpec {
  readonly id: `${string}@${number}`
  readonly owner: string
  readonly description: string
}

export type NavGroup =
  | 'workspace'
  | 'proxy'
  | 'infra'
  | 'access'
  | 'traffic'
  | 'operations'
  | 'config'
  | 'system'

export interface NavContribution {
  readonly id: string
  readonly group: NavGroup
  readonly labelKey: string
  readonly icon: string
  readonly to: string
  readonly order: number
  readonly matchPaths?: readonly string[]
  readonly requiresStepUp?: boolean
}

export interface CommandContribution {
  readonly id: string
  readonly titleKey: string
  readonly subtitleKey?: string
  readonly keywords?: readonly string[]
  readonly icon?: string
  readonly to?: string
  readonly shortcut?: string
  readonly requiresStepUp?: boolean
  readonly run?: () => void | Promise<void>
}

export interface DashboardWidgetContribution {
  readonly id: string
  readonly slot: 'overview.kpi.cards@1' | 'overview.health.probes@1' | 'overview.quick-actions@1'
  readonly order: number
  readonly component: () => Promise<{ default: unknown }>
}

export interface SlotContribution<TPointId extends `${string}@${number}` = `${string}@${number}`> {
  readonly id: string
  readonly pointId: TPointId
  readonly order: number
  readonly titleKey?: string
  readonly component: () => Promise<{ default: unknown }>
  readonly when?: (context: Readonly<Record<string, unknown>>) => boolean
}

export interface EntityRouteContribution {
  readonly kind: EntityRef['kind']
  readonly resolve: (ref: EntityRef) => string | null
}

export interface ExtensionManifest {
  readonly id: string
  readonly version: string
  readonly hosts: readonly HostProfile[]
  readonly requiresCapabilities?: readonly CapabilityRef[]
  readonly providesCapabilities?: readonly CapabilityRef[]
  readonly entityRoutes?: readonly EntityRouteContribution[]
  readonly contributions?: {
    readonly nav?: () => Promise<readonly NavContribution[]>
    readonly commands?: () => Promise<readonly CommandContribution[]>
    readonly widgets?: () => Promise<readonly DashboardWidgetContribution[]>
    readonly slots?: () => Promise<readonly SlotContribution[]>
  }
}

export const CONSOLE_EXTENSION_POINTS = {
  OVERVIEW_KPI_CARDS: {
    id: 'overview.kpi.cards@1',
    owner: 'domain.overview',
    description: '4-column elevated KPI summary cards on the Overview dashboard',
  },
  OVERVIEW_HEALTH_PROBES: {
    id: 'overview.health.probes@1',
    owner: 'domain.overview',
    description: 'Node health, systemd readiness, and preset status rows',
  },
  OVERVIEW_QUICK_ACTIONS: {
    id: 'overview.quick-actions@1',
    owner: 'domain.overview',
    description: 'Tonal operational action triggers inside Overview',
  },
  SHELL_TOPBAR_ACTIONS: {
    id: 'shell.topbar.actions@1',
    owner: 'platform.shell',
    description: 'Contextual actions mounted in the top bar',
  },
} as const satisfies Record<string, ExtensionPointSpec>
