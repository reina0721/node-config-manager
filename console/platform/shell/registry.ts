import {
  CONSOLE_EXTENSION_POINTS,
  type CapabilityRef,
  type CommandContribution,
  type EntityRef,
  type EntityRouteContribution,
  type ExtensionManifest,
  type NavContribution,
} from '~/sdk'
import { reactive } from 'vue'

export interface RegisteredSlotContribution<TComponent = unknown> {
  readonly id: string
  readonly owner: string
  readonly pointId: `${string}@${number}`
  readonly order: number
  readonly titleKey?: string
  readonly component: () => Promise<{ default: TComponent }>
  readonly when?: (context: Readonly<Record<string, unknown>>) => boolean
}

export interface ExtensionDiagnosticEntry {
  readonly id: string
  readonly version: string
  readonly state: 'ready' | 'degraded'
  readonly errorSummary?: string
  readonly provides: readonly CapabilityRef[]
  readonly requires: readonly CapabilityRef[]
}

export interface RegistryDiagnosticsSnapshot {
  readonly hostProfile: 'console'
  readonly state: 'bound' | 'ready' | 'degraded'
  readonly initOrder: readonly string[]
  readonly extensions: readonly ExtensionDiagnosticEntry[]
  readonly extensionPoints: readonly {
    readonly id: string
    readonly owner: string
    readonly contributionCount: number
  }[]
  readonly degradedSlots: readonly {
    readonly pointId: string
    readonly contributionId: string
    readonly owner: string
    readonly errorSummary: string
  }[]
}

const slotContributions = new Map<string, RegisteredSlotContribution[]>()
const degradedSlots = new Map<string, { pointId: string; contributionId: string; owner: string; errorSummary: string }>()
const registeredDomains = new Map<string, ExtensionDiagnosticEntry>()

export interface DomainRegistryRuntime {
  readonly navItems: NavContribution[]
  readonly commands: CommandContribution[]
  readonly entityRoutes: EntityRouteContribution[]
  initialized: boolean
}

const runtime: DomainRegistryRuntime = reactive({
  navItems: [] as NavContribution[],
  commands: [] as CommandContribution[],
  entityRoutes: [] as EntityRouteContribution[],
  initialized: false,
}) as DomainRegistryRuntime

function addSlotContribution(contribution: RegisteredSlotContribution): void {
  const list = slotContributions.get(contribution.pointId) ?? []
  if (list.some(item => item.id === contribution.id)) return
  list.push(contribution)
  list.sort((a, b) => (a.order !== b.order ? a.order - b.order : a.id.localeCompare(b.id)))
  slotContributions.set(contribution.pointId, list)
}

export function reportSlotFault(pointId: string, contributionId: string, owner: string, err: unknown): void {
  const summary = err instanceof Error ? err.message : String(err)
  degradedSlots.set(`${pointId}::${contributionId}`, {
    pointId,
    contributionId,
    owner,
    errorSummary: summary.slice(0, 240),
  })
}

export function resolveSlotContributions<TComponent = unknown>(
  pointId: `${string}@${number}`,
  context: Readonly<Record<string, unknown>> = {},
): readonly RegisteredSlotContribution<TComponent>[] {
  const raw = (slotContributions.get(pointId) ?? []) as RegisteredSlotContribution<TComponent>[]
  const frozenCtx = Object.freeze({ ...context })
  return raw.filter((item) => {
    if (item.when) {
      try {
        return item.when(frozenCtx)
      } catch (err) {
        reportSlotFault(pointId, item.id, item.owner, err)
        return false
      }
    }
    return true
  })
}

let bootPromise: Promise<DomainRegistryRuntime> | null = null

export async function bootDomainRegistry(manifests: readonly ExtensionManifest[]): Promise<DomainRegistryRuntime> {
  if (runtime.initialized) return runtime
  if (bootPromise) return bootPromise

  bootPromise = (async () => {
    const loaded = await Promise.all(
      manifests.map(async (manifest) => {
        try {
          const [nav, commands, widgets, slots] = await Promise.all([
            manifest.contributions?.nav ? manifest.contributions.nav() : Promise.resolve([] as const),
            manifest.contributions?.commands ? manifest.contributions.commands() : Promise.resolve([] as const),
            manifest.contributions?.widgets ? manifest.contributions.widgets() : Promise.resolve([] as const),
            manifest.contributions?.slots ? manifest.contributions.slots() : Promise.resolve([] as const),
          ])
          return { manifest, ok: true as const, nav, commands, widgets, slots }
        } catch (err) {
          return { manifest, ok: false as const, err }
        }
      }),
    )

    for (const item of loaded) {
      const { manifest } = item
      if (!item.ok) {
        registeredDomains.set(manifest.id, {
          id: manifest.id,
          version: manifest.version,
          state: 'degraded',
          errorSummary: (item.err instanceof Error ? item.err.message : String(item.err)).slice(0, 240),
          provides: manifest.providesCapabilities ?? [],
          requires: manifest.requiresCapabilities ?? [],
        })
        continue
      }
      if (manifest.entityRoutes) runtime.entityRoutes.push(...manifest.entityRoutes)
      if (item.nav.length > 0) runtime.navItems.push(...item.nav)
      if (item.commands.length > 0) runtime.commands.push(...item.commands)
      for (const w of item.widgets) {
        addSlotContribution({ id: w.id, owner: manifest.id, pointId: w.slot, order: w.order, component: w.component })
      }
      for (const s of item.slots) {
        addSlotContribution({
          id: s.id,
          owner: manifest.id,
          pointId: s.pointId,
          order: s.order,
          titleKey: s.titleKey,
          component: s.component,
          when: s.when,
        })
      }
      registeredDomains.set(manifest.id, {
        id: manifest.id,
        version: manifest.version,
        state: 'ready',
        provides: manifest.providesCapabilities ?? [],
        requires: manifest.requiresCapabilities ?? [],
      })
    }

    runtime.navItems.sort((a, b) => (a.order !== b.order ? a.order - b.order : a.id.localeCompare(b.id)))
    runtime.initialized = true
    return runtime
  })().finally(() => {
    bootPromise = null
  })

  return bootPromise
}

export function resolveEntityPath(ref: EntityRef): string | null {
  for (const route of runtime.entityRoutes) {
    if (route.kind === ref.kind) {
      const resolved = route.resolve(ref)
      if (resolved) return resolved
    }
  }
  return null
}

export function getDiagnostics(): RegistryDiagnosticsSnapshot {
  const extensions = [...registeredDomains.values()].toSorted((a, b) => a.id.localeCompare(b.id))
  const knownPoints = new Map<string, string>(
    Object.values(CONSOLE_EXTENSION_POINTS).map(pt => [pt.id, pt.owner]),
  )
  const allPointIds = new Set<string>([...knownPoints.keys(), ...slotContributions.keys()])
  const extensionPoints = [...allPointIds].toSorted().map(id => ({
    id,
    owner: knownPoints.get(id) ?? 'unregistered',
    contributionCount: slotContributions.get(id)?.length ?? 0,
  }))
  const anyDegraded = extensions.some(e => e.state === 'degraded') || degradedSlots.size > 0
  return Object.freeze({
    hostProfile: 'console',
    state: !runtime.initialized ? 'bound' : anyDegraded ? 'degraded' : 'ready',
    initOrder: [...registeredDomains.keys()],
    extensions,
    extensionPoints,
    degradedSlots: [...degradedSlots.values()],
  })
}

export function resetDomainRegistryForTest(): void {
  bootPromise = null
  slotContributions.clear()
  degradedSlots.clear()
  registeredDomains.clear()
  runtime.navItems.length = 0
  runtime.commands.length = 0
  runtime.entityRoutes.length = 0
  runtime.initialized = false
}

export function useConsoleKernel() {
  return {
    runtime,
    navItems: runtime.navItems,
    commands: runtime.commands,
    resolveSlotContributions,
    reportSlotFault,
    resolveEntityPath,
    getDiagnostics,
  }
}
