export { default as DkExtensionSlot } from './components/DkExtensionSlot.vue'
export { useOverlaySafetyGuard } from './composables/useOverlaySafetyGuard.ts'
export { isWorkspaceShortcut, useShellShortcuts } from './composables/useShortcuts.ts'
export {
  bootDomainRegistry,
  getDiagnostics,
  reportSlotFault,
  resetDomainRegistryForTest,
  resolveEntityPath,
  resolveSlotContributions,
  useConsoleKernel,
  type ExtensionDiagnosticEntry,
  type RegisteredSlotContribution,
  type RegistryDiagnosticsSnapshot,
} from './registry.ts'
export { useShellUiStore } from './stores/shellUi.ts'
