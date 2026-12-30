import { readWorkbenchPreferences, updateWorkbenchPreferences } from '~/ui'
import { defineStore } from 'pinia'

/** Ephemeral shell chrome state only — zero SDK or server cache imports. */
export const useShellUiStore = defineStore('nodectl-shell-ui', {
  state: () => ({
    sidebarCollapsed: readWorkbenchPreferences().sidebarCollapsed,
    mobileSidebarOpen: false,
    paletteOpen: false,
    diagnosticsOpen: false,
    lastWorkspaceRoute: '/',
  }),
  actions: {
    toggleSidebar(narrow = false) {
      if (narrow) {
        this.mobileSidebarOpen = !this.mobileSidebarOpen
      } else {
        this.sidebarCollapsed = !this.sidebarCollapsed
        updateWorkbenchPreferences({ sidebarCollapsed: this.sidebarCollapsed })
      }
    },
    setSidebarCollapsed(collapsed: boolean) {
      this.sidebarCollapsed = collapsed
      updateWorkbenchPreferences({ sidebarCollapsed: collapsed })
    },
    setMobileSidebar(open: boolean) {
      this.mobileSidebarOpen = open
    },
    syncFromStorage() {
      this.sidebarCollapsed = readWorkbenchPreferences().sidebarCollapsed
    },
    setPaletteOpen(open: boolean) {
      this.paletteOpen = open
    },
    setDiagnosticsOpen(open: boolean) {
      this.diagnosticsOpen = open
    },
    rememberWorkspaceRoute(fullPath: string) {
      if (!fullPath || fullPath.startsWith('/settings') || fullPath.startsWith('/login') || fullPath.startsWith('/setup')) {
        return
      }
      this.lastWorkspaceRoute = fullPath
    },
  },
})
