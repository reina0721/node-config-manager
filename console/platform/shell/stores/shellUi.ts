import { readWorkbenchPreferences, updateWorkbenchPreferences } from '~/ui'
import { defineStore } from 'pinia'

/** Ephemeral shell chrome state only — zero SDK or server cache imports. */
export const useShellUiStore = defineStore('nodectl-shell-ui', {
  state: () => {
    const persistedCollapsed = readWorkbenchPreferences().sidebarCollapsed
    return {
      sidebarCollapsed: persistedCollapsed,
      userManuallyCollapsed: persistedCollapsed,
      mobileSidebarOpen: false,
      paletteOpen: false,
      diagnosticsOpen: false,
      lastWorkspaceRoute: '/',
    }
  },
  actions: {
    toggleSidebar(narrow = false) {
      if (narrow) {
        this.mobileSidebarOpen = !this.mobileSidebarOpen
      } else {
        this.sidebarCollapsed = !this.sidebarCollapsed
        this.userManuallyCollapsed = this.sidebarCollapsed
        updateWorkbenchPreferences({ sidebarCollapsed: this.sidebarCollapsed })
      }
    },
    setSidebarCollapsed(collapsed: boolean) {
      this.sidebarCollapsed = collapsed
      this.userManuallyCollapsed = collapsed
      updateWorkbenchPreferences({ sidebarCollapsed: collapsed })
    },
    autoExpandForDesktop() {
      this.mobileSidebarOpen = false
      if (!this.userManuallyCollapsed) {
        this.sidebarCollapsed = false
      }
    },
    setMobileSidebar(open: boolean) {
      this.mobileSidebarOpen = open
    },
    syncFromStorage() {
      const persisted = readWorkbenchPreferences().sidebarCollapsed
      this.sidebarCollapsed = persisted
      this.userManuallyCollapsed = persisted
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
