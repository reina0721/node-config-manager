import { readWorkbenchPreferences, updateWorkbenchPreferences } from '~/ui'
import { defineStore } from 'pinia'

/** Ephemeral shell chrome state only — zero SDK or server cache imports. */
export const useShellUiStore = defineStore('nodectl-shell-ui', {
  state: () => ({
    sidebarCollapsed: readWorkbenchPreferences().sidebarCollapsed,
    mobileSidebarOpen: false,
    paletteOpen: false,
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
    setPaletteOpen(open: boolean) {
      this.paletteOpen = open
    },
    rememberWorkspaceRoute(fullPath: string) {
      if (!fullPath || fullPath.startsWith('/settings') || fullPath.startsWith('/login')) return
      this.lastWorkspaceRoute = fullPath
    },
  },
})
