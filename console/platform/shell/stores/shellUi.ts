import { readWorkbenchPreferences, updateWorkbenchPreferences } from '~/ui'
import { defineStore } from 'pinia'

const SIDEBAR_COLLAPSED_STORAGE_KEY = 'nodectl.sidebarCollapsed'

function readPersistedSidebarState(): { collapsed: boolean; explicit: boolean } {
  if (typeof window !== 'undefined') {
    try {
      const raw = window.localStorage.getItem(SIDEBAR_COLLAPSED_STORAGE_KEY)
      if (raw === 'true' || raw === 'false') {
        return { collapsed: raw === 'true', explicit: true }
      }
    } catch {
      // Ignore storage access errors (private mode / restricted context)
    }
  }
  const wbCollapsed = readWorkbenchPreferences().sidebarCollapsed
  return { collapsed: wbCollapsed, explicit: wbCollapsed }
}

function writePersistedSidebarState(collapsed: boolean): void {
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(SIDEBAR_COLLAPSED_STORAGE_KEY, collapsed ? 'true' : 'false')
    } catch {
      // Ignore storage write errors
    }
  }
  updateWorkbenchPreferences({ sidebarCollapsed: collapsed })
}

/** Ephemeral shell chrome state only — zero SDK or server cache imports. */
export const useShellUiStore = defineStore('nodectl-shell-ui', {
  state: () => {
    const persisted = readPersistedSidebarState()
    return {
      sidebarCollapsed: persisted.collapsed,
      userManuallyCollapsed: persisted.collapsed,
      hasExplicitSidebarPref: persisted.explicit,
      mobileSidebarOpen: false,
      paletteOpen: false,
      diagnosticsOpen: false,
      lastWorkspaceRoute: '/',
    }
  },
  actions: {
    toggleSidebar(phone = false) {
      if (phone) {
        this.mobileSidebarOpen = !this.mobileSidebarOpen
      } else {
        this.sidebarCollapsed = !this.sidebarCollapsed
        this.userManuallyCollapsed = this.sidebarCollapsed
        this.hasExplicitSidebarPref = true
        writePersistedSidebarState(this.sidebarCollapsed)
      }
    },
    setSidebarCollapsed(collapsed: boolean) {
      this.sidebarCollapsed = collapsed
      this.userManuallyCollapsed = collapsed
      this.hasExplicitSidebarPref = true
      writePersistedSidebarState(collapsed)
    },
    autoCollapseForNarrow() {
      if (!this.hasExplicitSidebarPref) {
        this.sidebarCollapsed = true
      }
    },
    autoExpandForDesktop() {
      this.mobileSidebarOpen = false
      if (!this.hasExplicitSidebarPref && !this.userManuallyCollapsed) {
        this.sidebarCollapsed = false
      }
    },
    setMobileSidebar(open: boolean) {
      this.mobileSidebarOpen = open
    },
    syncFromStorage() {
      const persisted = readPersistedSidebarState()
      this.sidebarCollapsed = persisted.collapsed
      this.userManuallyCollapsed = persisted.collapsed
      this.hasExplicitSidebarPref = persisted.explicit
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
