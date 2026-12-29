import { onBeforeUnmount, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useShellUiStore } from '../stores/shellUi.ts'

const openLayer = '[data-state="open"]:is([role="dialog"],[role="alertdialog"],[role="menu"],[role="listbox"])'

function hasOpenLayer(event: KeyboardEvent) {
  return Boolean(document.querySelector(openLayer)) || event.composedPath().some(node =>
    node instanceof HTMLElement && node.matches('[aria-expanded="true"][aria-haspopup="listbox"]'),
  )
}

export function isWorkspaceShortcut(event: KeyboardEvent): boolean {
  if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.ctrlKey || event.metaKey) return false
  if (hasOpenLayer(event)) return false
  return !event.composedPath().some(node => node instanceof HTMLElement && (
    node.isContentEditable || node.matches('input,textarea,select,button,a[href],[role="button"],[role="combobox"],[role="spinbutton"],[role="tab"],[role="menuitem"],[role="switch"],[role="checkbox"],[role="radio"]')
  ))
}

export function useShellShortcuts() {
  const shellUi = useShellUiStore()
  const route = useRoute()
  const router = useRouter()

  const onKeydown = (ev: KeyboardEvent) => {
    if (ev.defaultPrevented || ev.isComposing || ev.keyCode === 229 || ev.repeat || ev.altKey) return
    if (ev.key === '/' && !ev.metaKey && !ev.ctrlKey && !ev.altKey && !shellUi.mobileSidebarOpen) {
      const editing = ev.composedPath().some(node => node instanceof HTMLElement && (
        node.isContentEditable || node.matches('input, textarea, select, [role="combobox"], [role="menu"]')
      ))
      if (editing || hasOpenLayer(ev)) return
      const field = Array.from(document.querySelectorAll<HTMLElement>('main [data-dk-search] input:not([disabled], [readonly])'))
        .find(el => el.checkVisibility())
      if (field) {
        ev.preventDefault()
        field.focus()
      }
    } else if ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && ev.key.toLowerCase() === 'k') {
      ev.preventDefault()
      if (shellUi.paletteOpen || !hasOpenLayer(ev)) shellUi.setPaletteOpen(!shellUi.paletteOpen)
    } else if ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && ev.key === ',') {
      if (hasOpenLayer(ev)) return
      ev.preventDefault()
      if (route.path.startsWith('/settings')) {
        void router.push(shellUi.lastWorkspaceRoute || '/')
      } else {
        shellUi.rememberWorkspaceRoute(route.fullPath)
        void router.push('/settings/appearance')
      }
    } else if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && ev.key.toLowerCase() === 'd') {
      if (hasOpenLayer(ev)) return
      ev.preventDefault()
      if (route.path === '/settings/diagnostics') {
        void router.push(shellUi.lastWorkspaceRoute || '/')
      } else {
        shellUi.rememberWorkspaceRoute(route.fullPath)
        void router.push('/settings/diagnostics')
      }
    }
  }

  onMounted(() => {
    window.addEventListener('keydown', onKeydown)
  })

  onBeforeUnmount(() => {
    window.removeEventListener('keydown', onKeydown)
  })
}
