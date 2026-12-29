import { defineNuxtRouteMiddleware, navigateTo } from '#app'
import { useAuth } from '../composables/useAuth.ts'

function extractAndStripSetupClaim(): string | null {
  if (typeof window === 'undefined') return null
  const hash = window.location.hash || ''
  const match = hash.match(/^#claim=([0-9a-fA-F]{32,128})$/)
  if (!match?.[1]) return null
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
  return match[1]
}

export default defineNuxtRouteMiddleware(async (to) => {
  if (to.path === '/login') return
  const auth = useAuth()

  if (to.path === '/setup') {
    const claim = extractAndStripSetupClaim()
    if (claim) {
      try {
        await auth.redeemSetupClaim(claim)
      } catch {
        // Fall through to standard session/login handling if claim expired or was already consumed.
      }
    }
  }

  if (!auth.initialized.value) {
    await auth.hydrateSession()
  }
  if (!auth.authenticated.value) {
    return navigateTo({ path: '/login', query: { redirect: to.fullPath } })
  }
  if (!auth.setupChecked.value) {
    await auth.fetchSetupStatus()
  }
  if (!auth.setupConfigured.value && to.path !== '/setup') {
    return navigateTo('/setup')
  }
  if (auth.setupConfigured.value && to.path === '/setup') {
    return navigateTo('/')
  }
})
