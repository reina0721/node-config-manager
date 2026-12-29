import { defineNuxtRouteMiddleware, navigateTo } from '#app'
import { useAuth } from '../composables/useAuth.ts'

export default defineNuxtRouteMiddleware(async (to) => {
  if (to.path === '/login') return
  const auth = useAuth()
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
