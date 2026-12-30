import { defineNuxtRouteMiddleware, navigateTo } from '#app'
import { useAuth } from '../composables/useAuth.ts'

export default defineNuxtRouteMiddleware(async (to) => {
  const auth = useAuth()

  if (!auth.setupChecked.value) {
    await auth.fetchSetupStatus()
  }

  if (!auth.setupConfigured.value) {
    if (to.path !== '/setup') {
      return navigateTo('/setup')
    }
    return
  }

  if (to.path === '/setup') {
    return navigateTo('/')
  }

  if (!auth.initialized.value) {
    await auth.hydrateSession()
  }

  if (to.path === '/login') {
    if (auth.authenticated.value) {
      return navigateTo('/')
    }
    return
  }

  if (!auth.authenticated.value) {
    return navigateTo({ path: '/login', query: { redirect: to.fullPath } })
  }
})
