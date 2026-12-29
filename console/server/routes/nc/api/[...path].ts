import { defineEventHandler, getRequestURL, proxyRequest } from 'h3'

/**
 * Local development-only Nitro proxy forwarding `/nc/api/*` to the local `nodectl admin serve` daemon.
 * Never deployed to production: `pnpm run build` (`nuxt generate`) emits 100% pure static files
 * served by Nginx alongside the Rust loopback daemon.
 */
export default defineEventHandler((event) => {
  const config = useRuntimeConfig(event)
  const origin = String(config.backendOrigin || 'http://127.0.0.1:9080').replace(/\/$/, '')
  const url = getRequestURL(event)
  return proxyRequest(event, `${origin}${url.pathname}${url.search}`)
})
