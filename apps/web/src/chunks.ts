import { shallowRef } from 'vue'
import type { RouteLocationNormalized, Router } from 'vue-router'

const RETRY_KEY = 'pointer.reloaded'
const RETRY_PAUSE = 30000
const missing = /dynamically imported module|importing a module script failed|unable to preload css/i

// True while a page could not be loaded and reloading did not help.
export const pageMissing = shallowRef(false)

// An update removes the files that an open tab still names. Loading the wanted
// address anew brings the current ones. Without a network, or right after such
// an attempt, the page stays and says so.
export function recoverMissingPages(router: Router, reload = (to: RouteLocationNormalized) => location.assign(to.fullPath)) {
  router.onError((error, to) => {
    if (!missing.test(String(error?.message))) return
    let last = 0
    try { last = Number(sessionStorage.getItem(RETRY_KEY)) } catch { last = Date.now() }
    if (navigator.onLine === false || Date.now() - last < RETRY_PAUSE) {
      pageMissing.value = true
      return
    }
    try { sessionStorage.setItem(RETRY_KEY, String(Date.now())) } catch { /* Checked above. */ }
    reload(to)
  })
  router.afterEach((_to, _from, failure) => { if (!failure) pageMissing.value = false })
}

type Lazy = () => Promise<unknown>

// Loads the code of a page once somebody points at or focuses a link to it.
export function preloadPages(router: Router, root: Document = document) {
  function preload(event: Event) {
    const link = (event.target as Element | null)?.closest?.('a[href]') as HTMLAnchorElement | null
    if (!link || link.origin !== location.origin || link.target) return
    const path = link.hash.startsWith('#/') ? link.hash.slice(1) : link.pathname
    if (path.startsWith('/api/')) return
    for (const record of router.resolve(path).matched) {
      const page = record.components?.default
      if (typeof page === 'function') (page as Lazy)().catch(() => {})
    }
  }
  root.addEventListener('pointerover', preload, { passive: true })
  root.addEventListener('focusin', preload)
}
