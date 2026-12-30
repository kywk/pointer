import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createSSRApp, effectScope, nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { load } from './vite.mjs'

const { filenameFromDisposition } = await load('download.ts')
const { messageOf } = await load('useTask.ts')
const { recall, remember } = await load('recall.ts')
const { usePaged } = await load('usePaged.ts')
const { useFilters } = await load('useFilters.ts')
const { useSession } = await load('session.ts')
const { routes, scrollBehavior } = await load('routes.ts')
const { sections } = await load('navigation.ts')
const { pageMissing, preloadPages, recoverMissingPages } = await load('chunks.ts')

function browser(t, values) {
  const before = Object.fromEntries(Object.keys(values).map(name => [name, Object.getOwnPropertyDescriptor(globalThis, name)]))
  for (const [name, value] of Object.entries(values)) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value })
  t.after(() => {
    for (const [name, former] of Object.entries(before)) {
      if (former) Object.defineProperty(globalThis, name, former)
      else delete globalThis[name]
    }
  })
}

test('people never read the browser\'s own words about a failed request', () => {
  assert.equal(messageOf(new DOMException('signal timed out', 'TimeoutError')), '等候回應逾時，請稍後再試。')
  assert.equal(messageOf(new DOMException('aborted', 'AbortError')), '無法連線，請稍後再試。')
  assert.equal(messageOf(new SyntaxError('Unexpected token')), '無法連線，請稍後再試。')
  assert.equal(messageOf(Error('版本衝突')), '版本衝突')
})

test('a file keeps the name from the server but never a directory', () => {
  const name = header => filenameFromDisposition(header, 'fallback.md')
  assert.equal(name(null), 'fallback.md')
  assert.equal(name('attachment'), 'fallback.md')
  assert.equal(name('attachment; filename="report.pdf"'), 'report.pdf')
  assert.equal(name('attachment; filename=plain.json; size=3'), 'plain.json')
  assert.equal(name("attachment; filename=\"x.pdf\"; filename*=UTF-8''%E5%A0%B1%E5%91%8A.pdf"), '報告.pdf')
  assert.equal(name("attachment; filename*=UTF-8''%E5.pdf"), '%E5.pdf')
  assert.equal(name('attachment; filename="../../etc/passwd"'), 'passwd')
  assert.equal(name("attachment; filename*=UTF-8''..%2F..%2Fpasswd"), 'passwd')
})

test('what was seen belongs to one sign-in and is bounded', () => {
  const alice = {}, bob = {}
  remember(alice, 'alerts', 1)
  remember(undefined, 'alerts', 2)
  assert.equal(recall(alice, 'alerts'), 1)
  assert.equal(recall(bob, 'alerts'), undefined)
  assert.equal(recall(undefined, 'alerts'), undefined)
  for (let i = 0; i < 30; i++) remember(alice, 'list ' + i, i)
  assert.equal(recall(alice, 'alerts'), undefined)
  assert.equal(recall(alice, 'list 29'), 29)
})

test('returning to a list shows its rows at once and refreshes all of them', async t => {
  setActivePinia(createPinia())
  const session = useSession()
  session.user = { id: 1, name: 'A', roles: [], memberships: [] }
  const requests = []
  session.getPage = path => {
    const request = Promise.withResolvers()
    requests.push({ path, ...request })
    return request.promise
  }
  const open = () => {
    const scope = effectScope()
    t.after(() => scope.stop())
    return { scope, ...scope.run(() => usePaged('alerts', 2)) }
  }
  const first = open()
  let done = first.load({ state: 'open' })
  requests[0].resolve({ items: [1, 2], total: 3, nextCursor: 'c' })
  await done
  done = first.more()
  requests[1].resolve({ items: [3], total: 3, nextCursor: null })
  await done
  first.scope.stop()

  const again = open()
  done = again.load({ state: 'open' })
  assert.deepEqual(again.items.value, [1, 2, 3])
  assert.equal(again.busy.value, true)
  assert.equal(requests[2].path, 'alerts?limit=3&state=open')
  requests[2].resolve({ items: [2, 3], total: 2, nextCursor: null })
  await done
  assert.deepEqual(again.items.value, [2, 3])

  const other = open()
  other.load({ state: 'closed' })
  assert.deepEqual(other.items.value, [])
  session.user = { id: 2, name: 'B', roles: [], memberships: [] }
  const stranger = open()
  stranger.load({ state: 'open' })
  assert.deepEqual(stranger.items.value, [])
})

test('filters follow the address, omit defaults and keep unrelated conditions', async () => {
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/alerts', component: {} }] })
  await router.push('/alerts?service=7&mine=1')
  let filters
  const app = createSSRApp({ render: () => null })
  app.use(router)
  app.runWithContext(() => { filters = effectScope().run(() => useFilters(['q', 'state', 'mine'], { state: 'active' })) })
  assert.deepEqual({ ...filters.form }, { q: '', state: 'active', mine: '1' })
  assert.equal(filters.filtered.value, true)
  Object.assign(filters.form, { q: 'CVE', mine: '' })
  await filters.apply()
  assert.deepEqual(router.currentRoute.value.query, { service: '7', q: 'CVE' })
  filters.form.state = 'all'
  await filters.apply()
  assert.deepEqual(router.currentRoute.value.query, { service: '7', q: 'CVE', state: 'all' })
  await router.push('/alerts')
  await nextTick()
  assert.deepEqual({ ...filters.form }, { q: '', state: 'active', mine: '' })
  assert.equal(filters.filtered.value, false)
})

test('every navigation entry has a page with the same section and access rule', () => {
  const pages = createRouter({ history: createMemoryHistory(), routes })
  for (const section of sections) {
    for (const page of section.pages) {
      const { matched, meta } = pages.resolve(page.to)
      assert.equal(matched.length, 1, page.to)
      assert.equal(meta.section, section.id, page.to)
      assert.equal(meta.admin, page.admin, page.to)
    }
  }
  assert.deepEqual(scrollBehavior({ path: '/a' }, { path: '/b' }, null), { top: 0 })
  assert.equal(scrollBehavior({ path: '/a' }, { path: '/a' }, null), undefined)
  assert.deepEqual(scrollBehavior({ path: '/a' }, { path: '/b' }, { top: 9 }), { top: 9 })
})

test('a page removed by an update reloads once, then says so', async t => {
  const stored = new Map()
  browser(t, {
    navigator: { onLine: true },
    sessionStorage: { getItem: key => stored.get(key) ?? null, setItem: (key, value) => stored.set(key, value) },
  })
  let failure = TypeError('Failed to fetch dynamically imported module: /assets/Old.js')
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/', component: {} }, { path: '/alerts', component: () => Promise.reject(failure) }, { path: '/news', component: {} }] })
  const reloads = []
  recoverMissingPages(router, to => reloads.push(to.fullPath))
  await router.push('/')
  await assert.rejects(router.push('/alerts?mine=1'))
  assert.deepEqual(reloads, ['/alerts?mine=1'])
  assert.equal(pageMissing.value, false)
  await assert.rejects(router.push('/alerts'))
  assert.equal(reloads.length, 1)
  assert.equal(pageMissing.value, true)
  await router.push('/news')
  assert.equal(pageMissing.value, false)

  stored.clear()
  navigator.onLine = false
  await assert.rejects(router.push('/alerts'))
  assert.equal(reloads.length, 1)
  assert.equal(pageMissing.value, true)
  await router.push('/')
  navigator.onLine = true
  failure = Error('a fault of the page itself')
  await assert.rejects(router.push('/alerts'))
  assert.equal(reloads.length, 1)
})

test('pointing at a link loads the code of its page and nothing else', t => {
  browser(t, { location: { origin: 'https://pointer.example' } })
  const loaded = []
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/alerts/:id', component: () => { loaded.push('alert'); return Promise.reject(Error('offline')) } },
    { path: '/:rest(.*)*', redirect: '/' }, { path: '/', component: () => { loaded.push('home'); return Promise.resolve({}) } }] })
  const listeners = {}
  preloadPages(router, { addEventListener: (name, listener) => { listeners[name] = listener } })
  const point = (link, name = 'pointerover') => listeners[name]({ target: { closest: () => link } })
  const link = { origin: 'https://pointer.example', target: '', hash: '', pathname: '/alerts/3' }
  point(link)
  point({ ...link, pathname: '/demo/', hash: '#/alerts/3' }, 'focusin')
  assert.deepEqual(loaded, ['alert', 'alert'])
  point(null)
  point({ ...link, origin: 'https://elsewhere.example' })
  point({ ...link, target: '_blank' })
  point({ ...link, pathname: '/api/v1/oidc/start' })
  assert.equal(loaded.length, 2)
})
