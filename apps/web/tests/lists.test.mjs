import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createServer } from 'vite'
import { effectScope } from 'vue'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())
const { usePaged } = await vite.ssrLoadModule('/src/usePaged.ts')
const { useSession } = await vite.ssrLoadModule('/src/session.ts')
const { time, day } = await vite.ssrLoadModule('/src/labels.ts')

function setup(t) {
  setActivePinia(createPinia())
  const requests = []
  useSession().getPage = path => {
    const request = Promise.withResolvers()
    requests.push({ path, ...request })
    return request.promise
  }
  const scope = effectScope()
  t.after(() => scope.stop())
  return { requests, scope, ...scope.run(() => usePaged('alerts', 1)) }
}

const first = { items: [1], total: 2, nextCursor: 'a+b' }
const last = { items: [2], total: 2, nextCursor: null }

test('pagination snapshots filters, encodes cursor and retries the failed page', async t => {
  const list = setup(t)
  const filters = { q: 'A&B', state: '' }
  const start = list.load(filters)
  filters.q = 'changed'
  list.requests[0].resolve(first)
  await start
  const next = list.more()
  assert.equal(list.requests[1].path, 'alerts?limit=1&q=A%26B&cursor=a%2Bb')
  list.requests[1].reject(Error('offline'))
  await next
  assert.equal(list.error.value, 'offline')
  assert.deepEqual(list.items.value, [1])
  const retry = list.status.value.onRetry()
  assert.equal(list.requests[2].path, list.requests[1].path)
  list.requests[2].resolve(last)
  await retry
  await list.more()
  assert.equal(list.requests.length, 3)
  assert.deepEqual(list.items.value, [1, 2])
  assert.equal(list.error.value, '')
})

test('stale failures and responses cannot update the latest search', async t => {
  const list = setup(t)
  const a = list.load({ q: 'a' })
  const b = list.load({ q: 'b' })
  const c = list.load({ q: 'c' })
  list.requests[1].reject(Error('stale'))
  await b
  assert.equal(list.busy.value, true)
  assert.equal(list.error.value, '')
  list.requests[2].resolve(last)
  await c
  list.requests[0].resolve(first)
  await a
  assert.deepEqual(list.items.value, [2])
  assert.equal(list.busy.value, false)
})

test('dates retain local zh-TW display and missing values', () => {
  assert.equal(time(null), '無紀錄')
  assert.equal(day(), '未註明')
  for (const value of ['2026-01-02T00:05:06+08:00', '2026-07-01', 'invalid']) {
    const date = new Date(value)
    assert.equal(time(value), date.toLocaleString('zh-TW', { hour12: false }))
    assert.equal(day(value), date.toLocaleDateString('zh-TW'))
  }
})

test('failed filter changes never retain unrelated rows or cursors', async t => {
  const list = setup(t)
  const start = list.load({ q: 'old' })
  list.requests[0].resolve(first)
  await start
  const search = list.load({ q: 'new' })
  list.requests[1].reject(Error('offline'))
  await search
  assert.deepEqual(list.items.value, [])
  await list.more()
  assert.equal(list.requests.length, 2)
  const retry = list.load()
  assert.equal(list.requests[2].path, 'alerts?limit=1&q=new')
  list.requests[2].resolve(last)
  await retry
})

test('changing query and leaving the page cancel pending network work', async t => {
  setActivePinia(createPinia())
  const signals = []
  t.mock.method(globalThis, 'fetch', (_, { signal }) => new Promise((resolve, reject) => {
    signals.push(signal)
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
  }))
  const scope = effectScope()
  const list = scope.run(() => usePaged('articles'))
  const a = list.load()
  const b = list.load({ q: 'latest' })
  assert.equal(signals[0].aborted, true)
  assert.equal(signals[1].aborted, false)
  scope.stop()
  assert.equal(signals[1].aborted, true)
  await Promise.all([a, b])
  assert.equal(list.error.value, '')
})

test('browsers without AbortSignal.any retain the normal request timeout', async t => {
  setActivePinia(createPinia())
  const original = AbortSignal.any
  t.after(() => { AbortSignal.any = original })
  AbortSignal.any = undefined
  t.mock.method(globalThis, 'fetch', (_, { signal }) => {
    assert.ok(signal instanceof AbortSignal)
    return Response.json(first)
  })
  const scope = effectScope()
  t.after(() => scope.stop())
  const list = scope.run(() => usePaged('articles'))
  await list.load()
  assert.deepEqual(list.items.value, [1])
})
