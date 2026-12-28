import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createServer } from 'vite'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())

const { useSession, Refusal, newTotpKey } = await vite.ssrLoadModule('/src/session.ts')

test('newTotpKey generates a 32-character base32 secret without padding', () => {
  const key = newTotpKey()
  assert.match(key, /^[A-Z2-7]{32}$/)
})

test('session.admits enforces system_admin and security_admin role boundaries', () => {
  setActivePinia(createPinia())
  const session = useSession()
  session.user = { id: 1, name: 'Dev', roles: ['developer'], memberships: [], csrf: 'c', oidc: false, totpEnrolled: false }
  assert.equal(session.admits(undefined), true)
  assert.equal(session.admits(true), false)
  assert.equal(session.admits('any'), false)

  session.user = { id: 2, name: 'Sec', roles: ['security_admin'], memberships: [], csrf: 'c', oidc: false, totpEnrolled: true }
  assert.equal(session.admits(true), false)
  assert.equal(session.admits('any'), true)

  session.user = { id: 3, name: 'Sys', roles: ['system_admin'], memberships: [], csrf: 'c', oidc: false, totpEnrolled: true }
  assert.equal(session.admits(true), true)
  assert.equal(session.admits('any'), true)
})

test('session.api handles 401 logout, Refusal errors, non-JSON errors, and Idempotency-Key', async () => {
  setActivePinia(createPinia())
  const session = useSession()
  session.user = { id: 1, name: 'Alice', roles: ['developer'], memberships: [], csrf: 'csrf-123', oidc: false, totpEnrolled: false }

  const originalFetch = globalThis.fetch
  const seen = []
  try {
    globalThis.fetch = async (url, init) => {
      seen.push({ url, init })
      if (url === '/api/v1/ok') {
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (url === '/api/v1/refuse') {
        return new Response(JSON.stringify({ code: 'conflict', message: '版本衝突' }), { status: 409, headers: { 'content-type': 'application/json' } })
      }
      if (url === '/api/v1/unauth') {
        return new Response(JSON.stringify({ code: 'unauthorized', message: '登入已過期' }), { status: 401, headers: { 'content-type': 'application/json' } })
      }
      return new Response('<html>502</html>', { status: 502, headers: { 'content-type': 'text/html' } })
    }

    const res = await session.api('ok', 'POST', { x: 1 }, undefined, 'idem-1')
    assert.deepEqual(res, { ok: true })
    assert.equal(seen[0].init.headers['X-CSRF-Token'], 'csrf-123')
    assert.equal(seen[0].init.headers['Idempotency-Key'], 'idem-1')

    await assert.rejects(() => session.api('refuse'), err => err instanceof Refusal && err.code === 'conflict' && err.message === '版本衝突')
    await assert.rejects(() => session.api('bad-gateway'), /暫時無法連線/)
    await assert.rejects(() => session.api('unauth'), err => err instanceof Refusal && err.code === 'unauthorized')
    assert.equal(session.user, undefined)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('session.list follows nextCursor until null', async () => {
  setActivePinia(createPinia())
  const session = useSession()
  const originalFetch = globalThis.fetch
  try {
    globalThis.fetch = async (url) => {
      if (url === '/api/v1/items?limit=100') {
        return new Response(JSON.stringify({ items: [{ id: 1 }], nextCursor: 'c2', total: 2 }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (url === '/api/v1/items?limit=100&cursor=c2') {
        return new Response(JSON.stringify({ items: [{ id: 2 }], nextCursor: null, total: 2 }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      throw new Error('unexpected url: ' + url)
    }
    const items = await session.list('items')
    assert.deepEqual(items, [{ id: 1 }, { id: 2 }])
  } finally {
    globalThis.fetch = originalFetch
  }
})
