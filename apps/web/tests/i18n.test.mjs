import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createServer } from 'vite'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())

const { zhTW } = await vite.ssrLoadModule('/src/locales/zh-TW.ts')
const { en } = await vite.ssrLoadModule('/src/locales/en.ts')
const { locale, setLocale, toggleLocale, t, normalizeLocale, LOCALE_STORAGE_KEY } = await vite.ssrLoadModule('/src/i18n.ts')
const { severityTier } = await vite.ssrLoadModule('/src/severity.ts')
const { time, day } = await vite.ssrLoadModule('/src/labels.ts')
const { useSession } = await vite.ssrLoadModule('/src/session.ts')
const LocaleSwitch = (await vite.ssrLoadModule('/src/LocaleSwitch.vue')).default

test('en and zh-TW catalogs have identical key sets and non-empty strings', () => {
  const zhKeys = Object.keys(zhTW).sort()
  const enKeys = Object.keys(en).sort()
  assert.deepEqual(enKeys, zhKeys)
  for (const key of zhKeys) {
    assert.ok(zhTW[key].trim().length > 0, `zh-TW key ${key} must be non-empty`)
    assert.ok(en[key].trim().length > 0, `en key ${key} must be non-empty`)
  }
})

test('i18n supports zh-TW/en switching, normalization, interpolation, and locale-aware helpers', () => {
  assert.equal(LOCALE_STORAGE_KEY, 'pointer.locale')
  assert.equal(normalizeLocale('en-US'), 'en')
  assert.equal(normalizeLocale('en'), 'en')
  assert.equal(normalizeLocale('zh-TW'), 'zh-TW')
  assert.equal(normalizeLocale('fr'), 'zh-TW')

  setLocale('zh-TW')
  assert.equal(locale.value, 'zh-TW')
  assert.equal(t('login.title'), '登入情報站')
  assert.equal(t('nav.backToSection', { name: '告警與處理' }), '返回告警與處理')
  assert.equal(severityTier(9.8).text, 'CVSS 9.8 · 嚴重')
  assert.equal(time(null), '無紀錄')
  assert.equal(day(null), '未註明')

  toggleLocale()
  assert.equal(locale.value, 'en')
  assert.equal(t('login.title'), 'Sign in to Pointer')
  assert.equal(t('nav.backToSection', { name: 'Alerts & Triage' }), 'Back to Alerts & Triage')
  assert.equal(severityTier(9.8).text, 'CVSS 9.8 · Critical')
  assert.equal(severityTier(null).text, 'CVSS Unscored')
  assert.equal(time(null), 'None')
  assert.equal(day(null), 'Unspecified')

  // Restore default zh-TW for subsequent tests
  setLocale('zh-TW')
})

test('session.api sends Accept-Language header matching active locale', async () => {
  setActivePinia(createPinia())
  const session = useSession()
  const originalFetch = globalThis.fetch
  const headersSeen = []
  try {
    globalThis.fetch = async (_url, init) => {
      headersSeen.push(init.headers['Accept-Language'])
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } })
    }
    setLocale('en')
    await session.api('ping')
    setLocale('zh-TW')
    await session.api('ping')
    assert.deepEqual(headersSeen, ['en', 'zh-TW'])
  } finally {
    globalThis.fetch = originalFetch
    setLocale('zh-TW')
  }
})

test('LocaleSwitch renders accessible zh-TW and EN toggle buttons', async () => {
  setLocale('zh-TW')
  const html = await renderToString(createSSRApp(LocaleSwitch))
  assert.match(html, /role="group"/)
  assert.match(html, /繁中/)
  assert.match(html, /EN/)
  assert.match(html, /aria-pressed="true"/)
})
