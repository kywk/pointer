import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { load } from './vite.mjs'

const source = new URL('../src/', import.meta.url)
const { zhTW } = await load('locales/zh-TW.ts')
const { en } = await load('locales/en.ts')
const { locale, setLocale, t, labelMap } = await load('i18n.ts')
const { severityTier } = await load('severity.ts')
const { time, day } = await load('labels.ts')
const { useSession } = await load('session.ts')
const DisplayPrefs = (await load('DisplayPrefs.vue')).default

test('en and zh-TW catalogs have identical key sets and non-empty strings', async () => {
  const zhKeys = Object.keys(zhTW).sort()
  const enKeys = Object.keys(en).sort()
  assert.deepEqual(enKeys, zhKeys)
  for (const key of zhKeys) {
    assert.ok(zhTW[key].trim().length > 0, `zh-TW key ${key} must be non-empty`)
    assert.ok(en[key].trim().length > 0, `en key ${key} must be non-empty`)
  }
})

test('i18n supports zh-TW/en switching, interpolation, and locale-aware helpers', async () => {
  await setLocale('zh-TW')
  assert.equal(locale.value, 'zh-TW')
  assert.equal(t('login.title'), '登入情報站')
  assert.equal(t('nav.backToSection', { name: '告警與處理' }), '返回告警與處理')
  assert.equal(severityTier(9.8).text, 'CVSS 9.8 · 嚴重')
  assert.equal(time(null), '無紀錄')
  assert.equal(day(null), '未註明')

  await setLocale('en')
  assert.equal(locale.value, 'en')
  assert.equal(t('login.title'), 'Sign in to Pointer')
  assert.equal(t('nav.backToSection', { name: 'Alerts and triage' }), 'Back to Alerts and triage')
  assert.equal(severityTier(9.8).text, 'CVSS 9.8 · Critical')
  assert.equal(severityTier(null).text, 'CVSS unscored')
  assert.equal(time(null), 'None')
  assert.equal(day(null), 'Unspecified')

  // Restore default zh-TW for subsequent tests
  await setLocale('zh-TW')
})

test('counts agree with their number in English and codes follow the language', async () => {
  const kinds = labelMap({ used: 'severity.high' })
  await setLocale('zh-TW')
  assert.equal(t('list.alerts', { total: 1234 }), '共 1234 筆告警')
  assert.equal(kinds.used, zhTW['severity.high'])
  await setLocale('en')
  assert.equal(t('list.alerts', { total: 1 }), '1 alert')
  assert.equal(t('list.alerts', { total: 0 }), '0 alerts')
  assert.equal(t('list.alerts', { total: 1234 }), '1,234 alerts')
  assert.equal(kinds.used, 'High')
  await setLocale('zh-TW')
})

test('both languages fill in the same values, and English keeps no Chinese', async () => {
  const names = text => [...new Set([...text.matchAll(/\{(\w+)/g)].map(m => m[1]))].sort()
  for (const key of Object.keys(zhTW)) {
    assert.deepEqual(names(en[key]), names(zhTW[key]), key)
    if (key !== 'locale.zhTW') assert.doesNotMatch(en[key], /\p{Script=Han}|[，。、：（）「」]/u, key)
  }
})

test('every text on screen comes from the catalogs', async () => {
  const used = new Set()
  for (const name of readdirSync(source).filter(name => /\.(vue|ts)$/.test(name) && !name.startsWith('demo'))) {
    const text = readFileSync(new URL(name, source), 'utf8')
    assert.doesNotMatch(text, /\p{Unified_Ideograph}/u, name)
    for (const [, key] of text.matchAll(/'([a-z]+\.[\w/.-]+)'/g)) used.add(key)
  }
  const composed = /^(section\.|page\.|theme\.|list\.)/
  assert.deepEqual(Object.keys(zhTW).filter(key => !used.has(key) && !composed.test(key)), [])
})

test('the page state is the only store of the language', async () => {
  const before = globalThis.window
  const page = new EventTarget()
  let value = 'en'
  page.dogstackLocale = { get value() { return value }, set(next) { value = next; page.dispatchEvent(new Event('dogstack:locale')) } }
  globalThis.window = page
  try {
    const fresh = await load('i18n.ts?page')
    await fresh.localeReady
    assert.equal(fresh.locale.value, 'en')
    await fresh.setLocale('zh-TW')
    assert.equal(value, 'zh-TW')
    assert.equal(fresh.locale.value, 'zh-TW')
    page.dogstackLocale.set('en')
    assert.equal(fresh.locale.value, 'en')
  } finally {
    globalThis.window = before
  }
})

test('the last choice wins while English is still loading', async () => {
  const fresh = await load('i18n.ts?race')
  const english = fresh.setLocale('en')
  assert.equal(fresh.locale.value, 'zh-TW')
  assert.equal(fresh.t('login.title'), zhTW['login.title'])
  await Promise.all([english, fresh.setLocale('zh-TW')])
  assert.equal(fresh.locale.value, 'zh-TW')
  await fresh.setLocale('en')
  assert.equal(fresh.t('login.title'), en['login.title'])
  assert.equal(fresh.localeFailed.value, false)
})

test('every error code of the server has English, and unknown codes keep the original', async () => {
  const { errorText, issueText } = await load('serverText.ts')
  const server = new URL('../../../services/server/internal/', import.meta.url)
  const codes = new Set()
  for (const name of readdirSync(server, { recursive: true }).filter(name => name.endsWith('.go') && !name.endsWith('_test.go'))) {
    const text = readFileSync(new URL(name, server), 'utf8')
    for (const [, code] of text.matchAll(/Problem\{(?:Status: )?\w+, (?:Code: )?"(\w+)", (?:Message: )?"[^"]*\p{Script=Han}/gu)) codes.add(code)
    for (const [, code] of text.matchAll(/Error\(w, \d+, "(\w+)"/g)) codes.add(code)
  }
  assert.ok(codes.size > 30)
  await setLocale('en')
  for (const code of codes) assert.notEqual(errorText(code, '原文'), '原文', code)
  assert.equal(errorText('something_new', '原文'), '原文')
  const page = { health: { agentUndetermined: 2, agentFailed: 1 }, inventory: { comparison: 'pending', incomplete: 1 }, sources: { failing: 3, overdue: [] } }
  assert.equal(issueText({ kind: 'inventory', severity: 'warning', message: '原文' }, page), 'The SBOM of 1 service has coverage gaps.')
  assert.equal(issueText({ kind: 'agent', severity: 'warning', message: '原文' }, page), '2 code usage analyses are undetermined, and 1 failed or timed out in the past 24 hours.')
  await setLocale('zh-TW')
  assert.equal(errorText('conflict', '原文'), '原文')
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
    await setLocale('en')
    await session.api('ping')
    await setLocale('zh-TW')
    await session.api('ping')
    assert.deepEqual(headersSeen, ['en', 'zh-TW'])
  } finally {
    globalThis.fetch = originalFetch
    await setLocale('zh-TW')
  }
})

test('DisplayPrefs keeps theme and language in one accessible group each', async () => {
  await setLocale('zh-TW')
  const html = await renderToString(createSSRApp(DisplayPrefs))
  assert.equal(html.match(/role="group"/g).length, 2)
  assert.ok(html.indexOf('主題') < html.indexOf('語言'))
  for (const name of ['系統', '淺色', '深色', '繁體中文', 'English']) assert.match(html, new RegExp('>' + name + '</button>'))
  assert.equal(html.match(/aria-pressed="true"/g).length, 2)
  assert.match(html, /aria-pressed="true"[^>]*>系統</)
  assert.match(html, /aria-pressed="true"[^>]*>繁體中文</)
})
