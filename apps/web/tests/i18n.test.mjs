import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { fileURLToPath } from 'node:url'
import { load } from './vite.mjs'

const source = new URL('../src/', import.meta.url)
const json = path => JSON.parse(readFileSync(new URL(path, source), 'utf8'))
const catalog = tag => Object.fromEntries(readdirSync(new URL(`locales/${tag}/`, source)).filter(file => file !== 'server.json')
  .flatMap(file => Object.entries(json(`locales/${tag}/${file}`)).map(([key, text]) => [file.slice(0, -5) + '.' + key, text])))
const zhTW = catalog('zh-TW')
const en = catalog('en')
const { locale, setLocale, t, labelMap } = await load('i18n/index.ts')
const { severityTier } = await load('severity.ts')
const { time, day } = await load('labels.ts')
const { useSession } = await load('session.ts')
const DisplayPrefs = (await load('DisplayPrefs.vue')).default

const codes = new URL('../../../contracts/server-codes.json', import.meta.url)

test('the shared check accepts the language packs, the pages and the codes of the server', () => {
  const path = file => fileURLToPath(new URL(file, source))
  execFileSync(process.execPath, [path('../scripts/dogstack-i18n-check.mjs'), path('locales'), '--html', path('../index.html'), '--html', path('../demo.html'), '--codes', fileURLToPath(codes)])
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
  assert.equal(t('list.alerts', { count: 1234 }), '共 1234 筆告警')
  assert.equal(kinds.used, zhTW['severity.high'])
  await setLocale('en')
  assert.equal(t('list.alerts', { count: 1 }), '1 alert')
  assert.equal(t('list.alerts', { count: 0 }), '0 alerts')
  assert.equal(t('list.alerts', { count: 1234 }), '1,234 alerts')
  assert.equal(kinds.used, 'High')
  await setLocale('zh-TW')
})

test('English keeps no Chinese', () => {
  for (const [key, text] of Object.entries({ ...en, ...json('locales/en/server.json') })) assert.doesNotMatch(JSON.stringify(text), /\p{Script=Han}|[，。、：（）「」]/u, key)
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
    const fresh = await load('i18n/index.ts?page')
    await fresh.localeReady
    assert.equal(fresh.locale.value, 'en')
    await fresh.setLocale('zh-TW')
    assert.equal(value, 'zh-TW')
    assert.equal(fresh.locale.value, 'zh-TW')
    page.dogstackLocale.set('en')
    await new Promise(setImmediate)
    assert.equal(fresh.locale.value, 'en')
  } finally {
    globalThis.window = before
  }
})

test('the last choice wins while English is still loading', async () => {
  const fresh = await load('i18n/index.ts?race')
  const english = fresh.setLocale('en')
  assert.equal(fresh.locale.value, 'zh-TW')
  assert.equal(fresh.t('login.title'), zhTW['login.title'])
  await Promise.all([english, fresh.setLocale('zh-TW')])
  assert.equal(fresh.locale.value, 'zh-TW')
  await fresh.setLocale('en')
  assert.equal(fresh.t('login.title'), en['login.title'])
  assert.equal(fresh.localeFailed.value, false)
})

test('the contract lists every code of the server, and unknown codes keep the original', async () => {
  const { errorText, issueText } = await load('serverText.ts')
  const server = new URL('../../../services/server/internal/', import.meta.url)
  const found = new Set()
  for (const name of readdirSync(server, { recursive: true }).filter(name => name.endsWith('.go') && !name.endsWith('_test.go'))) {
    const text = readFileSync(new URL(name, server), 'utf8')
    for (const [, code] of text.matchAll(/Problem\{(?:Status: )?\w+, (?:Code: )?"(\w+)", (?:Message: )?"[^"]*\p{Script=Han}/gu)) found.add(code)
    for (const [, code] of text.matchAll(/Error\(w, \d+, "(\w+)"/g)) found.add(code)
    for (const [, code, reason] of text.matchAll(/Reason\{\d+, "(\w+)", "(\w+)"/g)) found.add(code).add(reason)
    if (name.endsWith('overview/health.go')) for (const [, code] of text.matchAll(/^\t"(\w+)": +"/gm)) found.add(code)
  }
  assert.deepEqual([...found].sort(), JSON.parse(readFileSync(codes, 'utf8')))

  await setLocale('en')
  const message = '原文'
  assert.equal(errorText({ code: 'something_new', message }), message)
  assert.equal(errorText({ code: 'wrong_state', reason: 'something_new', message }), json('locales/en/server.json').wrong_state)
  assert.equal(errorText({ code: 'active_services', reason: 'team_active_services', params: { count: 1 }, message }), 'The team still has 1 enabled service. Transfer or disable it first.')
  assert.match(errorText({ code: 'still_deployed', reason: 'service_in_production', params: { builds: ['b1', 'b2'] }, message }), /builds b1 and b2\./)
  assert.equal(issueText({ code: 'inventory_gaps', params: { count: 1 }, message }), 'The SBOM of 1 service has coverage gaps.')
  assert.equal(issueText({ code: 'agent_both', params: { undetermined: 2, failed: 1 }, message }), 'Code usage analyses: 2 undetermined, and 1 failed or timed out in the past 24 hours.')
  await setLocale('zh-TW')
  assert.equal(errorText({ code: 'conflict', message }), message)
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
