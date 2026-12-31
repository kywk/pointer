// Synthetic public sources: schedule, revision, outage, safe text, trust
// review and access, through the real API, worker and browser.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

const { admin, seed, origin, feeds, proxied, sql } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const password = random()
sensitive.push(admin.password, admin.totp, password)
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' })

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const team = (await root('teams', { name: '情資驗收組' })).id
await root('admin/accounts', { name: 'intel-reader', password, memberships: [{ teamId: team, role: 'viewer' }] })
const key = enrollmentKey()
await root('admin/accounts', { name: 'intel-security', password, roles: ['security_admin'], totp: key.totp })
const reader = await (await connect(origin)).login('intel-reader', password)
const security = await (await connect(origin)).login('intel-security', password, key.seed)

const source = async id => (await reader('sources?limit=100')).items.find(s => s.id === id)
const create = async (name, kind, path) =>
  (await root('sources', { name, kind, url: 'https://' + path, intervalMinutes: 60 })).id
async function scheduled(id) {
  for (let i = 0; i < 150; i++, await pause(200)) {
    const { lastRun } = await source(id)
    if (lastRun && lastRun.state !== 'running') return lastRun
  }
  assert.fail('the schedule did not run source ' + id)
}
async function sync(id, state = 'succeeded', code = null) {
  const { jobId } = await root('sources/' + id + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })
  const job = await root.job(jobId, state)
  assert.equal(job.errorCode, code)
  return (await source(id)).lastRun
}
const counts = r => [r.state, r.added, r.revised, r.unchanged, r.rejected].join(' ')

const listed = await reader('sources?limit=100')
assert.equal(listed.total, 15)
assert.ok(listed.items.every(s => !s.enabled && !s.overdue))
await reader('sources', { name: 'x', kind: 'feed', url: 'https://feeds/x', intervalMinutes: 60 }, 403)
await security('sources', { name: 'x', kind: 'feed', url: 'https://feeds/x', intervalMinutes: 60 }, 403)
for (const url of ['http://feeds/x', 'https://127.0.0.1/x', 'https://[::1]/x', 'https://u:p@feeds/x']) {
  await root('sources', { name: 'x', kind: 'feed', url, intervalMinutes: 60 }, 422)
}

const ledger = (modified, score) => advisory('DEMO-1', { modified, score, aliases: ['CVE-2026-90001'], summary: '帳本遠端執行漏洞',
  references: [{ type: 'ADVISORY', url: 'https://vendor.example/advisory/1' }],
  affected: [{ package: { ecosystem: 'Maven', name: 'org.example:ledger' },
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed: '1.5' }] }] }] })
files.osv('osv', [ledger('2026-12-20T00:00:00Z', '8.9')])
const osv = await create('合成 OSV', 'osv', 'feeds/osv/')
assert.equal((await source(osv)).trust, 'C')
assert.equal(counts(await scheduled(osv)), 'succeeded 1 0 0 0')
files.osv('osv', [ledger('2026-12-21T00:00:00Z', '9.0')])
assert.equal(counts(await sync(osv)), 'succeeded 0 1 0 0')
const [found] = (await reader('documents?q=' + encodeURIComponent('遠端執行'))).items
assert.equal(found.score, 9)
const detail = await reader('documents/' + found.id)
assert.deepEqual(detail.revisions.map(r => [r.current, r.scores[0].base]), [[true, 9], [false, 8.9]])
assert.deepEqual(detail.origins, ['https://vendor.example/advisory/1'])
const repeat = { 'Idempotency-Key': random() }
const again = await root('sources/' + osv + '/sync', null, 202, 'POST', repeat)
await root.job(again.jobId)
assert.equal((await root('sources/' + osv + '/sync', null, 202, 'POST', repeat)).jobId, again.jobId)
assert.equal((await reader('documents/' + found.id)).revisions.length, 2)
await reader('sources/' + osv + '/sync', null, 403, 'POST', { 'Idempotency-Key': random() })
await reader('jobs/' + again.jobId, null, 404)
console.log('Schedule, score revision 8.9 to 9.0, unchanged repeat and idempotent request OK')

const before = await source(osv)
files.remove('osv/modified_id.csv')
await sync(osv, 'failed', 'http_404')
const after = await source(osv)
assert.equal(after.lastSuccess, before.lastSuccess)
assert.equal(after.failures, 1)
assert.equal((await reader('documents/' + found.id)).revisions.length, 2)
const away = await create('轉向來源', 'feed', 'feeds/away')
assert.equal((await scheduled(away)).errorCode, 'unapproved_redirect')
const inner = await create('內部位址', 'feed', 'db/feed')
assert.equal((await scheduled(inner)).errorCode, proxied ? 'network' : 'blocked_destination')
for (const id of [away, inner]) await root('sources/' + id, { version: 1, enabled: false, intervalMinutes: 60 }, 200, 'PUT')
console.log('Outage keeps data and last success, unapproved destinations refused OK')

files.put('news.xml', `<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
 <item><title>&lt;img src=x onerror=alert(1)&gt; 帳本攻擊 CVE-2026-90001</title><link>https://news.example/1</link><guid>1</guid>
 <description><![CDATA[<p>已有攻擊行動</p><script>document.title='injected'</script><img src="https://tracker.example/p.gif">]]></description></item></channel></rss>`)
const news = await create('合成新聞', 'feed', 'feeds/news.xml')
assert.equal(counts(await scheduled(news)), 'succeeded 1 0 0 0')
const article = (await reader('documents?kind=article')).items[0]
assert.deepEqual(article.vulnerabilities, ['CVE-2026-90001'])
assert.ok((await reader('documents/' + found.id)).related.some(r => r.id === article.id && r.trust === 'C'))
assert.equal((await reader('documents?vulnerability=cve-2026-90001')).total, 2)

const review = { level: 'B', reason: '已核對維護單位與格式' }
await reader('sources/' + osv + '/trust-reviews', review, 403)
const request = (await root('sources/' + osv + '/trust-reviews', review)).id
await root('sources/' + osv + '/trust-reviews', review, 409)
await root('trust-reviews/' + request, { approve: true }, 403, 'PUT')
assert.equal((await source(osv)).trust, 'C')
await security('trust-reviews/' + request, { approve: true }, 200, 'PUT')
await security('trust-reviews/' + request, { approve: false }, 409, 'PUT')
assert.equal((await source(osv)).trust, 'B')
const actions = (await root('admin/audit?limit=100')).items.map(e => e.action)
for (const action of ['source.create', 'source.sync', 'source.update', 'source.trust.request', 'source.trust.approve']) {
  assert.ok(actions.includes(action), action)
}
console.log('News stays at level C, trust review needs a security administrator, audit OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await root.browserState() })
  const page = await context.newPage()
  const problems = []
  page.on('pageerror', e => problems.push(e.message))
  page.on('dialog', d => { problems.push('dialog'); d.dismiss() })
  page.on('request', r => { if (!r.url().startsWith(origin)) problems.push(r.url()) })
  page.setDefaultTimeout(8000)
  query(`UPDATE source SET last_success=now()-interval '1 day',active_since=now()-interval '2 days' WHERE id=${osv}`)
  await page.goto('/intelligence')
  const banner = page.getByText('情資更新已逾期')
  await banner.waitFor()
  await page.getByLabel('關鍵字或 CVE').fill('CVE-2026-90001')
  await page.getByRole('button', { name: '搜尋', exact: true }).click()
  await page.getByText('共 2 筆情資').waitFor()
  await page.getByRole('link', { name: '帳本攻擊' }).click()
  await page.getByText('已有攻擊行動').waitFor()
  assert.notEqual(await page.title(), 'injected')
  assert.equal(await page.locator('main img, main script').count(), 0)
  await page.getByRole('link', { name: '帳本遠端執行漏洞' }).click()
  await page.getByText('1.0 起，早於 1.5 受影響').waitFor()
  await page.getByText('8.9 · 重', { exact: true }).waitFor()
  await page.setViewportSize({ width: 390, height: 844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  await page.setViewportSize({ width: 1280, height: 900 })
  await page.getByRole('link', { name: '返回原始文件', exact: true }).click()
  await page.getByRole('link', { name: '情資來源', exact: true }).click()
  const row = page.locator('article', { hasText: '合成 OSV' })
  await row.getByText('更新逾期').waitFor()
  files.osv('osv', [ledger('2026-12-21T00:00:00Z', '9.0')])
  await row.getByRole('button', { name: '立即更新' }).click()
  await page.getByText('合成 OSV 更新成功').waitFor({ timeout: 20000 })
  await row.getByText('更新逾期').waitFor({ state: 'detached' })
  await page.reload()
  await row.waitFor()
  await pause(500)
  assert.equal(await banner.count(), 0)
  await page.locator('article', { hasText: '合成新聞' }).getByRole('button', { name: '申請調整等級' }).click()
  await page.getByLabel('目標等級').selectOption('B')
  await page.getByLabel('理由與依據').fill('測試駁回')
  await page.getByRole('button', { name: '送出申請' }).click()
  await page.getByText('等待資安管理者審核').waitFor()
  assert.deepEqual(problems, [])
} finally {
  await browser.close()
}
console.log('Chrome overdue notice, search, plain text article, revisions, manual sync and review request OK')
