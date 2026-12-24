// One vulnerability from advisory to judgement: both arrival orders, version
// and score boundaries, disputes, reviews, exemption and team separation.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site, vectors } from './feeds.mjs'

const { admin, seed, origin, feeds, sql } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const samples = new URL('../samples/', import.meta.url)
const sample = version => readFileSync(new URL(`payment-${version}.cdx.json`, samples), 'utf8')
const password = random()
sensitive.push(admin.password, admin.totp, password)
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const team = async name => (await root('teams', { name })).id
const [pay, ship] = [await team('比對付款組'), await team('比對物流組')]
const member = async (name, teamId, role) => {
  await root('admin/accounts', { name, password, memberships: [{ teamId, role }] })
  return (await connect(origin)).login(name, password)
}
const owner = await member('match-owner', pay, 'team_owner')
const reader = await member('match-reader', pay, 'viewer')
const other = await member('match-other', ship, 'team_owner')
const key = enrollmentKey()
await root('admin/accounts', { name: 'match-security', password, roles: ['security_admin'], totp: key.totp })
const security = await (await connect(origin)).login('match-security', password, key.seed)
const project = (await owner('projects', { name: '比對專案', teamId: pay })).id

const service = async name => (await owner('services', { name, projectId: project })).id
const send = async (id, content, build, version, extra = {}) => {
  const accepted = await owner('services/' + id + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
    { buildId: build, version, ...extra, file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(content) } })
  await owner.job(accepted.jobId)
  return accepted
}
async function settled() {
  for (let i = 0; i < 200; i++, await pause(150)) {
    if (query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0') return
  }
  assert.fail('matching did not finish')
}
async function sync(id) {
  const { jobId } = await root('sources/' + id + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })
  await root.job(jobId)
  await settled()
}
async function source(name, kind, path, level) {
  const id = (await root('sources', { name, kind, url: 'https://' + path, intervalMinutes: 60 })).id
  const request = (await root('sources/' + id + '/trust-reviews', { level, reason: '合成來源' })).id
  await security('trust-reviews/' + request, { approve: true }, 200, 'PUT')
  await sync(id)
  return id
}
const list = async (api, id, filter = '') => (await api('assessments?limit=100&service=' + id + filter)).items
const spell = a => [a.vulnerability.key.slice(-2), a.build.version, a.component.name, a.component.version || '-', a.verdict, a.reason, a.urgency, a.score ?? '-'].join(' ')
// Other scenarios may have published advisories about the same samples.
const known = async id => (await list(reader, id)).filter(a => a.vulnerability?.key.startsWith('CVE-2026-91'))
const summary = async id => (await known(id)).map(spell).sort()

const maven = (name, fixed) => ({ package: { ecosystem: 'Maven', name: 'org.example:' + name },
  ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed }] }] })
const vendor = [{ type: 'ADVISORY', url: 'https://vendor.example/web-kit' }]
const record = (n, score, affected, modified = '2026-12-20T00:00:00Z') =>
  advisory('MATCH-' + n, { modified, score, aliases: ['CVE-2026-910' + n], summary: '合成公告 ' + n, affected: [affected], references: n === '03' ? vendor : [] })
const records = score => [
  record('01', score, maven('ledger', '1.5'), score === '9.0' ? '2026-12-21T00:00:00Z' : undefined),
  record('02', '6.9', maven('web-kit', '4.0')),
  record('03', '7.0', maven('web-kit', '4.0')),
  record('04', '9.0', { package: { ecosystem: 'Alpine:v3.20', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.3.2-r2' }] }] }),
  record('05', null, maven('report-kit', '3.0')),
  record('06', '9.0', maven('legacy-codec', '9.0')),
  record('07', '9.0', maven('report-kit', '3.0')),
]
files.osv('match', records('8.9'))
// The second source disputes 07. For 03 it repeats the same vendor advisory and rates another package higher.
files.osv('second', [advisory('OTHER-07', { modified: '2026-12-20T00:00:00Z', score: '7.0', aliases: ['CVE-2026-91007'], affected: [maven('report-kit', '1.5')] }),
  advisory('OTHER-03', { modified: '2026-12-20T00:00:00Z', aliases: ['CVE-2026-91003'], references: vendor, affected: [maven('web-kit', '4.0'),
    { ...maven('unrelated', '4.0'), severity: [{ type: 'CVSS_V3', score: vectors['9.0'] }] }] })])
files.put('kev.json', { catalogVersion: '2026.12.20', dateReleased: '2026-12-20T00:00:00Z', count: 1, vulnerabilities: [{ cveID: 'CVE-2026-91005',
  vendorProject: 'Example', product: 'Report Kit', vulnerabilityName: '合成已遭利用漏洞', dateAdded: '2026-12-20', shortDescription: '合成', requiredAction: '更新', dueDate: '2026-12-27', knownRansomwareCampaignUse: 'Unknown', notes: '' }] })

const first = await service('先有清冊')
for (const version of ['1.4', '1.5']) await send(first, sample(version), 'b' + version, version)
const main = await source('比對主要來源', 'osv', 'feeds/match/', 'A')
await source('比對第二來源', 'osv', 'feeds/second/', 'B')
await source('比對已遭利用', 'kev', 'feeds/kev.json', 'A')
const second = await service('先有公告')
const imports = {}
for (const version of ['1.4', '1.5']) imports[version] = await send(second, sample(version), 'b' + version, version)
await settled()
const both = version => [
  `02 ${version} org.example/web-kit 3.1.0 confirmed version_in_range watch 6.9`,
  `03 ${version} org.example/web-kit 3.1.0 confirmed version_in_range daily 7`,
  `05 ${version} org.example/report-kit 2.0.0 confirmed version_in_range immediate -`,
  `06 ${version} org.example/legacy-codec - suspected missing_version none 9`,
  `07 ${version} org.example/report-kit 2.0.0 suspected source_conflict none 9`,
]
const expected = (urgency, score) => [...both('1.4'), ...both('1.5'),
  `01 1.4 org.example/ledger 1.4 confirmed version_in_range ${urgency} ${score}`,
  '01 1.5 org.example/ledger 1.5 not_affected version_fixed none -',
  '04 1.4 libssl3 3.3.2-r1 confirmed version_in_range immediate 9',
  '04 1.5 libssl3 3.3.2-r4 not_affected version_fixed none -'].sort()
assert.deepEqual(await summary(first), expected('daily', 8.9))
assert.deepEqual(await summary(second), expected('daily', 8.9))
const [ledger] = (await known(second)).filter(a => spell(a).startsWith('01 1.4'))
const detail = await reader('assessments/' + ledger.id)
assert.deepEqual(detail.evidence.map(e => e.role), ['affected', 'score'])
assert.equal(detail.evidence[0].span.before, '1.5')
assert.equal(detail.evidence[0].document.trust, 'A')
assert.equal(detail.sbomId, imports['1.4'].sbomId)
assert.deepEqual(detail.paths.map(p => p.at(-1).name).sort(), ['org.example/report-kit', 'org.example/web-kit'])
const [quoted] = (await known(second)).filter(a => spell(a).startsWith('03 1.4'))
// The relay of the same advisory is listed, but it is no second piece of evidence.
const quotes = (await reader('assessments/' + quoted.id)).evidence.filter(e => ['affected', 'relay'].includes(e.role))
assert.deepEqual(quotes.map(e => [e.role, e.document.trust, e.document.origins]), [['affected', 'A', [vendor[0].url]], ['relay', 'B', [vendor[0].url]]])
console.log('Advisory first and inventory first agree, score boundaries, KEV, missing version, dispute and same name OK')

const ids = async id => Object.fromEntries((await known(id)).map(a => [a.id, spell(a)]))
const before = await ids(first)
files.osv('match', records('9.0'))
await sync(main)
const after = await ids(first)
assert.deepEqual(Object.values(after).sort(), expected('immediate', 9))
// Both judgements of the revised advisory now cite its new revision. Nothing else moved.
assert.deepEqual(Object.keys(before).filter(id => !after[id]).map(id => before[id].slice(0, 6)).sort(), ['01 1.4', '01 1.5'])
const [raised] = (await known(first)).filter(a => spell(a).startsWith('01 1.4'))
assert.deepEqual((await reader('assessments/' + raised.id)).history.map(h => [h.urgency, h.score, h.closedReason]), [['immediate', 9, null], ['daily', 8.9, 'replaced']])
const repeat = await send(second, sample('1.4'), 'b1.4', '1.4')
assert.equal(repeat.sbomId, imports['1.4'].sbomId)
await sync(main)
query("INSERT INTO job(kind,payload) SELECT kind,payload FROM job WHERE kind='match' ORDER BY id LIMIT 20")
await settled()
assert.deepEqual(await ids(first), after)
console.log('Score 8.9 to 9.0 changes only the matched version, repeats and replayed jobs change nothing OK')

for (const api of [other, root]) {
  assert.equal((await api('assessments')).total, 0)
  assert.equal((await api('assessments?service=' + first)).total, 0)
  assert.equal((await api('assessments?q=CVE-2026-91001')).total, 0)
  await api('assessments/' + raised.id, null, 404)
}
const matchJob = query(`SELECT max(id) FROM job WHERE kind='match' AND service_id=${second}`)
await reader('jobs/' + matchJob)
await other('jobs/' + matchJob, null, 404)
await root('jobs/' + matchJob, null, 404)
await reader('jobs/' + query("SELECT max(id) FROM job WHERE kind='match' AND service_id IS NULL"), null, 404)
const answer = { conclusion: 'not_affected', rationale: '合成覆核' }
await owner('assessments/' + raised.id + '/reviews', answer, 403, 'POST', { 'Idempotency-Key': random() })
await root('assessments/' + raised.id + '/reviews', answer, 403, 'POST', { 'Idempotency-Key': random() })
console.log('Shipping team and system administrator see no judgement, total or job OK')

const old = await send(first, sample('1.4').replaceAll('1.4', '1.3'), 'b1.3', '1.3', { historical: 'true' })
await settled()
const exempt = async () => (await list(reader, first, '&sbom=' + old.sbomId + '&q=CVE-2026-91001')).map(a => [a.verdict, a.urgency, a.exempt])
assert.deepEqual(await exempt(), [['confirmed', 'immediate', false]])
const build = (await reader('sboms/' + old.sbomId)).build
await owner('builds/' + build.id + '/retirement', { version: build.rowVersion, retired: true, evidence: '合成下架紀錄' }, 200, 'PUT')
assert.deepEqual(await exempt(), [['confirmed', 'immediate', true]])
console.log('Historical build keeps its judgement and is exempt only with proof that it stopped OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await security.browserState() })
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  page.setDefaultTimeout(8000)
  await page.goto('/services')
  await page.locator('.record', { hasText: '先有清冊' }).getByRole('link', { name: '風險判定' }).click()
  await page.getByLabel('漏洞編號或元件名稱').fill('CVE-2026-91003')
  await page.getByRole('button', { name: '篩選' }).click()
  await page.getByText('共 3 筆判定').waitFor()
  await page.getByRole('link', { name: /CVE-2026-91003/ }).first().click()
  await page.getByText('上列 2 份情資引用同一份原始公告，只計一份證據。').waitFor()
  await page.goBack()
  await page.getByLabel('漏洞編號或元件名稱').fill('CVE-2026-91007')
  await page.getByRole('combobox', { name: /^判定/ }).selectOption('suspected')
  await page.getByRole('button', { name: '篩選' }).click()
  await page.getByText('共 3 筆判定').waitFor()
  await page.locator('.record', { hasText: '建置 b1.4' }).getByRole('link', { name: 'CVE-2026-91007' }).click()
  await page.getByRole('heading', { name: '判定理由' }).waitFor()
  await page.getByText('可信來源對這個版本的說法互相矛盾，等待資安團隊覆核。', { exact: true }).waitFor()
  await page.getByText('1.0 起，早於 3.0 受影響').waitFor()
  await page.getByText('payment-service 1.4 → org.example/report-kit 2.0.0').waitFor()
  await page.getByLabel('結論').selectOption('confirmed')
  await page.getByLabel('依據').fill('比對程式碼，2.0.0 含受影響函式')
  await page.getByRole('button', { name: '送出覆核' }).click()
  await page.getByText('資安團隊已覆核。').waitFor({ timeout: 20000 })
  await page.getByRole('heading', { name: '判定紀錄' }).waitFor()
  await page.getByRole('link', { name: '建置 b1.4 · 版本 1.4' }).waitFor()
  await page.setViewportSize({ width: 390, height: 844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
await settled()
const disputed = async id => (await known(id)).filter(a => a.vulnerability.key.endsWith('07')).map(a => a.verdict)
assert.deepEqual(new Set(await disputed(first)), new Set(['confirmed']))
assert.deepEqual(new Set(await disputed(second)), new Set(['suspected']))
const actions = []
for (let cursor = ''; cursor !== null;) {
  const page = await root('admin/audit?limit=100' + (cursor && '&cursor=' + cursor))
  actions.push(...page.items.map(e => e.action))
  cursor = page.nextCursor
}
assert.equal(actions.filter(a => a === 'assessment.review').length, 1)
console.log('Chrome filter, evidence, dependency path and review limited to one service OK')
