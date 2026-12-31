// From a confirmed hit to a proven fix: parallel versions, rollback, late
// evidence, accepted risks, expiry, historical builds and team separation.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

const { admin, seed, origin, feeds, sql } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const sample = version => readFileSync(new URL(`../samples/payment-${version}.cdx.json`, import.meta.url), 'utf8')
const password = random()
sensitive.push(admin.password, admin.totp, password)
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const [pay, ship] = [(await root('teams', { name: '告警付款組' })).id, (await root('teams', { name: '告警物流組' })).id]
const member = async (name, teamId, role) => {
  await root('admin/accounts', { name, password, memberships: [{ teamId, role }] })
  return (await connect(origin)).login(name, password)
}
const guarded = async (name, memberships, ...roles) => {
  const key = enrollmentKey()
  await root('admin/accounts', { name, password, roles: ['security_admin', ...roles], memberships, totp: key.totp })
  return (await connect(origin)).login(name, password, key.seed)
}
const developer = await member('alert-developer', pay, 'developer')
const viewer = await member('alert-viewer', pay, 'viewer')
const other = await member('alert-other', ship, 'team_owner')
// The team owner is a security administrator too, and still needs a colleague.
const owner = await guarded('alert-owner', [{ teamId: pay, role: 'team_owner' }])
const security = await guarded('alert-security', [], 'system_admin')
const project = (await owner('projects', { name: '告警專案', teamId: pay })).id
const [service, archive] = [(await owner('services', { name: '告警付款服務', projectId: project })).id, (await owner('services', { name: '告警歷史服務', projectId: project })).id]

const image = version => 'sha256:' + version.at(-1).repeat(64)
async function settled() {
  for (let i = 0; i < 200; i++, await pause(150)) {
    if (query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0') return
  }
  assert.fail('matching did not finish')
}
const send = async (id, version, content = sample(version), extra = {}) => {
  const accepted = await owner('services/' + id + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
    { buildId: 'pay-' + version, version, imageDigest: image(version), ...extra, file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(content) } })
  await owner.job(accepted.jobId)
}
const sync = async id => {
  await root.job((await root('sources/' + id + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
  await settled()
}
const source = async (name, kind, path) => {
  const id = (await root('sources', { name, kind, url: 'https://feeds/' + path, intervalMinutes: 60 })).id
  const review = (await root('sources/' + id + '/trust-reviews', { level: 'A', reason: '合成來源' })).id
  await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
  await sync(id)
  return id
}
const maven = (name, fixed) => ({ package: { ecosystem: 'Maven', name: 'org.example:' + name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed }] }] })
const record = (n, score, affected, modified = '2026-12-20T00:00:00Z') => advisory('ALERT-0' + n, { modified, score, aliases: ['CVE-2026-9300' + n], affected: [affected] })
const publish = (score, modified) => files.osv('alerts', [record(1, '9.0', maven('ledger', '1.5')), record(2, score, maven('web-kit', '4.0'), modified), record(3, '9.0', maven('report-kit', '3.0'))])
publish('8.9')
files.osv('alerts-second', [advisory('DOUBT-03', { modified: '2026-12-20T00:00:00Z', score: '7.0', aliases: ['CVE-2026-93003'], affected: [maven('report-kit', '1.5')] })])
await source('告警第二來源', 'osv', 'alerts-second/')
const main = await source('告警主要來源', 'osv', 'alerts/')

const find = async (n, filter = '', api = viewer) => (await api(`alerts?limit=100&q=CVE-2026-9300${n}&service=${service}${filter}`)).items
const spell = a => [a.kind, a.state, a.standing, a.urgency, a.score, ...a.versions.map(v => v.version + ':' + v.state)].join(' ')
const expect = async (n, ...lines) => assert.deepEqual((await find(n)).map(spell), lines)
const notices = id => query(`SELECT string_agg(event||' '||urgency,', ' ORDER BY id) FROM notice WHERE alert_id=${id}`)
const act = async (api, id, action, status = 200, extra = {}) => api('alerts/' + id + '/actions', { version: (await viewer('alerts/' + id)).version, action, ...extra }, status)
const take = async id => { for (const action of ['acknowledge', 'start']) await act(developer, id, action) }

const secret = random()
sensitive.push(secret)
const cd = await connect(origin)
const credential = (await security('admin/credentials', { name: 'alert-cd', kind: 'cd', serviceId: service, environment: 'production', secret })).id
const start = Date.now()
const report = (kind, id, hours, body) => cd(`services/${service}/deployments/${kind}`, { [kind === 'events' ? 'eventId' : 'snapshotId']: id, environment: 'production',
  observedAt: new Date(start + hours * 3600000).toISOString(), ...body }, 200, 'POST', { Authorization: `Bearer ${credential}.${secret}` })
const snapshot = (id, hours, counts) => report('snapshots', id, hours, { complete: true, members: Object.entries(counts).map(([version, count]) => ({ buildId: 'pay-' + version, imageDigest: image(version), count })) })
const event = (id, hours, action, version) => report('events', id, hours, { action, buildId: 'pay-' + version, imageDigest: image(version) })

for (const version of ['1.4', '1.5']) await send(service, version)
await settled()
await expect(1, 'build open affected immediate 9 1.4:affected')
await snapshot('s1', -9, { 1.4: 10 })
await event('e1', -8, 'deploy', '1.5')
await snapshot('s2', -7, { 1.5: 8, 1.4: 2 })
const promoted = 'build promoted affected immediate 9 1.4:affected'
await expect(1, 'production open affected immediate 9 1.4:affected', promoted)
const [first, warning] = await find(1)
assert.equal((await viewer('alerts/' + warning.id)).successor.id, first.id)
assert.deepEqual([notices(warning.id), notices(first.id)], ['opened immediate', 'opened immediate'])
console.log('Warning before deployment becomes one production alert OK')

await take(first.id)
await act(developer, first.id, 'fix')
const refused = async codes => {
  assert.equal((await act(developer, first.id, 'verify', 409)).code, 'not_proven')
  assert.deepEqual((await viewer('alerts/' + first.id)).blockers, codes)
}
await refused([{ code: 'still_affected', builds: ['pay-1.4'] }])
await event('e2', -6, 'remove', '1.4')
await refused([{ code: 'still_affected', builds: ['pay-1.4'] }])
await snapshot('s3', -5, { 1.5: 10 })
await expect(1, 'production fixed cleared immediate 9 1.4:exited', promoted)
await act(developer, first.id, 'verify')
await snapshot('late', -7.5, { 1.4: 10 })
await expect(1, 'production closed cleared immediate 9 1.4:exited', promoted)
await event('e3', -4, 'rollback', '1.4')
const rollback = ['production open affected immediate 9 1.4:affected', 'production closed cleared immediate 9 1.4:exited', promoted]
await expect(1, ...rollback)
const [again] = await find(1)
assert.equal((await viewer('alerts/' + again.id)).predecessor.id, first.id)
assert.deepEqual([notices(first.id), notices(again.id)], ['opened immediate', 'opened immediate'])
await event('e3', -4, 'rollback', '1.4')
await snapshot('later', -5.5, { 1.5: 10 })
query("INSERT INTO job(kind,payload) SELECT kind,payload FROM job WHERE kind='match' ORDER BY id DESC LIMIT 10")
await sync(main)
await expect(1, ...rollback)
assert.equal(notices(again.id), 'opened immediate')
console.log('Closing needs a complete snapshot, rollback opens a linked case, late and repeated facts change nothing OK')

for (const api of [other, root]) {
  assert.equal((await api('alerts')).total, 0)
  assert.equal((await api('alerts?q=CVE-2026-93001')).total, 0)
  for (const path of ['', '/activities', '/assignees']) await api('alerts/' + again.id + path, null, 404)
  await act(api, again.id, 'acknowledge', 404)
}
await act(viewer, again.id, 'acknowledge', 403)
assert.deepEqual((await viewer('alerts/' + again.id)).actions, [])
await developer('alerts/' + again.id + '/actions', { version: again.version + 5, action: 'acknowledge' }, 409)
console.log('Shipping team and system administrator see no alert, viewer cannot act OK')

const both = '1.4:affected 1.5:affected'
const [risk] = await find(2, '&kind=production')
assert.equal(spell(risk), 'production open affected daily 8.9 ' + both)
await take(risk.id)
const view = () => viewer('alerts/' + risk.id)
const request = async (api, status = 200, change = {}) => {
  const { version, versions } = await view()
  return api('alerts/' + risk.id + '/risk-requests', { version, builds: versions.map(v => v.id), rationale: '合成理由', expiresAt: new Date(Date.now() + 86400000).toISOString(), ...change }, status)
}
const decide = async (api, id, status = 200, approve = true) => api('risk-requests/' + id + '/decisions', { version: (await view()).version, approve, reason: '合成依據' }, status)
await request(developer, 403)
await request(security, 403)
await request(owner, 422, { builds: [risk.versions[0].id] })
const asked = (await request(owner)).id
assert.equal((await decide(owner, asked, 403)).code, 'own_request')
await decide(developer, asked, 403)
await decide(security, asked)
assert.equal((await view()).state, 'accepted')
files.put('alerts-kev.json', { catalogVersion: '2026.12.21', dateReleased: '2026-12-21T00:00:00Z', count: 1, vulnerabilities: [{ cveID: 'CVE-2026-93002', vendorProject: 'Example',
  product: 'Web Kit', vulnerabilityName: '合成已遭利用漏洞', dateAdded: '2026-12-21', shortDescription: '合成', requiredAction: '更新', dueDate: '2026-12-28', knownRansomwareCampaignUse: 'Unknown', notes: '' }] })
await source('告警已遭利用', 'kev', 'alerts-kev.json')
assert.equal(spell(await view()), 'production review affected immediate 8.9 ' + both)
await decide(security, (await request(owner)).id)
publish('9.0', '2026-12-21T00:00:00Z')
await sync(main)
assert.equal(spell(await view()), 'production review affected immediate 9 ' + both)
await decide(security, (await request(owner)).id)
query(`UPDATE alert SET accepted_until=now()-interval '1 second' WHERE id=${risk.id}`)
for (let i = 0; (await view()).state !== 'open'; i++, await pause(250)) assert.ok(i < 80, 'the acceptance did not end')
assert.equal(notices(risk.id), 'opened daily, raised immediate, raised immediate, expired immediate')
assert.deepEqual((await view()).requests.map(r => [r.decision, r.requestedBy.name, r.decidedBy.name]), Array(3).fill(['approved', 'alert-owner', 'alert-security']))
console.log('Own approval refused, KEV and 9.0 end an acceptance, expiry opens the alert again OK')

const old = version => sample('1.4').replaceAll('1.4', version)
await send(archive, '1.2', old('1.2'), { historical: 'true', retirementEvidence: '合成下架紀錄' })
await settled()
assert.equal((await viewer('alerts?service=' + archive)).total, 0)
await send(archive, '1.3', old('1.3'), { historical: 'true' })
await settled()
const kept = (await viewer('alerts?q=CVE-2026-93001&service=' + archive)).items
assert.deepEqual(kept.map(spell), ['build open affected immediate 9 1.3:affected'])
console.log('Historical build proven stopped stays silent, unknown one warns OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const errors = []
  const open = async api => {
    const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await api.browserState() })
    const page = await context.newPage()
    page.on('pageerror', e => errors.push(e.message))
    page.setDefaultTimeout(8000)
    return page
  }
  const [mine, theirs] = [await open(owner), await open(security)]
  await mine.goto('/services')
  await mine.locator('.record', { hasText: '告警付款服務' }).getByRole('link', { name: '告警', exact: true }).click()
  await mine.getByLabel('漏洞編號').fill('CVE-2026-93002')
  await mine.getByRole('combobox', { name: /^類型/ }).selectOption('production')
  await mine.getByRole('button', { name: '篩選' }).click()
  await mine.getByText('共 1 筆告警').waitFor()
  await mine.getByRole('link', { name: 'CVE-2026-93002 · 告警付款服務' }).click()
  await mine.getByText('仍有受影響版本：pay-1.4、pay-1.5').waitFor()
  await mine.getByRole('tab', { name: '處理與歷程', exact: true }).click()
  await mine.getByLabel('備註').fill('先確認呼叫路徑')
  await mine.getByRole('button', { name: '接手' }).click()
  await mine.getByRole('button', { name: '開始處理' }).click()
  await mine.getByLabel('版本 1.4 · 建置 pay-1.4').check()
  await mine.getByLabel('版本 1.5 · 建置 pay-1.5').check()
  const day = new Date(Date.now() + 7 * 86400000)
  await mine.getByLabel('到期日').fill([day.getFullYear(), String(day.getMonth() + 1).padStart(2, '0'), String(day.getDate()).padStart(2, '0')].join('-'))
  await mine.getByLabel('理由').fill('受影響函式未啟用')
  await mine.getByRole('button', { name: '申請接受風險' }).click()
  await mine.getByText('由申請人以外的資安管理者核准。').waitFor()
  assert.equal(await mine.getByRole('button', { name: '核准' }).count(), 0)
  await mine.locator('.record', { hasText: '先確認呼叫路徑' }).getByText('接手').waitFor()
  await mine.setViewportSize({ width: 390, height: 844 })
  assert.ok(await mine.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))

  await theirs.goto('/alerts?pending=1')
  await theirs.getByRole('link', { name: 'CVE-2026-93002 · 告警付款服務' }).click()
  await theirs.getByRole('tab', { name: '處理與歷程', exact: true }).click()
  await theirs.getByLabel('核准或拒絕的依據').fill('已核對設定')
  await theirs.getByRole('button', { name: '核准' }).click()
  await theirs.getByText(/^已接受風險至/).waitFor()

  // One answer for the same dispute in several builds.
  await theirs.goto('/assessments?verdict=suspected&q=CVE-2026-93003')
  const boxes = theirs.getByRole('checkbox', { name: /^選取 CVE-2026-93003 告警/ })
  await boxes.first().waitFor()
  assert.equal(await boxes.count(), 4)
  for (const box of await boxes.all()) await box.check()
  await theirs.getByLabel('結論').selectOption('confirmed')
  await theirs.getByLabel('依據').fill('比對程式碼，2.0.0 含受影響函式')
  await theirs.getByRole('button', { name: '送出批次覆核' }).click()
  await boxes.first().waitFor({ state: 'detached', timeout: 20000 })
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
await settled()
await expect(3, 'production open affected immediate 9 ' + both)
console.log('Chrome handling, separate approval and batch review OK')

const actors = await Promise.all([owner, developer, security].map(async api => 'account:' + (await api('me')).id))
const entries = []
for (let cursor = ''; cursor !== null;) {
  const page = await root('admin/audit?limit=100' + (cursor && '&cursor=' + cursor))
  entries.push(...page.items.filter(e => actors.includes(e.actor)))
  cursor = page.nextCursor
}
const count = action => entries.filter(e => e.action === action).length
assert.deepEqual(['alert.verify', 'risk.request', 'assessment.review'].map(count), [1, 4, 4])
console.log('Closing, requests and reviews have audit entries OK')
