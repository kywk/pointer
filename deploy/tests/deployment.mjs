// Where versions run: parallel versions, removal, rollback, late and
// contradictory evidence, inventory gaps, roles and CD credentials.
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
const [pay, ship] = [(await root('teams', { name: '部署付款組' })).id, (await root('teams', { name: '部署物流組' })).id]
const member = async (name, teamId, role) => {
  await root('admin/accounts', { name, password, memberships: [{ teamId, role }] })
  return (await connect(origin)).login(name, password)
}
const owner = await member('deploy-owner', pay, 'team_owner')
const developer = await member('deploy-developer', pay, 'developer')
const other = await member('deploy-other', ship, 'team_owner')
const key = enrollmentKey()
await root('admin/accounts', { name: 'deploy-security', password, roles: ['system_admin', 'security_admin'], totp: key.totp })
const security = await (await connect(origin)).login('deploy-security', password, key.seed)
const project = (await owner('projects', { name: '部署專案', teamId: pay })).id
const service = (await owner('services', { name: '部署付款服務', projectId: project })).id
const neighbour = (await owner('services', { name: '部署退款服務', projectId: project })).id
const path = 'services/' + service + '/deployments'

const image = letter => 'sha256:' + letter.repeat(64)
const images = { 'pay-1.4': image('4'), 'pay-1.5': image('5'), 'pay-1.6': image('6') }
const sboms = {}
for (const version of ['1.4', '1.5']) {
  const accepted = await owner('services/' + service + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
    { buildId: 'pay-' + version, version, imageDigest: images['pay-' + version], historical: String(version === '1.4'),
      file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(sample(version)) } })
  await owner.job(accepted.jobId)
  sboms[version] = accepted.sbomId
}
files.osv('deployed', [advisory('DEPLOY-01', { modified: '2026-12-20T00:00:00Z', score: '9.0', aliases: ['CVE-2026-92001'],
  affected: [{ package: { ecosystem: 'Maven', name: 'org.example:ledger' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed: '1.5' }] }] }] })])
const source = (await security('sources', { name: '部署情資', kind: 'osv', url: 'https://feeds/deployed/', intervalMinutes: 60 })).id
const review = (await root('sources/' + source + '/trust-reviews', { level: 'A', reason: '合成來源' })).id
await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
await security.job((await security('sources/' + source + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
for (let i = 0; query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") !== '0'; i++, await pause(150)) assert.ok(i < 200)

const credential = async (serviceId, environment) => {
  const secret = random()
  sensitive.push(secret)
  const { id } = await security('admin/credentials', { name: random().slice(0, 12), kind: 'cd', serviceId, environment, secret })
  return { id, headers: { Authorization: `Bearer ${id}.${secret}` } }
}
const cd = await connect(origin)
const production = await credential(service, 'production')
const start = Date.now()
const at = hours => new Date(start + hours * 3600000).toISOString()
const members = counts => Object.entries(counts).map(([buildId, count]) => ({ buildId, imageDigest: images[buildId], count }))
const snapshot = (snapshotId, hours, counts, extra = {}) => ({ snapshotId, environment: 'production', observedAt: at(hours), complete: true, members: members(counts), ...extra })
const event = (eventId, hours, action, buildId) => ({ eventId, environment: 'production', observedAt: at(hours), action, buildId, imageDigest: images[buildId] })
const post = (kind, body, status = 200, headers = production.headers) => cd(path + '/' + kind, body, status, 'POST', headers)
const current = async (api = developer) => (await api(path)).items.find(e => e.name === 'production')
const spell = e => [e.state, ...e.versions.map(v => v.buildId + ':' + (v.count ?? '-') + (v.status === 'running' ? '' : '?')), ...e.conflicts.map(c => c.code + '=' + c.builds)].join(' ')
const expect = async text => assert.equal(spell(await current()), text)

// Ten instances, from 1.4 to 1.5.
await post('snapshots', snapshot('s1', -9, { 'pay-1.4': 10 }))
await post('events', event('e1', -8, 'deploy', 'pay-1.5'))
await expect('confirmed pay-1.4:10 pay-1.5:-')
await post('snapshots', snapshot('s2', -7, { 'pay-1.5': 8, 'pay-1.4': 2 }))
await expect('confirmed pay-1.4:2 pay-1.5:8')
const both = await current()
assert.equal(both.production, true)
assert.deepEqual(both.versions.map(v => [v.version, v.gap, v.sbomId]), [['1.4', null, sboms['1.4']], ['1.5', null, sboms['1.5']]])
assert.ok(both.versions[0].risks.immediate > both.versions[1].risks.immediate)
await post('events', event('e2', -6, 'remove', 'pay-1.4'))
await expect('confirmed pay-1.4:2? pay-1.5:8')
await post('snapshots', snapshot('s3', -5, { 'pay-1.5': 10 }))
await expect('confirmed pay-1.5:10')
console.log('Versions 1.4 and 1.5 side by side, exit proven only by a complete snapshot OK')

// Repeats and late evidence change nothing, but late evidence is kept.
const again = await post('snapshots', snapshot('s2', -7, { 'pay-1.4': 2, 'pay-1.5': 8 }))
assert.equal((await post('snapshots', snapshot('s2', -7, { 'pay-1.5': 8, 'pay-1.4': 2 }))).id, again.id)
assert.equal((await post('snapshots', snapshot('s2', -7, { 'pay-1.5': 10 }), 409)).code, 'report_conflict')
await post('snapshots', snapshot('late', -7.5, { 'pay-1.4': 10 }))
await post('events', event('late', -8.5, 'deploy', 'pay-1.4'))
await expect('confirmed pay-1.5:10')
await post('snapshots', snapshot('same', -5, { 'pay-1.4': 1, 'pay-1.5': 9 }))
await expect('unconfirmed pay-1.4:- pay-1.5:- same_time=pay-1.4,pay-1.5')
await post('snapshots', snapshot('s4', -4, { 'pay-1.5': 10 }))
await expect('confirmed pay-1.5:10')
assert.equal((await developer(path + '/reports')).total, 9)
console.log('Repeated, late and contradictory reports OK')

// A retired historical build loses its exemption when it runs again.
const urgent = async () => (await developer('assessments?q=CVE-2026-92001&sbom=' + sboms['1.4'])).items.map(a => [a.verdict, a.urgency, a.exempt])
let build = (await developer('sboms/' + sboms['1.4'])).build
await owner('builds/' + build.id + '/retirement', { version: build.rowVersion, retired: true, evidence: '合成下架紀錄' }, 200, 'PUT')
assert.deepEqual(await urgent(), [['confirmed', 'immediate', true]])
await post('events', event('e3', -3, 'rollback', 'pay-1.4'))
await expect('confirmed pay-1.4:- pay-1.5:10')
assert.deepEqual(await urgent(), [['confirmed', 'immediate', false]])
build = (await developer('sboms/' + sboms['1.4'])).build
assert.equal(build.retiredAt, null)
const refused = await owner('builds/' + build.id + '/retirement', { version: build.rowVersion, retired: true, evidence: '合成下架紀錄' }, 409, 'PUT')
assert.equal(refused.code, 'still_deployed')
console.log('Rollback brings the version back and withdraws its retirement OK')

for (const api of [other, root]) {
  await api(path, null, 404)
  await api(path + '/reports', null, 404)
}
const manual = { environment: 'production', observedAt: at(-1), complete: true, evidence: '合成主控台紀錄', members: members({ 'pay-1.5': 10 }) }
const enter = (api, status) => api(path + '/manual', manual, status, 'POST', { 'Idempotency-Key': random() })
await enter(developer, 403)
await enter(other, 404)
await enter(root, 404)
await enter(cd, 401)
const wrong = await credential(service, 'test')
const foreign = await credential(neighbour, 'production')
const body = event('denied', -1, 'remove', 'pay-1.4')
await post('events', body, 403, wrong.headers)
await post('events', body, 403, foreign.headers)
await post('events', body, 401, {})
await owner(path + '/events', body, 401)
await post('events', { ...body, observedAt: at(2) }, 422)
await post('snapshots', { ...snapshot('twice', -1, {}), members: [...members({ 'pay-1.5': 1 }), ...members({ 'pay-1.5': 2 })] }, 422)
await expect('confirmed pay-1.4:- pay-1.5:10')
console.log('Developer, other team, system administrator and foreign CD credentials refused OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await owner.browserState() })
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  page.setDefaultTimeout(8000)
  await page.goto('/services')
  await page.locator('.record', { hasText: '部署付款服務' }).getByRole('link', { name: '部署狀態' }).click()
  const place = page.getByRole('region', { name: 'production' })
  await place.getByText('版本 1.4 · 建置 pay-1.4').waitFor()
  await place.getByText('數量未回報').waitFor()
  await place.getByText('10 個執行個體').waitFor()
  await place.getByText('快照之後另有變動').waitFor()
  await page.getByLabel('環境', { exact: true }).fill('production')
  await page.getByLabel('建置識別碼').fill('pay-1.5')
  await page.getByLabel('執行個體數量').fill('10')
  await page.getByLabel('以上是此環境當時的全部版本').check()
  await page.getByLabel('證據與查證方式').fill('主控台顯示十個執行個體')
  await page.getByRole('button', { name: '登錄部署紀錄' }).click()
  await page.getByText('已登錄部署紀錄。').waitFor()
  await place.getByText('部署待確認').waitFor()
  await place.getByText('手動紀錄未列出 CD 回報仍在運行的版本：pay-1.4').waitFor()
  await place.getByText('版本 1.4 · 建置 pay-1.4').waitFor()
  await page.locator('.record', { hasText: '主控台顯示十個執行個體' }).getByText('手動登錄').waitFor()
  await page.setViewportSize({ width: 390, height: 844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  assert.deepEqual(errors, [])
  await expect('unconfirmed pay-1.4:- pay-1.5:10 manual_cd=pay-1.4')

  // The next listing from CD settles it. Its new version has no inventory yet.
  await post('snapshots', snapshot('s5', 0, { 'pay-1.5': 9, 'pay-1.6': 1 }))
  await page.reload()
  await place.getByText('建置 pay-1.6').waitFor()
  await place.getByText('找不到這個建置的清冊，風險尚未評估，不能視為安全。').waitFor()
  assert.equal(await place.getByText('pay-1.4').count(), 0)
} finally {
  await browser.close()
}
await expect('confirmed pay-1.5:9 pay-1.6:1')
const newest = (await current()).versions[1]
assert.deepEqual([newest.gap, newest.risks, newest.version], ['no_inventory', null, null])
console.log('Chrome manual entry, conflict, settlement and missing inventory OK')

await security('admin/credentials/' + production.id, { version: 1 }, 200, 'DELETE')
await post('events', event('after', 0, 'deploy', 'pay-1.4'), 401)
const entries = []
for (let cursor = ''; cursor !== null;) {
  const page = await root('admin/audit?limit=100' + (cursor && '&cursor=' + cursor))
  entries.push(...page.items)
  cursor = page.nextCursor
}
const count = action => entries.filter(e => e.action === action && e.actor === 'cd:' + production.id).length
assert.deepEqual([count('deployment.snapshot'), count('deployment.event'), count('build.reopen')], [7, 4, 1])
assert.equal(entries.filter(e => e.action === 'deployment.manual').length, 1)
console.log('Revoked credential refused, every report has an audit entry OK')
