// From a vulnerability to the services it reaches, and from a service to the
// proof of a repair: impact, dependencies, comparison, trend and components.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

const { admin, seed, origin, feeds, sql } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const password = random()
sensitive.push(admin.password, admin.totp, password)
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const [pay, ship] = [(await root('teams', { name: '影響付款組' })).id, (await root('teams', { name: '影響物流組' })).id]
const member = async (name, ...memberships) => {
  await root('admin/accounts', { name, password, memberships })
  return (await connect(origin)).login(name, password)
}
const owner = await member('impact-owner', { teamId: pay, role: 'team_owner' })
const payer = await member('impact-payer', { teamId: pay, role: 'viewer' })
const helper = await member('impact-helper', { teamId: ship, role: 'team_owner' })
const key = enrollmentKey()
await root('admin/accounts', { name: 'impact-security', password, roles: ['security_admin'], memberships: [], totp: key.totp })
const security = await (await connect(origin)).login('impact-security', password, key.seed)
const settled = async () => {
  for (let i = 0; query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") !== '0'; i++, await pause(150)) assert.ok(i < 200, 'matching did not finish')
}

const flaw = (n, name, score, title, ...events) => advisory('IMPACT-0' + n, { modified: `2026-12-1${n}T00:00:00Z`, score, summary: title, aliases: ['CVE-2026-9600' + n],
  affected: [{ package: { ecosystem: 'Maven', name: 'org.impact:' + name }, ranges: [{ type: 'ECOSYSTEM', events }] }] })
files.osv('impact', [flaw(1, 'ledger', '9.0', '帳本元件可執行任意程式', { introduced: '1.0' }, { fixed: '1.5' }), flaw(2, 'queue', '7.0', '佇列元件阻斷服務', { introduced: '1.0' }),
  flaw(3, 'report', '6.9', '報表元件資訊外洩', { introduced: '3.0' }), flaw(4, 'codec', '6.9', '編碼元件越界讀取', { introduced: '1.0' })])
const source = (await root('sources', { name: '影響情資', kind: 'osv', url: 'https://feeds/impact/', intervalMinutes: 60 })).id
const review = (await root('sources/' + source + '/trust-reviews', { level: 'A', reason: '合成來源' })).id
await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
await root.job((await root('sources/' + source + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
await settled()

const project = (await owner('projects', { name: '影響商城', teamId: pay })).id
const service = (await owner('services', { name: '影響付款服務', projectId: project })).id
const refund = (await owner('services', { name: '影響退款服務', projectId: project })).id
const dispatch = (await helper('services', { name: '影響派車服務', projectId: (await helper('projects', { name: '影響運送', teamId: ship })).id })).id
// Each edge is written as "parent>child". Without edges the file has no graph.
async function upload(api, serviceId, build, components, edges) {
  const [, version] = build.split('-')
  const file = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: { component: { type: 'application', 'bom-ref': 'app', name: build, version } },
    components: Object.entries(components).map(([name, v]) => ({ type: 'library', 'bom-ref': name, group: 'org.impact', name, version: v, purl: `pkg:maven/org.impact/${name}@${v}` })) }
  if (edges) file.dependencies = ['app', ...Object.keys(components)].map(ref => ({ ref, dependsOn: edges.filter(e => e.startsWith(ref + '>')).map(e => e.split('>')[1]) }))
  const accepted = await api('services/' + serviceId + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
    { buildId: build, version, file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(file)) } })
  await api.job(accepted.jobId)
  return accepted.sbomId
}
const first = await upload(owner, service, 'shop-1.0', { web: '2.0', ledger: '1.0', queue: '1.0', codec: '1.0', report: '2.0' }, ['app>web', 'web>ledger', 'app>queue', 'queue>codec', 'app>report'])
await upload(owner, service, 'shop-1.1', { web: '2.0', ledger: '1.4', queue: '1.0', report: '2.0' }, ['app>web', 'web>ledger', 'app>queue', 'app>report'])
const third = await upload(owner, service, 'shop-1.2', { web: '2.1', ledger: '1.5', queue: '1.1', report: '3.0' }, ['app>web', 'web>ledger', 'app>queue', 'app>report'])
const flat = await upload(owner, refund, 'back-1.0', { ledger: '1.4' })
await upload(helper, dispatch, 'cars-1.0', { ledger: '1.5' }, ['app>ledger'])
await settled()
let clock = Date.now() - 3600000
const runs = async counts => {
  await owner('services/' + service + '/deployments/manual', { environment: 'production', complete: true, observedAt: new Date(clock += 60000).toISOString(), evidence: '合成部署紀錄',
    members: Object.entries(counts).map(([buildId, count]) => ({ buildId, count })) }, 200, 'POST', { 'Idempotency-Key': random() })
}
await runs({ 'shop-1.0': 2, 'shop-1.2': 8 })

// The way from the application to the vulnerable component, and what runs.
const reach = async api => (await api('vulnerabilities/CVE-2026-96001/impact')).items
const [paying, refunding] = await reach(payer)
assert.deepEqual([paying.service.name, paying.project.name, paying.team.name, paying.alerts[0].state], ['影響付款服務', '影響商城', '影響付款組', 'open'])
assert.deepEqual(paying.environments[0].versions.map(v => [v.build, v.verdict, v.count]), [['shop-1.0', 'confirmed', 2], ['shop-1.2', 'none', 8]])
assert.deepEqual(paying.hits.map(h => [h.build.name, h.component.version, h.path.map(s => s.name).join('>')]), [['shop-1.0', '1.0', 'shop-1.0>org.impact/web'], ['shop-1.1', '1.4', 'shop-1.1>org.impact/web']])
assert.deepEqual([refunding.service.name, refunding.hits[0].path, refunding.hits[0].component.category], ['影響退款服務', null, 'unlinked'])
assert.equal((await reach(security)).length, 2)
assert.deepEqual(await reach(helper), [])
console.log('Impact with path, running versions and missing relations OK')

// The first and the third of three inventories.
const pair = `?from=${first}&to=${third}`
const difference = await payer('services/' + service + '/comparison' + pair)
assert.deepEqual([difference.vulnerabilities, difference.components], [{ introduced: 1, fixed: 2, remaining: 1, unclear: 0 }, { added: 0, removed: 1, changed: 4, unchanged: 0 }])
const changes = async () => Object.fromEntries((await payer('services/' + service + '/comparison/vulnerabilities' + pair)).items.map(v => [v.key.slice(-1), v]))
let found = await changes()
assert.deepEqual(Object.entries(found).map(([k, v]) => k + v.change).sort(), ['1fixed', '2remaining', '3introduced', '4fixed'])
assert.deepEqual(found[1].running.map(r => [r.build, r.count]), [['shop-1.0', 2]])
await payer(`services/${service}/comparison?from=${first}&to=${flat}`, null, 404)
await helper('services/' + service + '/comparison' + pair, null, 404)
const trend = await payer('services/' + service + '/trend')
assert.deepEqual(trend.builds.map(b => [b.name, b.critical, b.high, b.medium]), [['shop-1.0', 1, 1, 1], ['shop-1.1', 1, 1, 0], ['shop-1.2', 0, 1, 1]])
assert.ok(trend.weeks.length === 8 && trend.weeks[7].unfinished > 0 && trend.weeks[0].unfinished === 0)
console.log('Comparison of any two inventories and trend OK')

// Components across services, and the tree of one inventory.
const parts = async (api, q = 'org.impact') => (await api('components?limit=100&q=' + q)).items
const ledger = (await parts(payer)).find(c => c.name === 'org.impact/ledger')
assert.deepEqual([ledger.services, ledger.versions, ledger.confirmed], [2, 3, 1])
assert.deepEqual((await parts(helper)).map(c => [c.name, c.services, c.sample.join()]), [['org.impact/ledger', 1, '1.5']])
assert.equal((await parts(security, 'org.impact/ledger'))[0].services, 3)
assert.deepEqual((await helper('components/' + ledger.id + '/occurrences')).items.map(o => o.service.name), ['影響派車服務'])
await helper('components/' + (await parts(payer)).find(c => c.name === 'org.impact/queue').id, null, 404)
const tree = await payer(`sboms/${first}/dependencies?risk=1`)
assert.deepEqual(tree.items.map(d => [d.name, d.leads, d.risk.confirmed]), [['org.impact/queue', true, 1], ['org.impact/web', true, 0]])
assert.equal((await payer(`sboms/${flat}/dependencies`)).total, 0)
console.log('Components and dependency tree OK')

// Help with one service shows that service, and neither the project nor others.
const grants = async teamIds => owner(`services/${service}/grants`, { version: (await owner('services/' + service)).version, teamIds }, 200, 'PUT')
await grants([ship])
assert.deepEqual((await reach(helper)).map(i => i.service.name), ['影響付款服務'])
assert.deepEqual([(await helper('projects/' + project)).services, (await owner('projects/' + project)).services], [1, 2])
assert.deepEqual((await helper('services?project=' + project)).items.map(s => s.name), ['影響付款服務'])
assert.ok(!JSON.stringify([await reach(helper), await parts(helper), await helper('services'), await helper('projects')]).includes('影響退款服務'))
console.log('A grant for one service reveals nothing else OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const errors = []
  const open = async api => {
    const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await api.browserState() })
    const page = await context.newPage()
    page.on('pageerror', e => errors.push(e.message))
    page.on('request', r => { if (!r.url().startsWith(origin)) errors.push(r.url()) })
    page.setDefaultTimeout(8000)
    return page
  }
  const narrow = async page => {
    await page.setViewportSize({ width: 390, height: 844 })
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), 'the page is wider than the screen')
    await page.setViewportSize({ width: 1280, height: 900 })
  }
  // From the vulnerability to the service.
  const page = await open(payer)
  await page.goto('/vulnerabilities/CVE-2026-96001?tab=impact')
  await page.getByText('shop-1.0 1.0 → org.impact/web 2.0 → org.impact/ledger 1.0').waitFor()
  await page.getByText('相依資料不足，清冊未說明由哪個套件引入。').waitFor()
  await narrow(page)
  await page.getByRole('link', { name: '影響付款服務', exact: true }).click()
  await page.getByRole('heading', { name: '影響付款服務', level: 1 }).waitFor()
  await page.getByRole('heading', { name: '風險趨勢' }).waitFor()
  await page.getByRole('button', { name: /^1\.0（建置 shop-1\.0）：嚴重 1、重 1、中 1/ }).focus()
  await page.getByText('production 2 個執行個體').first().waitFor()
  await page.getByText('以表格查看').first().click()
  await page.getByRole('row', { name: /shop-1\.2/ }).waitFor()
  await narrow(page)
  // The newest two are chosen first. The reader picks the first inventory.
  await page.getByRole('link', { name: '比較清冊' }).click()
  const basis = page.getByRole('combobox', { name: /^比較基準/ })
  await basis.selectOption(String(first))
  await page.getByText('新增 1、已修復 2、仍存在 1').waitFor()
  await page.getByText('正式環境仍在運行受影響版本：production 1.0（建置 shop-1.0） 2 個執行個體').first().waitFor()
  assert.ok(page.url().includes('from=' + first) && page.url().includes('to=' + third))
  await narrow(page)
  await runs({ 'shop-1.2': 10 })
  found = await changes()
  assert.deepEqual([found[1].running, found[1].unproven, found[1].alert.state], [[], [], 'open'])
  await page.reload()
  await page.getByText(/^正式環境最新完整快照（production .+）沒有受影響版本。$/).first().waitFor()
  await page.getByRole('combobox', { name: /^顯示/ }).first().selectOption('introduced')
  await page.getByRole('link', { name: 'CVE-2026-96003' }).waitFor()
  await page.getByRole('link', { name: 'CVE-2026-96001' }).waitFor({ state: 'detached' })
  // The tree opens one level at a time, and says when there is none.
  await page.goto('/sboms/' + first)
  await page.getByRole('button', { name: 'org.impact/web 的相依套件' }).click()
  await page.getByRole('list', { name: 'org.impact/web 的相依套件' }).getByText(/1 個漏洞，最高 CVSS 9\.0/).waitFor()
  await narrow(page)
  await page.goto('/sboms/' + flat)
  await page.getByText('相依資料不足。清冊沒有說明應用程式直接使用哪些套件').waitFor()
  await page.getByRole('link', { name: '返回專案與服務', exact: true }).click()
  await page.getByRole('link', { name: '元件', exact: true }).click()
  await page.getByLabel('元件名稱或套件座標').fill('org.impact/ledger')
  await page.getByRole('button', { name: '篩選' }).click()
  await page.getByRole('link', { name: 'org.impact/ledger' }).click()
  await page.getByRole('link', { name: '影響退款服務' }).waitFor()
  await narrow(page)
  await page.goto('/projects/' + project)
  await page.getByText('2 個可查看的服務').waitFor()
  await narrow(page)

  const guest = await open(helper)
  await guest.goto('/projects/' + project)
  await guest.getByText('1 個可查看的服務').waitFor()
  await guest.goto('/vulnerabilities/CVE-2026-96001?tab=impact')
  await guest.getByRole('link', { name: '影響付款服務', exact: true }).waitFor()
  assert.equal(await guest.getByText('影響退款服務').count(), 0)
  await grants([])
  await guest.reload()
  await guest.getByText('你可查看的服務沒有命中這個漏洞。').waitFor()
  await guest.goto('/services/' + service)
  await guest.getByRole('alert').waitFor()
  assert.equal(await guest.getByText('影響付款服務').count(), 0)
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
console.log('Browser impact, comparison, trend, tree and withdrawn grant OK')
