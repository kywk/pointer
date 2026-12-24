// The same public intelligence by connection, by proxy and by bundle. Prints a
// snapshot of all judgements, which must be the same for the three ways in.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

// Without a mirror, the server reads the sites itself.
const { admin, seed, origin, feeds, sql, mirror, bundles, snapshot } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const password = random()
sensitive.push(admin.password, admin.totp, password)
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()
const cli = (...options) => execFileSync(mirror[0], [...mirror.slice(1), ...options], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const team = async name => (await root('teams', { name })).id
const [pay, ship] = [await team('離線付款組'), await team('離線物流組')]
const member = async (name, teamId) => {
  await root('admin/accounts', { name, password, memberships: [{ teamId, role: 'team_owner' }] })
  return (await connect(origin)).login(name, password)
}
const payer = await member('offline-pay', pay)
const shipper = await member('offline-ship', ship)
const key = enrollmentKey()
await root('admin/accounts', { name: 'offline-security', password, roles: ['security_admin'], totp: key.totp })
const security = await (await connect(origin)).login('offline-security', password, key.seed)

const library = (name, version) => ({ type: 'library', 'bom-ref': name, name: 'org.example/' + name, version, purl: `pkg:maven/org.example/${name}@${version}` })
async function service(api, teamId, name, components) {
  const project = (await api('projects', { name: name + '專案', teamId })).id
  const id = (await api('services', { name, projectId: project })).id
  const bom = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: { component: { type: 'application', 'bom-ref': 'app', name, version: '1.0' } },
    components, dependencies: [{ ref: 'app', dependsOn: components.map(c => c['bom-ref']) }] }
  const { jobId } = await api('services/' + id + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
    { buildId: 'b1', version: '1.0', file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(bom)) } })
  await api.job(jobId)
  return id
}
const settlement = await service(payer, pay, '離線對帳', [library('settle-core', '2.1'), library('receipt-kit', '1.0')])
const routing = await service(shipper, ship, '離線路線', [library('route-planner', '4.2')])
async function settled() {
  for (let i = 0; i < 200; i++, await pause(150)) {
    if (query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0') return
  }
  assert.fail('matching did not finish')
}

const affected = (name, fixed) => [{ package: { ecosystem: 'Maven', name: 'org.example:' + name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed }] }] }]
const record = (n, day, score, name, fixed) => advisory('OFFLINE-' + n, { modified: `2026-12-${day}T00:00:00Z`, score, aliases: ['CVE-2026-9800' + n], summary: '離線公告 ' + n, affected: affected(name, fixed) })
const kev = (day, ...numbers) => files.put('offline-kev.json', { catalogVersion: day, dateReleased: `2026-12-${day}T00:00:00Z`, count: numbers.length, vulnerabilities: numbers.map(n => ({ cveID: 'CVE-2026-9800' + n, vendorProject: 'Example',
  product: 'p', vulnerabilityName: '離線目錄 ' + n, dateAdded: '2026-12-10', shortDescription: '合成', requiredAction: '更新', dueDate: '2026-12-31', knownRansomwareCampaignUse: 'Unknown', notes: '' })) })
const news = (...numbers) => files.put('offline-news.xml', '<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>' + numbers.map(n =>
  `<item><title>離線報導 CVE-2026-9800${n}</title><link>https://news.example/offline/${n}</link><guid>offline-${n}</guid><pubDate>Tue, 1${n} Dec 2026 00:00:00 GMT</pubDate></item>`).join('') + '</channel></rss>')
const sources = [['離線 OSV', 'osv', 'https://feeds/offline/', 'A'], ['離線 KEV', 'kev', 'https://feeds/offline-kev.json', 'A'], ['離線新聞', 'feed', 'https://feeds/offline-news.xml', null]]
const publish = {
  1() {
    files.osv('offline', [record('1', 20, '8.9', 'settle-core', '3.0'), record('2', 19, '6.9', 'receipt-kit', '2.0'), record('3', 18, '7.0', 'route-planner', '4.0')])
    kev(20, '2', '4')
    news('1')
  },
  // A raised score, a new advisory and an entry that left the catalog.
  2() {
    files.osv('offline', [record('5', 22, '9.0', 'route-planner', '5.0'), record('1', 21, '9.0', 'settle-core', '3.0'), record('2', 19, '6.9', 'receipt-kit', '2.0'), record('3', 18, '7.0', 'route-planner', '4.0')])
    kev(22, '4')
    news('1', '5')
  },
  3: () => news('1', '5', '2'),
}
const listed = async () => (await payer('sources?limit=100')).items.filter(s => s.url.startsWith('https://feeds/offline'))

async function approve() {
  for (const [name, , , level] of sources) {
    if (!level) continue
    const { id } = (await listed()).find(s => s.name === name)
    const review = (await root('sources/' + id + '/trust-reviews', { level, reason: '合成來源' })).id
    await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
  }
}
async function read() {
  for (const { id } of await listed()) {
    const { jobId } = await root('sources/' + id + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })
    await root.job(jobId)
  }
}
async function judgements() {
  await settled()
  const result = {}
  for (const [name, api, id] of [['settlement', payer, settlement], ['routing', shipper, routing]]) {
    result[name] = {
      assessments: (await api('assessments?limit=100&service=' + id)).items
        .map(a => [a.vulnerability?.key, a.component?.name, a.component?.version, a.category, a.verdict, a.reason, a.urgency, a.score].join(' ')).sort(),
      alerts: (await api('alerts?limit=100&service=' + id)).items.map(a => [a.vulnerability.key, a.component?.name, a.urgency, a.state].join(' ')).sort(),
    }
  }
  result.documents = query(`SELECT concat_ws(' ',s.name,s.trust,d.external_id,encode(r.digest,'hex'),r.withdrawn,(SELECT count(*) FROM document_revision WHERE document_id=d.id))
 FROM document d JOIN source s ON s.id=d.source_id JOIN document_revision r ON r.id=d.revision_id WHERE s.url LIKE 'https://feeds/offline%' ORDER BY s.url,d.external_id`).split('\n')
  return result
}
const results = []

if (!mirror) {
  publish[1]()
  for (const [name, kind, url] of sources) await root('sources', { name, kind, url, intervalMinutes: 1440 })
  await approve()
  await read()
  results.push(await judgements())
  publish[2]()
  await read()
  results.push(await judgements())
} else {
  await offline()
}
assert.ok(results[0].settlement.assessments.length >= 2 && results[0].settlement.alerts.length && results[1].routing.alerts.length, JSON.stringify(results))
writeFileSync(snapshot, JSON.stringify(results, null, 1))
console.log('Same sources, inventories and judgements recorded for the comparison of connection modes OK')

async function offline() {
  writeFileSync(join(bundles, 'sources.json'), JSON.stringify(sources.map(([name, kind, url]) => ({ name, kind, url }))), { mode: 0o644 })
  cli('key', 'create', '--private', '/bundles/signer.key', '--public', '/bundles/signer.pub')
  const create = (name, ...options) => {
    cli('bundle', 'create', '--state', '/bundles/state', '--key', '/bundles/signer.key', '--sources', '/bundles/sources.json', '--out', '/bundles/' + name, ...options)
    return readFileSync(join(bundles, name))
  }
  const send = async (name, body, state = 'succeeded') => {
    const { jobId, importId } = await root('intelligence/imports?name=' + name, body, 202, 'POST', { 'Idempotency-Key': random(), 'Content-Type': 'application/zip' })
    await root.job(jobId, state)
    return root('intelligence/imports/' + importId)
  }
  publish[1]()
  const full = create('full.zip')
  assert.equal(JSON.parse(cli('bundle', 'inspect', '--public', '/bundles/signer.pub', '/bundles/full.zip')).version, 1)
  publish[2]()
  const second = create('second.zip', '--mode', 'incremental')
  publish[3]()
  const third = create('third.zip', '--mode', 'incremental')

  // The server really has no way out.
  const probe = (await root('sources', { name: '無法連線', kind: 'feed', url: 'https://feeds/unreachable.xml', intervalMinutes: 1440 })).id
  const { jobId } = await root('sources/' + probe + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })
  assert.equal((await root.job(jobId, 'failed')).errorCode, 'network')
  await root('sources/' + probe, { version: 1, enabled: false, intervalMinutes: 1440 }, 200, 'PUT')

  assert.equal((await send('full.zip', full, 'failed')).errorCode, 'untrusted_signer')
  await security('intelligence/imports?name=x', full, 403, 'POST', { 'Idempotency-Key': random(), 'Content-Type': 'application/zip' })
  await payer('intelligence/signers', null, 403)
  const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
  try {
    const problems = []
    const open = async api => {
      const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await api.browserState() })
      const page = await context.newPage()
      page.on('pageerror', e => problems.push(e.message))
      page.setDefaultTimeout(15000)
      await page.goto('/imports')
      return page
    }
    const theirs = await open(security)
    await theirs.getByText('尚未登錄簽署者').waitFor()
    await theirs.getByLabel('名稱').fill('情資主機')
    await theirs.getByLabel('公鑰（PEM）').fill(readFileSync(join(bundles, 'signer.pub'), 'utf8'))
    await theirs.getByRole('button', { name: '登錄簽署者' }).click()
    await theirs.getByText('情資主機', { exact: true }).waitFor()
    assert.equal(await theirs.getByLabel('離線情資包').count(), 0)

    const page = await open(root)
    const upload = async (name, buffer) => {
      await page.getByLabel('離線情資包').setInputFiles({ name, mimeType: 'application/zip', buffer })
      await page.getByRole('button', { name: '驗證並匯入' }).click()
    }
    await upload('full.zip', full)
    await page.getByText('匯入完成').waitFor({ timeout: 30000 })
    await page.getByRole('heading', { name: '目前資料' }).waitFor()
    const now = page.locator('section', { has: page.getByRole('heading', { name: '目前資料' }) })
    await now.getByText('匯入時間').waitFor()
    await now.getByText('資料涵蓋至').waitFor()
    await now.getByText('情資主機').waitFor()
    assert.ok((await listed()).every(s => !s.enabled && s.offline && s.trust === 'C' && s.importedAt && s.coveredTo && !s.overdue))
    await approve()
    results.push(await judgements())
    console.log('Unknown signer refused, full bundle imported in Chrome, unknown sources start at level C OK')

    const kept = async () => JSON.stringify([results[0], (await listed()).map(s => [s.name, s.importedAt, s.coveredTo, s.collectedAt]), (await payer('intelligence/imports?applied=true')).items[0].id])
    const before = await kept()
    await upload('third.zip', third)
    await page.getByRole('alert').getByText('缺少版本 2，目前為版本 1').waitFor()
    const damaged = Buffer.from(second)
    damaged[damaged.indexOf('01-osv.jsonl') + 40] ^= 1
    assert.equal((await send('damaged.zip', damaged, 'failed')).errorCode, 'bundle_damaged')
    assert.deepEqual(await judgements(), results[0])
    assert.equal(await kept(), before)
    console.log('Missing base and damaged content refused with a remedy, data and dates unchanged OK')

    const applied = await send('second.zip', second)
    assert.deepEqual([applied.bundle.version, applied.bundle.base], [2, 1])
    results.push(await judgements())
    const events = () => query("SELECT concat((SELECT count(*) FROM alert_activity),' ',(SELECT count(*) FROM notification))")
    const announced = async () => { for (let i = 0; i < 100 && query('SELECT count(*) FROM notice WHERE handled_at IS NULL') !== '0'; i++) await pause(200) }
    await announced()
    const quiet = events()
    assert.ok((await send('second.zip', second)).result.repeated)
    assert.equal((await send('full.zip', full)).result.repeated, true)
    assert.deepEqual(await judgements(), results[1])
    await announced()
    assert.equal(events(), quiet)
    await page.reload()
    await page.getByText('重複，未變更').first().waitFor()
    await page.getByRole('button', { name: '來源明細' }).first().click()
    await page.getByRole('cell', { name: '離線 OSV' }).waitFor()
    await page.setViewportSize({ width: 390, height: 844 })
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
    await page.goto('/')
    await page.getByText('3 個來源由離線情資包更新').waitFor()
    await page.goto('/sources')
    await page.locator('article', { hasText: '離線 OSV' }).getByText('連網主機讀取時間').waitFor()
    assert.deepEqual(problems, [])
  } finally {
    await browser.close()
  }
  const actions = (await root('admin/audit?limit=100')).items.map(e => e.action)
  assert.ok(actions.includes('intelligence.import') && actions.includes('bundle.signer.add'))
  console.log('Incremental bundle, repeats without new alerts, dates and sources in Chrome, audit OK')
}
