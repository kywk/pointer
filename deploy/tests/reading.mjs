// What a reader opens Pointer for: the home page of each role, news and
// vulnerabilities, watchlists and warnings about unconfirmed attacks.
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
const until = async (check, what, seconds = 30) => {
  for (const end = Date.now() + seconds * 1000; ; await pause(200)) {
    const value = await check()
    if (value) return value
    assert.ok(Date.now() < end, what)
  }
}

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const [pay, ship] = [(await root('teams', { name: '情報付款組' })).id, (await root('teams', { name: '情報物流組' })).id]
const member = async (name, ...memberships) => {
  await root('admin/accounts', { name, password, memberships })
  return (await connect(origin)).login(name, password)
}
const owner = await member('reading-owner', { teamId: pay, role: 'team_owner' })
const payer = await member('reading-payer', { teamId: pay, role: 'developer' })
const shipper = await member('reading-shipper', { teamId: ship, role: 'team_owner' })
const newcomer = await member('reading-newcomer')
const key = enrollmentKey()
await root('admin/accounts', { name: 'reading-security', password, roles: ['security_admin'], memberships: [], totp: key.totp })
const security = await (await connect(origin)).login('reading-security', password, key.seed)

const settled = () => until(() => query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0', 'matching did not finish', 40)
const sync = async id => {
  await root.job((await root('sources/' + id + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
  await settled()
}
const source = async (name, kind, path, level) => {
  const id = (await root('sources', { name, kind, url: 'https://feeds/' + path, intervalMinutes: 60 })).id
  if (level) {
    const review = (await root('sources/' + id + '/trust-reviews', { level, reason: '合成來源' })).id
    await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
  }
  await sync(id)
  return id
}
const record = (n, name, score, { fixed, title = '合成漏洞 ' + n } = {}) => advisory('READ-0' + n, { modified: `2026-12-1${n}T00:00:00Z`, score, summary: title + '（閱覽情境）', aliases: ['CVE-2026-9500' + n],
  affected: [{ package: { ecosystem: 'Maven', name: 'org.reading:' + name }, ranges: [{ type: 'ECOSYSTEM', events: fixed ? [{ introduced: '1.0' }, { fixed }] : [{ introduced: '1.0' }] }] }] })
const records = [record(1, 'ledger', '9.0', { fixed: '1.5', title: '帳本元件遠端執行' }), record(2, 'gateway', '7.0'), record(3, 'printer', '6.9', { fixed: '2.0' })]
const publish = extra => files.osv('reading', extra ? (records.push(extra), records) : records)
const reports = []
const report = (id, title, text = '') => {
  reports.unshift(`<item><title>${title}</title><link>https://news.example/${id}</link><guid>${id}</guid><pubDate>${new Date(Date.now() - 60000).toUTCString()}</pubDate><description>${text}</description></item>`)
  files.put('reading.xml', `<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>${reports.join('')}</channel></rss>`)
}
publish()
report('r1', '帳本元件漏洞分析', '說明 CVE-2026-95001 的影響')
report('r2', '例行版本更新', '沒有漏洞編號')
const kevEntry = (n, due) => ({ cveID: 'CVE-2026-9500' + n, vendorProject: 'Reading', product: 'Ledger', vulnerabilityName: 'Reading Ledger Flaw', dateAdded: '2026-12-20', shortDescription: 'Synthetic', requiredAction: 'Apply updates', dueDate: due, knownRansomwareCampaignUse: 'Unknown', notes: '' })
const catalog = entries => files.put('reading-kev.json', { catalogVersion: '2026.12.2' + entries.length, dateReleased: '2026-12-2' + entries.length + 'T00:00:00Z', count: entries.length, vulnerabilities: entries })
catalog([kevEntry(1, '2026-12-30')])
const main = await source('情報主要來源', 'osv', 'reading/', 'A')
const news = await source('情報新聞', 'feed', 'reading.xml')
const kev = await source('情報已遭利用', 'kev', 'reading-kev.json', 'A')

// Reading needs no team and no inventory.
const list = async (api, path) => (await api(path)).items
const keys = async (api, filter) => (await list(api, 'vulnerabilities?limit=100&q=' + encodeURIComponent('閱覽情境') + filter)).map(v => v.key).sort()
assert.deepEqual(await keys(newcomer, ''), ['CVE-2026-95001', 'CVE-2026-95002', 'CVE-2026-95003'])
assert.deepEqual(await keys(newcomer, '&severity=high'), ['CVE-2026-95001', 'CVE-2026-95002'])
assert.deepEqual(await keys(newcomer, '&kev=true'), ['CVE-2026-95001'])
for (const typed of ['org.reading:gateway', 'pkg:maven/org.reading/gateway']) assert.deepEqual((await list(newcomer, 'vulnerabilities?q=' + encodeURIComponent(typed))).map(v => v.key), ['CVE-2026-95002'])
let home = await newcomer('overview')
assert.deepEqual([home.role, home.inventory.assessed, home.inventory.services, home.alerts.immediate], ['team', false, 0, 0])
const flaw = await newcomer('vulnerabilities/CVE-2026-95001')
assert.deepEqual([flaw.confirmed, flaw.kev, flaw.exploitation.dueDate, flaw.affected[0].fixed, flaw.news.map(n => n.title)], [true, true, '2026-12-30', ['1.5'], ['帳本元件漏洞分析']])
assert.deepEqual((await newcomer('vulnerabilities/CVE-2026-95002')).affected[0].fixed, [])
await newcomer('vulnerabilities/CVE-2026-99999', null, 404)
console.log('News, vulnerabilities, severity and exploited catalog for a new account OK')

// A payment service with one hit. Nothing about it reaches another team.
const project = (await owner('projects', { name: '情報專案', teamId: pay })).id
const service = (await owner('services', { name: '情報付款服務', projectId: project })).id
const sample = readFileSync(new URL('../samples/payment-1.4.cdx.json', import.meta.url), 'utf8').replaceAll('org.example', 'org.reading').replaceAll('openssl', 'reading-tls')
const accepted = await owner('services/' + service + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
  { buildId: 'reading-1.4', version: '1.4', file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(sample) } })
await owner.job(accepted.jobId)
await settled()
home = await payer('overview')
assert.deepEqual([home.inventory.assessed, home.alerts.immediate, home.alerts.items[0].vulnerability.key, home.news.kind], [true, 1, 'CVE-2026-95001', 'related'])
assert.deepEqual([home.upgrades.items[0].name, home.upgrades.items[0].target], ['org.reading/ledger', '1.5'])
const others = await shipper('overview')
assert.deepEqual([others.alerts.items.length, others.alerts.immediate, others.inventory.services, others.upgrades.total], [0, 0, 0, 0])
assert.ok(!JSON.stringify(others).includes('情報付款服務'))
assert.deepEqual(await shipper('vulnerabilities/CVE-2026-95001'), await payer('vulnerabilities/CVE-2026-95001'))
assert.equal((await shipper('alerts?q=CVE-2026-95001')).total, 0)
const company = await security('overview')
assert.ok(company.role === 'security' && company.teams.some(t => t.team?.name === '情報付款組' && t.immediate === 1))
console.log('Home page of a member, another team and security OK')

// Watchlists: personal, and for a team by its owner only.
const own = (await newcomer('watchlists', { name: '閘道', severity: 'high', notify: true, terms: [{ kind: 'package', value: 'org.reading:gateway' }] })).id
const shared = (await owner('watchlists', { name: '付款關注', teamId: pay, severity: null, notify: true, terms: [{ kind: 'keyword', value: '帳本元件' }, { kind: 'vulnerability', value: 'cve-2026-95003' }] })).id
await payer('watchlists', { name: 'x', teamId: pay, severity: null, notify: true, terms: [{ kind: 'keyword', value: '帳本' }] }, 403)
await newcomer('watchlists', { name: 'x', severity: null, notify: true, terms: [] }, 422)
assert.equal((await payer('watchlists/' + shared)).canManage, false)
for (const api of [shipper, newcomer, security]) await api('watchlists/' + shared, null, 404)
await payer('watchlists/' + own, null, 404)
await payer('watchlists/' + shared, null, 403, 'DELETE')
assert.deepEqual((await list(newcomer, 'vulnerabilities?watchlist=' + own)).map(v => v.key), ['CVE-2026-95002'])
assert.deepEqual((await list(payer, 'vulnerabilities?watchlist=' + shared)).map(v => v.key).sort(), ['CVE-2026-95001', 'CVE-2026-95003'])
assert.deepEqual((await list(payer, 'articles?watchlist=' + shared)).map(a => a.title), ['帳本元件漏洞分析'])
await shipper('vulnerabilities?watchlist=' + shared, null, 404)

const told = async api => (await list(api, 'notifications?limit=100')).filter(n => n.kind === 'watch')
const check = async () => {
  query(`UPDATE watchlist SET next_check=now() WHERE id IN (${own},${shared})`)
  await until(() => query(`SELECT count(*) FROM watchlist WHERE id IN (${own},${shared}) AND next_check<=now()`) === '0', 'the watchlists were not checked')
}
await check()
assert.deepEqual([(await told(newcomer)).length, (await told(payer)).length], [0, 0])
const alerts = query('SELECT count(*) FROM alert')
publish(record(4, 'gateway', '9.0', { title: '閘道元件漏洞' }))
await sync(main)
report('r3', '帳本元件更新說明', '請安裝新版')
await sync(news)
await check()
const [first] = await told(newcomer)
assert.deepEqual([first.watchlist.name, first.items, (await told(newcomer)).length], ['閘道', 1, 1])
assert.deepEqual((await newcomer('notifications/' + first.id)).news.vulnerabilities.map(v => v.key), ['CVE-2026-95004'])
const [forTeam] = await told(payer)
assert.deepEqual((await payer('notifications/' + forTeam.id)).news.articles.map(a => a.title), ['帳本元件更新說明'])
assert.deepEqual([(await told(owner)).length, (await told(shipper)).length], [1, 0])
await check()
assert.equal((await told(newcomer)).length, 1)
assert.equal(query('SELECT count(*) FROM alert'), alerts)
assert.equal(query("SELECT count(*) FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.kind='watch' AND d.channel<>'inbox'"), '0')
console.log('Watchlists reach their readers once, stay inside and open no alert OK')

// A report of an attack without any reviewed source.
query("UPDATE notification SET created_at=created_at-interval '2 hours' WHERE kind='warning'")
report('r4', '駭客正遭利用零時差漏洞 CVE-2026-95009 攻擊閘道設備')
await sync(news)
const [rumor] = await list(newcomer, 'articles?unconfirmed=1&q=CVE-2026-95009')
assert.ok(rumor.unconfirmed && !rumor.vulnerabilities[0].confirmed)
const warned = async () => (await list(security, 'notifications?limit=100')).filter(n => n.kind === 'warning')
const warning = await until(async () => (await warned())[0], 'no warning about the unconfirmed attack')
assert.ok((await security('notifications/' + warning.id)).news.articles.some(a => a.id === rumor.id))
assert.equal((await list(payer, 'notifications?limit=100')).filter(n => n.kind === 'warning').length, 0)
assert.equal((await newcomer('vulnerabilities/CVE-2026-95009')).confirmed, false)
assert.equal((await security('assessments?q=CVE-2026-95009')).total, 0)
publish(record(9, 'gateway', '8.9'))
await sync(main)
assert.equal((await list(newcomer, 'articles?unconfirmed=1&q=CVE-2026-95009')).length, 0)
assert.equal((await newcomer('vulnerabilities/CVE-2026-95009')).confirmed, true)
console.log('Unconfirmed attack warns security alone and is confirmed by an advisory OK')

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
  const impactPanel = page => page.getByRole('tabpanel', { name: '公司影響', exact: true })
  // An overdue catalog must never look like good news.
  query(`UPDATE source SET last_success=now()-interval '1 day',active_since=now()-interval '2 days' WHERE id=${kev}`)
  const fresh = await open(newcomer)
  await fresh.goto('/')
  await fresh.getByText('公司風險尚未評估。').waitFor()
  await fresh.getByText('情報已遭利用 上次成功').waitFor()
  await fresh.getByText('個公開情資來源逾期未更新').waitFor()
  await narrow(fresh)
  await fresh.getByRole('link', { name: '威脅情報', exact: true }).click()
  await fresh.getByText('情資更新已逾期').waitFor()
  await fresh.getByRole('heading', { name: '資安新聞' }).waitFor()
  await fresh.getByRole('link', { name: '漏洞資料庫', exact: true }).click()
  await fresh.getByLabel('CVE 編號、產品或關鍵字').fill('閱覽情境')
  await fresh.getByRole('combobox', { name: /^嚴重度/ }).selectOption('critical')
  await fresh.getByRole('button', { name: '搜尋', exact: true }).click()
  await fresh.getByText('共 2 個漏洞').waitFor()
  await fresh.getByRole('link', { name: 'CVE-2026-95004' }).click()
  await fresh.getByRole('cell', { name: '未知', exact: true }).waitFor()
  await fresh.getByRole('tab', { name: '公司影響', exact: true }).click()
  await impactPanel(fresh).getByText('你可查看的服務沒有命中這個漏洞。').waitFor()
  await narrow(fresh)
  await fresh.getByRole('link', { name: '返回漏洞資料庫', exact: true }).click()
  await fresh.getByRole('link', { name: '關注清單', exact: true }).click()
  await fresh.getByRole('button', { name: '新增關注清單' }).click()
  await fresh.getByLabel('名稱', { exact: true }).fill('印表機')
  await fresh.getByRole('combobox', { name: /^類型/ }).selectOption('package')
  await fresh.getByLabel('內容', { exact: true }).fill('org.reading:printer')
  await fresh.getByRole('button', { name: '加入' }).click()
  await fresh.getByRole('button', { name: '儲存清單' }).click()
  await fresh.getByRole('heading', { name: '印表機' }).waitFor()
  await fresh.getByRole('link', { name: 'CVE-2026-95003' }).waitFor()
  await narrow(fresh)
  await fresh.getByRole('link', { name: '通知中心' }).click()
  await fresh.getByRole('link', { name: '關注清單「閘道」有 1 筆新情資' }).click()
  await fresh.getByRole('link', { name: 'CVE-2026-95004' }).waitFor()

  // A member of the payment team meets the own work first.
  const mine = await open(payer)
  await mine.goto('/')
  await mine.getByRole('heading', { level: 2, name: '待處理告警', exact: true }).waitFor()
  await mine.locator('.priority-alerts').getByRole('link', { name: 'CVE-2026-95001 · 情報付款服務' }).waitFor()
  await mine.getByText('建議升級至 1.5 或更新版本').waitFor()
  assert.equal(await mine.getByText('公司風險尚未評估').count(), 0)
  await narrow(mine)
  await mine.goto('/vulnerabilities/CVE-2026-95001')
  await mine.getByRole('heading', { name: '已知遭利用' }).waitFor()
  await mine.getByRole('tab', { name: '公司影響', exact: true }).click()
  await impactPanel(mine).getByRole('link', { name: '情報付款服務', exact: true }).waitFor()
  await narrow(mine)

  const theirs = await open(shipper)
  await theirs.goto('/vulnerabilities/CVE-2026-95001?tab=impact')
  await impactPanel(theirs).getByText('你可查看的服務沒有命中這個漏洞。').waitFor()
  assert.equal(await theirs.getByText('情報付款服務').count(), 0)

  const desk = await open(security)
  await desk.goto('/')
  await desk.getByRole('heading', { name: '全公司嚴重與已遭利用告警' }).waitFor()
  await desk.getByRole('cell', { name: '情報付款組' }).waitFor()
  await narrow(desk)
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
await sync(kev)
console.log('Browser home pages, vulnerability, watchlist editor and overdue source OK')
