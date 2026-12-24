// The reference load: 50 people at once, with new advisories that hit 1, 100
// and 1,000 services meanwhile. Reports percentiles and checks every hit.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { Agent, request } from 'node:https'
import { join } from 'node:path'
import { client as connect, enrollmentKey, pause, random, sensitive } from '../client.mjs'
import { advisory, site } from '../feeds.mjs'

const { stage, admin, seed, origin, feeds, inbox, sql, token, minutes, users, report } = JSON.parse(readFileSync(0, 'utf8'))
sensitive.push(admin.password, admin.totp, token)
// Synchronous polling can stall every simulated reader. Measure it separately.
const polls = [], stalls = [], requests = []
function query(text) {
  const at = Date.now()
  try {
    return execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()
  } finally {
    polls.push({ at, ms: Date.now() - at })
  }
}
const rows = text => JSON.parse(query(`SELECT coalesce(json_agg(x),'[]') FROM (${text}) x`))

if (stage === 'prepare') {
  const [mailPassword, slackToken, password] = [random(), 'xoxb-' + random(), random()]
  sensitive.push(mailPassword, slackToken, password)
  writeFileSync(join(inbox, 'control.json'), JSON.stringify({ password: mailPassword, token: slackToken }), { mode: 0o644 })
  const root = await (await connect(origin)).login(admin.name, admin.password, seed)
  const key = enrollmentKey()
  await root('admin/accounts', { name: 'approver', password, roles: ['security_admin'], totp: key.totp })
  const security = await (await connect(origin)).login('approver', password, key.seed)
  const credential = async (kind, secret) => (await root('admin/credentials', { name: kind, kind, secret })).id
  const { nextDaily, nextWeekly, ...now } = await root('notification-settings')
  await root('notification-settings', { ...now, mail: { host: 'mail', port: 587, security: 'starttls', username: 'pointer', sender: 'pointer@company.example', credentialId: await credential('smtp', mailPassword) },
    slackCredentialId: await credential('slack', slackToken) }, 200, 'PUT')
  site(feeds).osv('load', [advisory('CVE-2026-900000', { modified: '2026-12-01T00:00:00Z', score: '6.9' })])
  const id = (await root('sources', { name: 'Load OSV', kind: 'osv', url: 'https://feeds/load/', intervalMinutes: 10000 })).id
  const review = (await root('sources/' + id + '/trust-reviews', { level: 'A', reason: 'load test' })).id
  await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
  const { jobId } = await root('sources/' + id + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })
  await root.job(jobId)
  console.log('Channels and source ready')
  process.exit(0)
}

// Keeps connections like a browser does. Any other status than 200 is an error.
const target = new URL(origin)
const samples = [], failures = []
function get(agent, cookie, path, timing) {
  return new Promise((resolve, reject) => {
    const call = request({ host: target.hostname, port: target.port, path: '/api/v1/' + path, agent, rejectUnauthorized: false, headers: { Cookie: cookie, Host: target.host } }, res => {
      const [at, elapsed, upstream] = (res.headers['x-load-time'] ?? '').split(' ').map(Number)
      const pool = /^pool;dur=([0-9.]+)$/.exec(res.headers['server-timing'])
      if (pool) timing.poolMs = Number(pool[1])
      Object.assign(timing, { proxyAt: at * 1000, proxyMs: elapsed * 1000, upstreamMs: upstream * 1000, headersAt: Date.now() })
      const parts = []
      res.on('data', part => parts.push(part))
      res.on('end', () => {
        const body = Buffer.concat(parts).toString()
        if (res.statusCode === 200) resolve(JSON.parse(body))
        else reject(Error(res.statusCode + ' ' + body.slice(0, 120)))
      })
      res.on('error', reject)
    })
    call.on('error', reject)
    call.setTimeout(40000, () => call.destroy(Error('timeout')))
    call.end()
  })
}
// Diagnostic only. Reorder identical reads without adding them to the
// reference percentiles. Ten security readers each open four costly lists.
if (stage === 'queue') {
  const light = ['notifications', 'services', 'services?q=service-01', 'alerts?state=active', 'articles?limit=20', 'notifications/status']
  const results = []
  for (const order of ['after', 'before', 'repeat']) {
    const agent = new Agent({ keepAlive: true, maxSockets: 50 })
    try {
      const rows = await Promise.all(Array.from({ length: 50 }, async (_, i) => {
        const heavy = i < 40
        const user = heavy ? i % 10 + 1 : 80 + i * 7
        const path = heavy ? (i % 2 ? 'components?risk=1' : 'assessments?q=lib42') : light[i % light.length]
        if ((order === 'before') === heavy) await pause(350)
        const at = Date.now(), start = performance.now(), timing = {}
        await get(agent, '__Host-pointer=' + token + '-' + user, path, timing)
        assert.ok(Number.isFinite(timing.poolMs), 'missing pool timing')
        return { heavy, path, at, ms: performance.now() - start, ...timing }
      }))
      results.push({ order, rows })
    } finally {
      agent.destroy()
    }
    await pause(2000)
  }
  writeFileSync(report, JSON.stringify(results, null, 1))
  process.exit(0)
}

const pick = list => list[Math.floor(Math.random() * list.length)]
const words = ['linux', 'gateway', 'spring', 'overflow kernel', 'sql injection', 'wordpress plugin', 'org.load.common/lib42', 'product637', 'CVE-2020-450001']

// What people open. A list also looks at its next page now and then.
const lists = {
  alerts: () => 'alerts?' + pick(['state=active', 'state=active&urgency=immediate', 'mine=1', 'state=working', '']),
  vulnerabilities: () => 'vulnerabilities?limit=20' + pick(['', '&severity=critical', '&kev=true', '&severity=high', '&q=' + encodeURIComponent(pick(words))]),
  assessments: () => 'assessments?' + pick(['', 'verdict=confirmed', 'urgency=immediate', 'verdict=suspected', 'q=lib42']),
  services: () => 'services?' + pick(['', 'q=service-01']),
  components: () => 'components?' + pick(['', 'q=lib42', 'risk=1']),
  articles: () => 'articles?limit=20' + pick(['', '&unconfirmed=1', '&q=exploit']),
  notifications: () => 'notifications',
}
async function person(n, until) {
  const agent = new Agent({ keepAlive: true, maxSockets: 6 })
  const cookie = '__Host-pointer=' + token + '-' + n
  const role = n <= 10 ? 'security' : n <= 70 ? 'five teams' : 'one team'
  const read = async path => {
    const at = Date.now(), start = performance.now(), timing = {}
    try {
      return await get(agent, cookie, path, timing)
    } finally {
      const route = path.split('?')[0].replace(/\/(?:\d+|CVE-[\d-]+)/g, '/:id')
      const ms = performance.now() - start
      const filters = [...new URLSearchParams(path.split('?')[1]).keys()]
      requests.push({ at, ms, route, filters, role, ...timing })
    }
  }
  const mine = { alerts: [], vulnerabilities: ['CVE-2025-599990'], services: [] , assessments: [] }
  const learn = (kind, page) => { if (mine[kind] && page.items?.length) mine[kind] = page.items.map(i => kind === 'vulnerabilities' ? i.key : i.id) }
  await pause(Math.random() * 10000)
  for (const kind of ['alerts', 'services', 'assessments']) learn(kind, await read(kind))
  const measured = async (group, name, work) => {
    const start = performance.now(), at = Date.now()
    try {
      await work()
      samples.push({ group, name, role, at, ms: performance.now() - start })
    } catch (e) { failures.push({ group, name, role, at, ms: performance.now() - start, error: e.message }) }
  }
  await pause(Math.random() * 5000)
  while (Date.now() < until) {
    const dice = Math.random()
    if (dice < .6) {
      const kind = pick(Object.keys(lists)), path = lists[kind]()
      let page
      await measured('list', kind, async () => { page = await read(path) })
      if (page) learn(kind, page)
      if (page?.nextCursor && Math.random() < .3) {
        await pause(1000)
        await measured('list', kind + ' next page', () => read(path + (path.endsWith('?') || path.includes('?') ? '&' : '?') + 'cursor=' + page.nextCursor))
      }
    } else if (dice < .8) {
      // Everything that the home page and its frame ask for.
      await measured('home', 'home', () => Promise.all(['me', 'overview', 'digests?limit=1', 'notifications/status', 'sources?overdue=true&limit=3'].map(read)))
    } else {
      const kind = pick(['alerts', 'vulnerabilities', 'services', 'assessments'].filter(k => mine[k].length))
      const id = pick(mine[kind])
      await measured('detail', kind, async () => {
        if (kind === 'vulnerabilities') return Promise.all([read('vulnerabilities/' + id), read('vulnerabilities/' + id + '/impact?limit=10')])
        await read(kind + '/' + id)
        if (kind === 'services') await Promise.all(['services/' + id + '/deployments', 'services/' + id + '/sboms?limit=20', 'alerts?state=active&limit=5&service=' + id, 'services/' + id + '/trend'].map(read))
        if (kind === 'alerts') await read('alerts/' + id + '/activities')
      })
    }
    await pause(1000 + Math.random() * 4000)
  }
  agent.destroy()
}

// A real browser opens the home page with an empty cache, for both kinds of readers.
async function browser(until) {
  const chrome = await chromium.launch({ channel: 'chrome' })
  for (let n = 0; Date.now() < until; n++) {
    const reader = n % 4 === 0 ? 1 + n / 4 % 10 : 11 + n % 490
    const context = await chrome.newContext({ ignoreHTTPSErrors: true })
    await context.addCookies([{ name: '__Host-pointer', value: token + '-' + reader, url: origin, secure: true, httpOnly: true }])
    const page = await context.newPage(), start = performance.now(), at = Date.now()
    const role = reader <= 10 ? 'security' : 'team'
    try {
      await page.goto(origin + '/')
      await page.locator('.figures').first().waitFor({ timeout: 40000 })
      samples.push({ group: 'browser', name: 'home page', role, at, ms: performance.now() - start })
    } catch (e) { failures.push({ group: 'browser', name: 'home page', role, at, error: e.message.slice(0, 200) }) }
    await context.close()
    await pause(8000)
  }
  await chrome.close()
}

// Publishes one advisory at the source and follows it to the first delivery.
async function news(reach, number, root, source) {
  const id = 'CVE-2026-9' + String(number).padStart(5, '0')
  site(feeds).osv('load', [advisory(id, { modified: new Date().toISOString(), score: '9.0', summary: 'Reach ' + reach,
    affected: [{ package: { ecosystem: 'Maven', name: 'org.hit:reach' + reach }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }] }] })])
  const { jobId } = await root('sources/' + source + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })
  const vulnerability = `(SELECT id FROM vulnerability WHERE key='${id}')`
  for (const end = Date.now() + 15 * 60000; ; await pause(2000)) {
    // Every matching job of the advisory ended, and every message was tried.
    if (query(`SELECT EXISTS(SELECT FROM job WHERE kind='match' AND payload->'vulnerabilities' @> to_jsonb(${vulnerability})) AND NOT EXISTS(SELECT FROM job WHERE kind='match' AND state IN ('queued','running'))
      AND NOT EXISTS(SELECT FROM notice WHERE handled_at IS NULL) AND NOT EXISTS(SELECT FROM delivery WHERE state IN ('pending','sending'))`) === 't') break
    assert.ok(Date.now() < end, 'the advisory for ' + reach + ' services was not handled in time')
  }
  const expected = `(SELECT DISTINCT b.service_id FROM component_occurrence c JOIN build b ON b.revision_id=c.revision_id WHERE c.package_key='maven/org.hit/reach${reach}')`
  const [result] = rows(`WITH stored AS (SELECT min(r.fetched_at) AS at FROM document_vulnerability l JOIN document_revision r ON r.document_id=l.document_id WHERE l.vulnerability_id=${vulnerability}),
   compared AS (SELECT max(finished_at) AS at FROM job WHERE kind='match' AND payload->'vulnerabilities' @> to_jsonb(${vulnerability})),
   hit AS (SELECT * FROM alert WHERE vulnerability_id=${vulnerability}),
   sent AS (SELECT h.id,h.service_id,h.opened_at,min(t.started_at) AS first,max(d.finished_at) AS done FROM hit h LEFT JOIN notification_alert x ON x.alert_id=h.id LEFT JOIN delivery d ON d.notification_id=x.notification_id LEFT JOIN delivery_attempt t ON t.delivery_id=d.id GROUP BY 1,2,3)
   SELECT ${reach} AS reach,(SELECT count(*) FROM ${expected} e) AS expected,(SELECT count(DISTINCT service_id) FROM hit) AS services,(SELECT count(*) FROM hit) AS alerts,
    (SELECT count(*) FROM (SELECT service_id FROM ${expected} e EXCEPT SELECT service_id FROM hit) x) AS missing,(SELECT count(*) FROM (SELECT service_id FROM hit EXCEPT SELECT service_id FROM ${expected} e) x) AS wrong,
    (SELECT count(*) FROM sent WHERE first IS NULL) AS unsent,(SELECT at FROM stored) AS stored,(SELECT at FROM compared) AS compared,
    (SELECT round(extract(epoch FROM (SELECT at FROM compared)-(SELECT at FROM stored)),1)) AS matching_seconds,
    (SELECT round(extract(epoch FROM max(first-opened_at)),1) FROM sent) AS first_delivery_seconds,(SELECT round(extract(epoch FROM max(done-opened_at)),1) FROM sent) AS last_delivery_seconds,
    (SELECT count(*) FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.vulnerability_id=${vulnerability}) AS deliveries,
    (SELECT count(*) FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.vulnerability_id=${vulnerability} AND d.state<>'sent') AS undelivered`)
  await root.job(jobId)
  console.log('Advisory', JSON.stringify(result))
  return result
}

const started = Date.now(), until = started + minutes * 60000
const root = await (await connect(origin)).login(admin.name, admin.password, seed)
const source = Number(query("SELECT id FROM source WHERE name='Load OSV'"))
// 5 of 50 see the whole company, 6 work in five teams.
const readers = Array.from({ length: users }, (_, i) => i < users / 10 ? i + 1 : i < users / 10 + users / 8 ? i + 10 : 80 + i * 7)
let tick = Date.now()
const heartbeat = setInterval(() => {
  const now = Date.now()
  if (now - tick > 250) stalls.push({ at: tick, ms: now - tick })
  tick = now
}, 50)
const people = Promise.all([...readers.map(n => person(n, until)), browser(until)])
const arrived = []
const base = Number(query("SELECT count(*) FROM vulnerability WHERE key LIKE 'CVE-2026-9_____'"))
for (const [i, reach] of [1, 100, 1000].entries()) {
  await pause(Math.max(0, started + minutes * 60000 * (i * .3 + .15) - Date.now()))
  arrived.push(await news(reach, base + i, root, source))
}
await people
clearInterval(heartbeat)
const quantile = (list, q) => list.length ? Math.round(list[Math.min(list.length - 1, Math.ceil(list.length * q) - 1)]) : null
const table = keys => {
  const groups = Map.groupBy([...samples, ...failures], s => keys.map(k => s[k]).join(' / '))
  return [...groups].sort().map(([name, list]) => {
    const good = list.filter(s => !s.error).map(s => s.ms).sort((a, b) => a - b)
    return { name, count: list.length, errors: list.length - good.length, p50: quantile(good, .5), p95: quantile(good, .95), p99: quantile(good, .99), max: quantile(good, 1) }
  })
}
const result = { version: (await root('status')).version, started: new Date(started), minutes, users, groups: table(['group']), roles: table(['group', 'role']), names: table(['group', 'name', 'role']), arrived, failures: failures.slice(0, 50) }
// Epoch milliseconds in UTC, including all outliers even on a noisy host.
const slowest = list => [...list].sort((a, b) => b.ms - a.ms).filter((s, i) => i < 100 || s.ms >= 1000)
Object.assign(result, { slowestRequests: slowest(requests), slowestOperations: slowest(samples), polls, stalls })
const waits = requests.map(r => r.poolMs).filter(Number.isFinite).sort((a, b) => a - b)
result.pool = { requests: requests.length, measured: waits.length, p95: quantile(waits, .95), p99: quantile(waits, .99), max: quantile(waits, 1) }
result.slowestAcquisitions = requests.toSorted((a, b) => b.poolMs - a.poolMs).slice(0, 50)
writeFileSync(report, JSON.stringify(result, null, 1))
console.table(result.groups)
console.table(result.roles)
const slow = result.names.filter(g => g.p95 > 1000)
if (slow.length) console.table(slow)
const p95 = name => result.groups.find(g => g.name === name).p95
const checks = { 'pool timings recorded': waits.length > 0 && waits.length === requests.length, 'no failed request': !failures.length, 'lists within 2 s': p95('list') <= 2000, 'home within 3 s': p95('home') <= 3000 && p95('browser') <= 3000,
  'every expected service and no other': arrived.every(a => a.services === a.reach && a.expected === a.reach && !a.missing && !a.wrong),
  'compared within 5 minutes': arrived.every(a => a.matching_seconds <= 300), 'first delivery within 1 minute': arrived.every(a => !a.unsent && a.first_delivery_seconds <= 60 && !a.undelivered) }
for (const [name, good] of Object.entries(checks)) console.log(good ? 'PASS' : 'FAIL', name)
process.exit(Object.values(checks).every(Boolean) ? 0 : 1)
