// Standalone client. No deployment config, database or source credentials.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { createHash, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { Agent, request } from 'node:https'
import { hostname } from 'node:os'
import { setTimeout as pause } from 'node:timers/promises'

const { stage, origin, ca, sessions, minutes, runId } = JSON.parse(readFileSync(0, 'utf8'))
const readers = Object.keys(sessions).map(Number)
const stalls = [], requests = []
const key = new X509Certificate(ca).publicKey.export({ type: 'spki', format: 'der' })
const pin = createHash('sha256').update(key).digest('base64')
// Keeps connections like a browser does. Any other status than 200 is an error.
const target = new URL(origin)
const samples = [], failures = []
function get(agent, cookie, path, timing) {
  return new Promise((resolve, reject) => {
    const call = request({ host: target.hostname, port: target.port, path: '/api/v1/' + path, agent, ca, rejectUnauthorized: true, headers: { Cookie: cookie, Host: target.host } }, res => {
      const [at, elapsed, upstream] = (res.headers['x-load-time'] ?? '').split(' ').map(Number)
      const pool = /^pool;dur=([0-9.]+)$/.exec(res.headers['server-timing'])
      if (pool) timing.poolMs = Number(pool[1])
      Object.assign(timing, { proxyAt: at * 1000, proxyMs: elapsed * 1000, upstreamMs: upstream * 1000, headersAt: Date.now() })
      const parts = []
      res.on('data', part => parts.push(part))
      res.on('end', () => {
        const body = Buffer.concat(parts).toString()
        if (res.statusCode !== 200) return reject(Error('HTTP ' + res.statusCode))
        try { resolve(JSON.parse(body)) } catch { reject(Error('invalid JSON')) }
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
        const user = readers[heavy ? i % 10 : i - 30]
        const path = heavy ? (i % 2 ? 'components?risk=1' : 'assessments?q=lib42') : light[i % light.length]
        if ((order === 'before') === heavy) await pause(350)
        const at = Date.now(), start = performance.now(), timing = {}
        await get(agent, '__Host-pointer=' + sessions[user], path, timing)
        assert.ok(Number.isFinite(timing.poolMs), 'missing pool timing')
        return { heavy, path, at, ms: performance.now() - start, ...timing }
      }))
      results.push({ order, rows })
    } finally {
      agent.destroy()
    }
    await pause(2000)
  }
  await new Promise(resolve => process.stdout.write(JSON.stringify(results), resolve))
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
  const cookie = '__Host-pointer=' + sessions[n]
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
    } catch (e) { failures.push({ group, name, role, at, ms: performance.now() - start, error: e.message.startsWith('HTTP ') ? e.message : 'request failed' }) }
  }
  await pause(Math.random() * 5000)
  while (performance.now() < until) {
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
  const chrome = await chromium.launch({ channel: 'chrome', args: ['--ignore-certificate-errors-spki-list=' + pin] })
  for (let n = 0; performance.now() < until; n++) {
    const reader = readers[n % readers.length]
    const context = await chrome.newContext()
    await context.addCookies([{ name: '__Host-pointer', value: sessions[reader], url: origin, secure: true, httpOnly: true }])
    const page = await context.newPage(), start = performance.now(), at = Date.now()
    const role = reader <= 10 ? 'security' : 'team'
    try {
      await page.goto(origin + '/')
      await page.locator('.figures').first().waitFor({ timeout: 40000 })
      samples.push({ group: 'browser', name: 'home page', role, at, ms: performance.now() - start })
    } catch (e) { failures.push({ group: 'browser', name: 'home page', role, at, error: 'browser request failed' }) }
    await context.close()
    await pause(8000)
  }
  await chrome.close()
}

const started = Date.now(), begin = performance.now(), until = begin + minutes * 60000
console.log('ready')
let tick = Date.now()
const heartbeat = setInterval(() => {
  const now = Date.now()
  if (now - tick > 250) stalls.push({ at: tick, ms: now - tick })
  tick = now
}, 50)
const people = Promise.all([...readers.map(n => person(n, until)), browser(until)])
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
const result = { runId, clientHost: hostname(), started: new Date(started), elapsedMs: performance.now() - begin, minutes, users: readers.length, groups: table(['group']), roles: table(['group', 'role']), names: table(['group', 'name', 'role']), failures: failures.slice(0, 50) }
// Epoch milliseconds in UTC, including all outliers even on a noisy host.
const slowest = list => [...list].sort((a, b) => b.ms - a.ms).filter((s, i) => i < 100 || s.ms >= 1000)
Object.assign(result, { slowestRequests: slowest(requests), slowestOperations: slowest(samples), stalls })
const waits = requests.map(r => r.poolMs).filter(Number.isFinite).sort((a, b) => a - b)
result.pool = { requests: requests.length, measured: waits.length, p95: quantile(waits, .95), p99: quantile(waits, .99), max: quantile(waits, 1) }
result.slowestAcquisitions = requests.toSorted((a, b) => b.poolMs - a.poolMs).slice(0, 50)
process.stdout.write(JSON.stringify(result))
