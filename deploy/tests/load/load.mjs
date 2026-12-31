// The reference load: 50 people at once, with new advisories that hit 1, 100
// and 1,000 services meanwhile. Reports percentiles and checks every hit.
import { checks as assess, referenceCandidate } from './acceptance.mjs'
import { startReader } from './handoff.mjs'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { client as connect, enrollmentKey, pause, random, sensitive } from '../client.mjs'
import { advisory, site } from '../feeds.mjs'

const { stage, admin, seed, origin, feeds, inbox, sql, ca, remote, minutes, users, report } = JSON.parse(readFileSync(0, 'utf8'))
sensitive.push(admin.password, admin.totp)
// Database polling stays on the deployment host.
const polls = []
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

// Publishes one advisory at the source and follows it to the first delivery.
async function news(reach, number, root, source) {
  const id = 'CVE-2026-9' + String(number).padStart(5, '0')
  const published = new Date().toISOString()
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
   urgent AS (SELECT h.id,min(z.created_at) AS confirmed FROM hit h
     LEFT JOIN notice z ON z.alert_id=h.id AND z.urgency='immediate' GROUP BY h.id),
   sent AS (SELECT u.id,u.confirmed,min(t.dispatched_at) AS first,max(d.finished_at) AS done
     FROM urgent u LEFT JOIN notification_alert x ON x.alert_id=u.id
     LEFT JOIN notification n ON n.id=x.notification_id AND n.kind='alert' AND n.urgency='immediate'
     LEFT JOIN delivery d ON d.notification_id=n.id LEFT JOIN delivery_attempt t ON t.delivery_id=d.id GROUP BY 1,2)
   SELECT ${reach} AS reach,(SELECT count(*) FROM ${expected} e) AS expected,(SELECT count(DISTINCT service_id) FROM hit) AS services,(SELECT count(*) FROM hit) AS alerts,
    (SELECT count(*) FROM (SELECT service_id FROM ${expected} e EXCEPT SELECT service_id FROM hit) x) AS missing,(SELECT count(*) FROM (SELECT service_id FROM hit EXCEPT SELECT service_id FROM ${expected} e) x) AS wrong,
    (SELECT min(confirmed) FROM sent) AS first_hit, (SELECT min(first) FROM sent) AS first_attempt,
    (SELECT max(done) FROM sent) AS last_response,
    (SELECT count(*) FROM sent WHERE confirmed IS NULL OR first IS NULL OR first < confirmed) AS unsent,(SELECT at FROM stored) AS stored,(SELECT at FROM compared) AS compared,
    (SELECT extract(epoch FROM (SELECT at FROM compared)-(SELECT at FROM stored))) AS matching_seconds,
    (SELECT extract(epoch FROM max(first-confirmed)) FROM sent) AS first_delivery_seconds,(SELECT round(extract(epoch FROM max(done-confirmed)),1) FROM sent) AS last_delivery_seconds,
    (SELECT count(*) FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.vulnerability_id=${vulnerability}) AS deliveries,
    (SELECT count(*) FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.vulnerability_id=${vulnerability} AND d.state<>'sent') AS undelivered`)
  await root.job(jobId)
  result.published = published
  console.log('Advisory', JSON.stringify(result))
  return result
}

const runId = random()
async function withSessions(readers, inject) {
  const sessions = Object.fromEntries(readers.map(n => [n, random()]))
  const digests = readers.map(n => createHash('sha256').update(sessions[n]).digest('hex'))
  const records = readers.map((n, i) => `('load-${String(n).padStart(3, '0')}',decode('${digests[i]}','hex'))`).join(',')
  try {
    query(`INSERT INTO web_session(digest,account_id,mfa,expires_at)
      SELECT r.digest,a.id,true,now()+interval '${(minutes ?? 3) + 5} minutes'
      FROM (VALUES ${records}) r(name,digest) JOIN account a ON a.name=r.name`)
    return await startReader({ origin, ca, sessions, stage, minutes, runId }, remote, inject)
  } finally {
    query(`DELETE FROM web_session WHERE digest IN (SELECT digest FROM (VALUES ${records}) r(name,digest))`)
  }
}

if (stage === 'queue') {
  const readers = Array.from({ length: 20 }, (_, i) => i < 10 ? i + 1 : 80 + (30 + i) * 7)
  const results = await withSessions(readers)
  writeFileSync(report, JSON.stringify(results, null, 1))
  process.exit(0)
}

assert.ok(Number.isInteger(users) && users >= 1 && users <= 50 && minutes > 0 && minutes <= 30)
const root = await (await connect(origin)).login(admin.name, admin.password, seed)
const source = Number(query("SELECT id FROM source WHERE name='Load OSV'"))
// 5 of 50 see the whole company, 6 work in five teams.
const readers = Array.from({ length: users }, (_, i) => i < users / 10 ? i + 1 : i < users / 10 + users / 8 ? i + 10 : 80 + i * 7)
const arrived = []
let injectionsInWindow = true
async function inject(started) {
  const base = Number(query("SELECT count(*) FROM vulnerability WHERE key LIKE 'CVE-2026-9_____'"))
  for (const [i, reach] of [1, 100, 1000].entries()) {
    await pause(Math.max(0, started + minutes * 60000 * (i * .3 + .15) - Date.now()))
    if (Date.now() >= started + minutes * 60000) injectionsInWindow = false
    arrived.push(await news(reach, base + i, root, source))
  }
}
const result = await withSessions(readers, inject)
assert.ok(result.runId === runId && result.minutes === minutes && result.users === users, 'reader run mismatch')
Object.assign(result, { version: (await root('status')).version, stationHost: hostname(), mode: remote ? 'ssh' : 'local', arrived, polls, injectionsInWindow })
const checks = assess(result)
result.referenceCandidate = referenceCandidate(result)
console.log(result.referenceCandidate ? 'Reference candidate for manual review' : 'Not reference evidence')
writeFileSync(report, JSON.stringify(result, null, 1))
console.table(result.groups)
console.table(result.roles)
const slow = result.names.filter(g => g.p95 > 1000)
if (slow.length) console.table(slow)
for (const [name, good] of Object.entries(checks)) console.log(good ? 'PASS' : 'FAIL', name)
process.exit(Object.values(checks).every(Boolean) ? 0 : 1)
