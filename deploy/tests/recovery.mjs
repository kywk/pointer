// S13, S14 and S16 around a real restoration. "prepare" runs before the backup,
// "later" after it, and "restored" against the copy with a new data directory.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

const { stage, notes, admin, seed, origin, feeds, inbox, sql } = JSON.parse(readFileSync(0, 'utf8'))
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()
const until = async (check, what, seconds = 40) => {
  for (const end = Date.now() + seconds * 1000; ; await pause(200)) {
    const value = await check()
    if (value) return value
    assert.ok(Date.now() < end, what)
  }
}
const received = () => {
  const file = join(inbox, 'messages.jsonl')
  return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) : []
}
const mailed = name => received().filter(m => m.channel === 'mail' && m.to.includes(name + '@company.example')).length
sensitive.push(admin.password, admin.totp)
const files = site(feeds)
const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const idle = () => until(() => query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0', 'matching did not finish')
const publish = async (source, n) => {
  files.osv('recovery', Array.from({ length: n }, (_, i) => advisory('RECOVERY-' + (i + 1), { modified: `2026-12-2${i + 1}T00:00:00Z`, score: '9.0', aliases: ['CVE-2026-9700' + (i + 1)],
    affected: [{ package: { ecosystem: 'Maven', name: 'org.recovery:ledger' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed: '1.5' }] }] }] })))
  await root.job((await root('sources/' + source + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
  await idle()
}
const waiting = (name, due, target = name + '@company.example') => query(`WITH n AS (INSERT INTO notification(kind,occasion,audience_id) SELECT 'test','recovery-${name}',id FROM audience WHERE kind='system' RETURNING id)
 INSERT INTO delivery(notification_id,channel,target,next_at) SELECT id,'mail','${target}',now()+interval '${due}' FROM n`)
const stateOf = name => query(`SELECT d.state FROM delivery d JOIN notification n ON n.id=d.notification_id WHERE n.occasion='recovery-${name}'`)

if (stage === 'prepare') {
  const password = random()
  sensitive.push(password)
  const key = enrollmentKey()
  await root('admin/accounts', { name: 'recovery-security', password, roles: ['security_admin'], memberships: [], totp: key.totp })
  const security = await (await connect(origin)).login('recovery-security', password, key.seed)
  const team = (await root('teams', { name: '復原團隊' })).id
  await root('admin/accounts', { name: 'recovery-owner', password, memberships: [{ teamId: team, role: 'team_owner' }] })
  const owner = await (await connect(origin)).login('recovery-owner', password)
  const project = (await owner('projects', { name: '復原專案', teamId: team })).id
  const sample = readFileSync(new URL('../samples/payment-1.4.cdx.json', import.meta.url), 'utf8').replaceAll('org.example', 'org.recovery').replaceAll('openssl', 'recovery-tls')
  const services = []
  for (const name of ['仍在部署', '告警未結案', '稽核保留', '沒有關聯']) {
    const id = (await owner('services', { name, projectId: project })).id
    services.push(id)
    for (const build of ['old-1.4', 'new-1.4']) {
      const { jobId } = await owner('services/' + id + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
        { buildId: build, version: '1.4', file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(sample) } })
      await owner.job(jobId)
    }
  }
  await owner('services/' + services[0] + '/deployments/manual', { environment: 'production', complete: true, observedAt: new Date(Date.now() - 1000).toISOString(), evidence: '合成紀錄',
    members: [{ buildId: 'old-1.4', count: 1 }] }, 200, 'POST', { 'Idempotency-Key': random() })
  await security('retention-holds', { serviceId: services[2], build: 'old-1.4', reason: '年度稽核' })
  const source = (await root('sources', { name: '復原來源', kind: 'osv', url: 'https://feeds/recovery/', intervalMinutes: 60 })).id
  const review = (await root('sources/' + source + '/trust-reviews', { level: 'A', reason: '合成來源' })).id
  await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
  await publish(source, 1)
  // Only the old build of the second service keeps an open alert.
  query(`UPDATE alert SET state='closed',closed_at=now(),waiting_since=NULL WHERE service_id IN (${services})
  AND build_id IS DISTINCT FROM (SELECT id FROM build WHERE service_id=${services[1]} AND name='old-1.4');
 UPDATE sbom_revision SET created_at=now()-interval '731 days' WHERE build_id IN (SELECT id FROM build WHERE service_id IN (${services}) AND name='old-1.4')`)
  const { jobId } = await root('admin/retention/runs', null, 202, 'POST', { 'Idempotency-Key': random() })
  const { result } = await root.job(jobId)
  const kept = services.map(id => query(`SELECT count(*) FROM build WHERE service_id=${id} AND name='old-1.4' AND revision_id IS NOT NULL`))
  assert.deepEqual(kept, ['1', '1', '1', '0'], JSON.stringify(result))
  assert.ok(result.inventories === 1 && result.kept.deployed >= 1 && result.kept.alert >= 1 && result.kept.hold >= 1)
  await security('admin/retention')
  await security('recovery', null, 403)
  await owner('admin/retention', null, 403)
  console.log('Old inventories kept for a deployment, an open alert and a hold, the fourth removed OK')

  const audit = (await root('admin/audit?limit=100')).items
  assert.ok(audit.every((e, i) => !i || e.id < audit[i - 1].id) && audit.some(e => e.action === 'retention.clean'))

  // One is sent before the copy, one between the copy and the interruption,
  // one is due after it, and one lost its purpose.
  waiting('before', '0 seconds')
  await until(() => mailed('before') === 1, 'the first message did not arrive')
  waiting('between', '20 seconds')
  waiting('after', '1 hour')
  query(`WITH n AS (INSERT INTO notification(kind,occasion,audience_id,vulnerability_id,urgency) SELECT 'alert','recovery-outdated',s.id,v.id,'immediate' FROM audience s,vulnerability v WHERE s.kind='security' AND v.key='CVE-2026-97001' RETURNING id),
 a AS (INSERT INTO notification_alert(notification_id,alert_id,event) SELECT n.id,(SELECT id FROM alert WHERE service_id=${services[3]} AND closed_at IS NOT NULL LIMIT 1),'opened' FROM n)
 INSERT INTO delivery(notification_id,channel,target,next_at) SELECT id,'mail','outdated@company.example',now()+interval '1 hour' FROM n`)
  writeFileSync(notes, JSON.stringify({ password, key, source, services, team }), { mode: 0o600 })
}

if (stage === 'later') {
  assert.equal((await root('recovery')).overdue, false)
  await root('teams', { name: '備份後的團隊' })
  await until(() => stateOf('between') === 'sent' && mailed('between') === 1, 'the message after the backup did not leave')
  console.log('One message left after the backup OK')
}

if (stage === 'restored') {
  const { password, key, source, services } = JSON.parse(readFileSync(notes, 'utf8'))
  sensitive.push(password, key.totp)
  const security = await (await connect(origin)).login('recovery-security', password, key.seed)
  const owner = await (await connect(origin)).login('recovery-owner', password)
  assert.ok(!(await root('teams?limit=100')).items.some(t => t.name === '備份後的團隊'))
  assert.equal((await owner('services/' + services[0] + '/sboms')).items.length, 2)
  const problems = (await owner('alerts?limit=100')).items
  assert.ok(problems.some(a => a.service.id === services[1]))
  const restored = Date.now()
  await publish(source, 2)
  await until(async () => query(`SELECT count(DISTINCT a.service_id) FROM alert a JOIN vulnerability v ON v.id=a.vulnerability_id WHERE v.key='CVE-2026-97002' AND a.service_id IN (${services})`) === '4', 'no alert after the restoration')
  // The stored credential of the mail server opens with the same master key.
  const mails = received().length
  await root('notification-settings/tests', { channel: 'mail', target: 'pointer-check@company.example' }, [200, 202])
  await until(() => mailed('pointer-check') === 1, 'the test message did not arrive')
  assert.ok(received().length > mails)
  console.log(`Sign-in with TOTP, inventories, matching and a test message work again, checked in ${Math.round((Date.now() - restored) / 1000)} s OK`)

  assert.deepEqual(['before', 'between', 'after', 'outdated'].map(stateOf), ['sent', 'held', 'pending', 'skipped'])
  assert.deepEqual(['before', 'between', 'after', 'outdated'].map(mailed), [1, 1, 0, 0])
  query("UPDATE delivery SET next_at=now() WHERE state='pending' AND target='after@company.example'")
  await until(() => mailed('after') === 1, 'the unsent message did not leave')
  const [item] = (await root('recovery/deliveries?limit=100')).items.filter(d => d.target === 'between@company.example')
  assert.ok(item.dueAt && item.error === 'restored')
  await security('recovery/deliveries', null, 403)

  const browser = await chromium.launch({ channel: 'chrome', headless: true })
  try {
    const page = await (await browser.newContext({ ignoreHTTPSErrors: true, baseURL: origin, locale: 'zh-TW', storageState: await root.browserState() })).newPage()
    const faults = []
    page.on('pageerror', e => faults.push(e.message))
    page.on('dialog', d => d.accept())
    page.setDefaultTimeout(15000)
    await page.goto('/recovery')
    await page.getByRole('heading', { name: '最近一次還原' }).waitFor()
    const held = page.locator('article', { hasText: 'between@company.example' })
    await held.getByRole('button', { name: '核對' }).click()
    await held.getByLabel('理由').fill('原系統已送出')
    await held.getByLabel('查證依據').fill('郵件伺服器收件紀錄')
    await held.getByRole('button', { name: '記錄決定' }).click()
    await held.waitFor({ state: 'detached' })
    await page.getByLabel('只看已核對').check()
    await held.getByText('郵件伺服器收件紀錄').waitFor()
    await page.setViewportSize({ width: 390, height: 844 })
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
    await page.goto('/retention')
    await page.getByLabel('新聞原文', { exact: true }).fill('90')
    await page.getByRole('button', { name: '儲存' }).click()
    await page.getByText('已儲存').waitFor()
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
    assert.deepEqual(faults, [])
    const theirs = await (await browser.newContext({ ignoreHTTPSErrors: true, baseURL: origin, locale: 'zh-TW', storageState: await security.browserState() })).newPage()
    await theirs.goto('/retention')
    await theirs.getByText('年度稽核').waitFor()
    await theirs.goto('/recovery')
    await theirs.getByText('無管理權限').waitFor()
  } finally {
    await browser.close()
  }
  assert.equal(stateOf('between'), 'skipped')
  assert.equal(mailed('between'), 1)
  const audit = (await root('admin/audit?limit=100')).items.map(e => e.action)
  assert.ok(audit.includes('recovery.begin') && audit.includes('recovery.skip'))
  console.log('Sent message not repeated, unsent one delivered once, outdated one skipped, uncertain one settled in Chrome OK')
}
