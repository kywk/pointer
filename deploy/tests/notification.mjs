// One roundup per team, digests, reminders, retries and resending, popups and
// the wording that leaves the company. The receivers are synthetic.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

const { admin, seed, origin, feeds, inbox, sql } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const [password, mailPassword, token] = [random(), random(), 'xoxb-' + random()]
sensitive.push(admin.password, admin.totp, password, mailPassword, token)
const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()
const control = change => writeFileSync(join(inbox, 'control.json'), JSON.stringify({ password: mailPassword, token, ...change }), { mode: 0o644 })
const received = () => {
  const file = join(inbox, 'messages.jsonl')
  return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) : []
}
const until = async (check, what, seconds = 30) => {
  for (const end = Date.now() + seconds * 1000; ; await pause(200)) {
    const value = await check()
    if (value) return value
    assert.ok(Date.now() < end, what)
  }
}
control()

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const address = name => name + '@company.example'
const member = async (name, teamId, role) => {
  await root('admin/accounts', { name, password, email: address(name), memberships: [{ teamId, role }] })
  return (await connect(origin)).login(name, password)
}
const teams = []
for (let i = 1; i <= 5; i++) teams.push((await root('teams', { name: '通報團隊' + i })).id)
const owners = []
for (const [i, team] of teams.entries()) owners.push(await member('notify-owner' + (i + 1), team, 'team_owner'))
const developer = await member('notify-developer', teams[0], 'developer')
const key = enrollmentKey()
await root('admin/accounts', { name: 'notify-security', password, email: address('notify-security'), roles: ['security_admin'], memberships: [], totp: key.totp })
const security = await (await connect(origin)).login('notify-security', password, key.seed)

// Packages of its own, so that no advisory of another scenario applies here.
const sample = readFileSync(new URL('../samples/payment-1.4.cdx.json', import.meta.url), 'utf8').replaceAll('org.example', 'org.notify').replaceAll('openssl', 'notify-tls')
const services = []
await Promise.all(teams.map(async (teamId, t) => {
  const project = (await owners[t]('projects', { name: '通報專案' + (t + 1), teamId })).id
  for (let i = 1; i <= 6; i++) {
    const id = (await owners[t]('services', { name: `通報服務${t + 1}-${i}`, projectId: project })).id
    services.push({ id, team: t })
    const accepted = await owners[t]('services/' + id + '/sboms', undefined, 202, 'POST', { 'Idempotency-Key': random() },
      { buildId: 'notify-1.4', version: '1.4', file: { name: 'bom.json', mimeType: 'application/json', buffer: Buffer.from(sample) } })
    await owners[t].job(accepted.jobId)
  }
}))
const settled = () => until(() => query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0', 'matching did not finish', 40)
await settled()

// Channels: a mail relay that wants a sign-in, and Slack for the first team.
const credential = async (kind, secret) => (await root('admin/credentials', { name: 'notify-' + kind, kind, secret })).id
const change = async values => {
  const { nextDaily, nextWeekly, ...now } = await root('notification-settings')
  await root('notification-settings', { ...now, ...values }, 200, 'PUT')
}
await change({ mail: { host: 'mail', port: 587, security: 'starttls', username: 'pointer', sender: address('pointer'), credentialId: await credential('smtp', mailPassword) },
  slackCredentialId: await credential('slack', token) })
const policy = async (api, path, values) => {
  const { version, mail, mailboxes, slackChannel, popups } = await api('notification-policies/' + path)
  return api('notification-policies/' + path, { version, accounts: [], mail, mailboxes, slackChannel, popups, ...values }, 200, 'PUT')
}
await policy(owners[0], 'team/' + teams[0], { slackChannel: 'C0NOTIFY1' })
await owners[1]('notification-policies/team/' + teams[0], null, 403)
await developer('notification-settings', null, 403)
await developer('deliveries', null, 403)

const maven = (name, fixed) => ({ package: { ecosystem: 'Maven', name: 'org.notify:' + name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed }] }] })
const record = (n, name, fixed, score) => advisory('NOTIFY-0' + n, { modified: `2026-12-2${n}T00:00:00Z`, score, aliases: ['CVE-2026-9400' + n], affected: [maven(name, fixed)] })
const records = []
let source
const publish = async (...added) => {
  records.push(...added)
  files.osv('notify', records)
  if (!source) {
    source = (await root('sources', { name: '通報來源', kind: 'osv', url: 'https://feeds/notify/', intervalMinutes: 60 })).id
    const review = (await root('sources/' + source + '/trust-reviews', { level: 'A', reason: '合成來源' })).id
    await security('trust-reviews/' + review, { approve: true }, 200, 'PUT')
  }
  await root.job((await root('sources/' + source + '/sync', null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
  await settled()
}
const mine = services.map(s => s.id).join(',')
const alertsOf = n => `SELECT a.id FROM alert a JOIN vulnerability v ON v.id=a.vulnerability_id WHERE v.key='CVE-2026-9400${n}' AND a.service_id IN (${mine})`
const about = n => received().filter(m => m.body.includes('CVE-2026-9400' + n))
const mails = n => about(n).filter(m => m.channel === 'mail').flatMap(m => m.to).sort()

await publish(record(1, 'ledger', '1.5', '9.0'))
assert.equal(query(`SELECT count(*) FROM (${alertsOf(1)}) x`), '30')
const everyone = ['notify-developer', ...owners.map((_, i) => 'notify-owner' + (i + 1)), 'notify-security'].map(address)
await until(() => about(1).length >= 8, 'the roundups did not arrive')
await pause(3000)
assert.deepEqual(mails(1), everyone)
assert.deepEqual(about(1).filter(m => m.channel === 'slack').map(m => m.to[0]), ['C0NOTIFY1'])
const own = async (api, n, kind = 'alert') => (await api('notifications?limit=100&kind=' + kind)).items.filter(x => x.vulnerability?.key === 'CVE-2026-9400' + n)
for (const api of owners) assert.deepEqual((await own(api, 1)).map(x => x.alerts), [6])
assert.deepEqual((await own(security, 1)).map(x => x.alerts), [30])
const [first] = await own(owners[0], 1)
assert.deepEqual((await owners[0]('notifications/' + first.id)).alerts.map(a => a.service.name), [1, 2, 3, 4, 5, 6].map(i => '通報服務1-' + i))
for (const api of [owners[1], root]) await api('notifications/' + first.id, null, 404)
const waited = query(`SELECT max(round(extract(epoch FROM d.finished_at-x.opened))) FROM delivery d JOIN (SELECT notification_id,min(a.opened_at) AS opened FROM notification_alert n JOIN alert a ON a.id=n.alert_id
 WHERE a.id IN (${alertsOf(1)}) GROUP BY 1) x USING(notification_id) WHERE d.state='sent'`)
assert.ok(Number(waited) < 60)
console.log(`30 alerts of 5 teams become one roundup per team and one for security, sent within ${waited} s OK`)

const outside = /^(\[Pointer\] )?(再次提醒 )?(CVE-2026-\d+ （重大(，已遭利用)?，CVSS \d+\.\d）|每日摘要|每週摘要|測試通知|系統通知)\n登入 Pointer 查看內容：https:\/\/[^/\s]+\/notifications\/\d+\n$/
const proper = () => {
  for (const m of received()) {
    assert.match(m.body, outside)
    assert.ok(m.channel === 'slack' || m.encrypted && m.body.endsWith(m.subject.replace('[Pointer] ', '') + m.body.slice(m.body.indexOf('\n'))))
  }
}
proper()

// Slack keeps failing while mail works.
control({ slackError: 'channel_not_found' })
await publish(record(2, 'web-kit', '4.0', '9.0'), record(3, 'report-kit', '3.0', '8.9'))
const slackOf = n => `SELECT d.id FROM delivery d JOIN notification n ON n.id=d.notification_id JOIN vulnerability v ON v.id=n.vulnerability_id WHERE d.channel='slack' AND v.key='CVE-2026-9400${n}'`
const failing = await until(() => query(slackOf(2)), 'no Slack delivery')
const pauses = []
for (let tries = 1; tries <= 6; tries++) {
  await until(() => query(`SELECT count(*) FROM delivery WHERE id=${failing} AND tries=${tries} AND state<>'sending'`) === '1', 'try ' + tries)
  if (tries === 6) break
  pauses.push(query(`SELECT round(extract(epoch FROM next_at-now())/60) FROM delivery WHERE id=${failing}`))
  query(`UPDATE delivery SET next_at=now() WHERE id=${failing}`)
}
assert.deepEqual(pauses, ['1', '5', '15', '30', '60'])
assert.equal((await root('deliveries/' + failing)).state, 'failed')
await until(async () => (await root('notifications?kind=channel')).items.some(n => n.channel === 'slack'), 'no notice for the system administrator')
await until(() => mails(2).length >= 7, 'the mails did not arrive')
assert.deepEqual(mails(2), everyone)
assert.equal(about(3).length, 0)
control()
console.log('Slack fails after retries at 1, 5, 15, 30 and 60 minutes, mail is not affected OK')

// Reading does not stop the reminders, taking over does. The digests are due too.
await owners[0]('notifications/read', { upTo: (await owners[0]('notifications')).items[0].id }, 200, 'PUT')
const team = services.filter(s => s.team === 0).map(s => s.id).join(',')
const [kept, taken] = query(`${alertsOf(1)} AND a.service_id IN (${team}) ORDER BY a.id LIMIT 2`).split('\n')
const later = hours => query(`UPDATE alert SET waiting_since=waiting_since-interval '${hours} hours' WHERE id IN (${kept},${taken}) AND waiting_since IS NOT NULL;
 UPDATE notice SET created_at=created_at-interval '${hours} hours' WHERE alert_id IN (${kept},${taken}); UPDATE alert_reminder SET since=since-interval '${hours} hours' WHERE alert_id IN (${kept},${taken})`)
later(4)
query('UPDATE notification_setting SET next_daily=now(),next_weekly=now()')
const [four] = await until(async () => { const found = await own(owners[0], 1, 'reminder'); return found.length && found }, 'no reminder after 4 hours')
assert.deepEqual([four.hours, four.alerts, (await own(developer, 1, 'reminder')).length], [4, 2, 0])
const digest = async (api, kind) => {
  const { items } = await until(async () => { const page = await api('notifications?kind=' + kind); return page.total && page }, 'no ' + kind + ' digest')
  return (await api('notifications/' + items[0].id)).digest
}
const daily = await digest(owners[0], 'daily')
assert.deepEqual([daily.opened, daily.unfinished, daily.fresh.length, daily.fresh[0].vulnerability.key], [18, 18, 6, 'CVE-2026-94003'])
assert.equal((await digest(security, 'weekly')).trend.length, 8)
await developer('alerts/' + taken + '/actions', { version: (await developer('alerts/' + taken)).version, action: 'acknowledge' })
later(20)
const [day] = await until(async () => { const found = await own(security, 1, 'reminder'); return found.length && found }, 'no reminder after 24 hours')
assert.deepEqual([day.hours, day.alerts], [24, 1])
assert.equal(query(`SELECT count(*) FROM alert_reminder WHERE alert_id=${taken}`), '1')
assert.equal((await own(owners[0], 3, 'reminder')).length, 0)
console.log('Reminders after 4 and 24 hours stop for the alert somebody took over, digests hold the High alerts OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const errors = []
  const open = async (api, permissions = []) => {
    const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await api.browserState() })
    await context.addInitScript(granted => {
      window.shown = []
      window.Notification = class {
        static permission = granted ? 'granted' : 'denied'
        static requestPermission = async () => this.permission
        constructor(title, options) { window.shown.push(title + ' ' + options.body) }
      }
    }, permissions.includes('notifications'))
    const page = await context.newPage()
    page.on('pageerror', e => errors.push(e.message))
    page.setDefaultTimeout(8000)
    return page
  }
  // Without permission the popups wait and the center has everything.
  const refused = await open(owners[2])
  await refused.goto('/notifications')
  await refused.getByText('瀏覽器已封鎖彈窗').waitFor()
  await refused.getByRole('link', { name: 'CVE-2026-94002（CVSS 9.0 · 嚴重）' }).waitFor()
  assert.deepEqual(await refused.evaluate(() => window.shown), [])
  assert.ok((await owners[2]('notifications/status')).popups >= 2)
  const allowed = await open(owners[2], ['notifications'])
  await allowed.goto('/notifications')
  await allowed.waitForFunction(() => window.shown.length)
  const shown = await allowed.evaluate(() => window.shown)
  assert.ok(shown.includes('Pointer CVE-2026-94002（CVSS 9.0 · 嚴重）') && shown.every(text => !text.includes('通報')))
  await allowed.reload()
  await allowed.getByText('瀏覽器彈窗已開啟').waitFor()
  await pause(500)
  assert.deepEqual(await allowed.evaluate(() => window.shown), [])
  await allowed.getByRole('link', { name: 'CVE-2026-94002（CVSS 9.0 · 嚴重）' }).click()
  await allowed.getByRole('link', { name: 'CVE-2026-94002 · 通報服務3-1' }).waitFor()
  await allowed.getByRole('button', { name: '標為未讀' }).waitFor()
  assert.equal(query(`SELECT count(*) FROM alert WHERE state='open' AND id IN (${alertsOf(2)})`), '30')
  await allowed.goto('/notifications')
  await allowed.getByRole('button', { name: '全部標為已讀' }).click()
  await allowed.getByRole('button', { name: '全部標為已讀' }).waitFor({ state: 'detached' })
  await allowed.setViewportSize({ width: 390, height: 844 })
  assert.ok(await allowed.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))

  // A service with its own recipients leaves the roundup of its team.
  const lead = await open(owners[1])
  await lead.goto('/notification-policies')
  await lead.getByRole('combobox', { name: /^服務/ }).selectOption({ label: '通報服務2-1 #' + query("SELECT id FROM service WHERE name='通報服務2-1'") })
  await lead.getByRole('button', { name: '設定收件人' }).click()
  await lead.getByLabel('notify-owner2').check()
  await lead.getByLabel('共用信箱').fill('service21@company.example')
  await lead.getByRole('button', { name: '儲存設定' }).click()
  await lead.getByText('服務 通報服務2-1').waitFor()

  const desk = await open(root)
  await desk.goto('/deliveries?state=problem')
  const row = desk.locator('.record', { hasText: 'CVE-2026-94002' })
  await row.getByText('找不到 Slack 頻道').waitFor()
  await row.getByRole('button', { name: '嘗試紀錄' }).click()
  await row.getByRole('listitem').nth(5).waitFor()
  await row.getByRole('button', { name: '補送' }).click()
  await row.waitFor({ state: 'detached' })
  await desk.goto('/notification-settings')
  await desk.getByRole('combobox', { name: /^管道/ }).selectOption('mail')
  await desk.getByLabel('收件地址').fill('trial@company.example')
  await desk.getByRole('button', { name: '寄送測試訊息' }).click()
  await desk.getByText('測試訊息已送出。').waitFor({ timeout: 20000 })
  await desk.setViewportSize({ width: 390, height: 844 })
  assert.ok(await desk.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
await until(async () => (await root('deliveries/' + failing)).state === 'sent', 'the message was not sent again')
const again = await root('deliveries/' + failing)
assert.deepEqual([again.attempts, again.tries.at(-1).startedBy], [7, admin.name])
assert.deepEqual(mails(2), everyone)
console.log('Popups appear once and only with permission, a failed channel is resent alone OK')

await publish(record(4, 'ledger', '1.6', '9.0'))
await until(() => mails(4).length >= 9, 'the last roundup did not arrive')
await pause(1500)
assert.deepEqual(mails(4), [...everyone, address('notify-owner2'), address('service21')].sort())
assert.deepEqual((await own(owners[1], 4)).map(n => n.alerts).sort(), [1, 5])
proper()
const entries = query(`SELECT string_agg(DISTINCT action,' ' ORDER BY action) FROM audit_event WHERE action LIKE 'notification.%' OR action LIKE 'delivery.%'`)
assert.equal(entries, 'delivery.retry notification.policy notification.settings notification.test')
console.log(`Service recipients, wording of ${received().length} outside messages and audit entries OK`)
