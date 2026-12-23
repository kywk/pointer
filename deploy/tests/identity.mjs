import { request, chromium } from 'playwright-core'
import { createHmac, randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const { admin, seed, keys, origin, issuer, mode } = JSON.parse(readFileSync(0, 'utf8'))
const random = () => randomBytes(32).toString('hex')
const sensitive = [admin.password, admin.totp]
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
const password = random()
sensitive.push(password)

function enrollmentKey() {
  const seed = randomBytes(20)
  const bits = Array.from(seed, byte => byte.toString(2).padStart(8, '0')).join('')
  const totp = bits.match(/.{5}/g).map(chunk => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(chunk, 2)]).join('')
  sensitive.push(totp)
  return { seed:seed.toString('hex'), totp }
}

function totp(hex) {
  const step = Buffer.alloc(8)
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)))
  const h = createHmac('sha1', Buffer.from(hex, 'hex')).update(step).digest()
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0')
}

function clean(text) {
  for (const item of sensitive) if (text.includes(item)) throw Error('Sensitive response')
}

async function client() {
  const http = await request.newContext({ ignoreHTTPSErrors: true, baseURL: origin + '/api/v1/' })
  let csrf = ''
  async function api(path, data, status = 200, method = data ? 'POST' : 'GET', headers = {}) {
    const res = await http.fetch(path, { data, method, maxRedirects: 0, headers: {
      Origin: origin, 'X-CSRF-Token': csrf, ...headers,
    } })
    assert.equal(res.status(), status, method + ' ' + path.split('?')[0] + ' got ' + res.status() + ', expected ' + status)
    if (status === 302 || status === 303) return new URL(res.headers().location, origin)
    const text = await res.text()
    clean(text)
    const result = JSON.parse(text)
    if (status >= 400) assert.ok(result.requestId && result.code && result.message)
    if (result.csrf) csrf = result.csrf
    return result
  }
  api.cookie = async () => {
    const item = (await http.storageState()).cookies.find(c => c.name === '__Host-pointer')
    assert.ok(item.httpOnly && item.secure && item.sameSite === 'Lax')
    return item.name + '=' + item.value
  }
  await api('sessions/options')
  return api
}

async function oidc(user, mfa, expected, wrongNonce = false) {
  const api = await client()
  const login = await api('oidc/start', null, 303)
  assert.equal(login.origin, 'https://issuer:9443')
  login.searchParams.set('user', user)
  login.searchParams.set('mfa', mfa ? 'yes' : 'no')
  if (wrongNonce) login.searchParams.set('nonce', random())
  const redirect = await api(issuer + login.pathname + login.search, null, 302)
  await api(redirect.href, null, expected)
  await api('me', null, expected === 303 ? 200 : 401)
  return api
}

const root = await client()
const first = { name: admin.name, password: admin.password }
await root('sessions', first, 403, 'POST', { 'X-CSRF-Token': '' })
await root('sessions', first, 403, 'POST', { Origin: 'https://other.invalid' })
await root('sessions', {name:admin.name, password:'x'.repeat(34000)}, 413)
assert.ok((await root('sessions', first, 202)).mfaRequired)
await root('admin/accounts', null, 401)
await root('sessions/mfa', { code: 'invalid' }, 401)
if (Date.now() % 30000 > 29000) await pause(1100)
await root('sessions/mfa', { code: totp(seed) })
assert.deepEqual((await root('me')).roles, ['system_admin'])
if (mode === 'timeout') {
  await root('admin/accounts', { name: 'plain', password }, 422)
  const cookie = await root.cookie()
  await pause(2400)
  await root('me', null, 401, 'GET', { Cookie: cookie })
  console.log('S02 expiry and mandatory MFA policy OK')
  process.exit(0)
}
if (mode === 'smoke') {
  await root('sessions/current', null, 200, 'DELETE')
  await root('me', null, 401)
  console.log('Local MFA and logout OK')
  process.exit(0)
}
const create = async (resource, data) => (await root(resource, data)).id
const pay = await create('teams', { name: '付款組' })
const ship = await create('teams', { name: '物流組' })
const system = ['system_admin']
const security = ['security_admin']
const member = (teamId, role) => [{ teamId, role }]
const payOwner = member(pay, 'team_owner')
const viewer = member(pay, 'viewer')
const account = data => create('admin/accounts', data)
await root('admin/accounts', { name: 'no-mfa', password, roles: security }, 422)
const localKey = enrollmentKey()
await account({ name:'local-sec', password, roles:security, totp:localKey.totp })
const localSec = await client()
await localSec('sessions', { name:'local-sec', password }, 202)
await localSec('services', null, 401)
if (Date.now() % 30000 > 29000) await pause(1100)
await localSec('sessions/mfa', {code:totp(localKey.seed)})
assert.deepEqual((await localSec('me')).roles, security)
await account({ name: 'owner', password, memberships: payOwner })
await account({ name: 'logistics', password, memberships: member(ship, 'team_owner') })
await account({ name: 'dev', password, memberships: member(ship, 'developer') })
const readID = await account({ name: 'reader', password, memberships: viewer })
await account({ name: 'locked', password })
await account({ name: 'sso', subject: 'read', memberships: viewer })
await account({ name: 'sso-system', subject: 'sys', roles: system, memberships: viewer })
await account({ name: 'sso-security', subject: 'sec', roles: security })
const local = async name => {
  const api = await client()
  await api('sessions', {name, password})
  await api('me')
  return api
}
const owner = await local('owner')
const other = await local('logistics')
const dev = await local('dev')
const read = await local('reader')
const shop = (await owner('projects', {name:'商城', teamId:pay})).id
const dispatch = (await other('projects', {name:'運送', teamId:ship})).id
const payment = (await owner('services', {name:'付款', projectId:shop})).id
const refund = (await owner('services', {name:'退款', projectId:shop})).id
const delivery = (await other('services', {name:'配送', projectId:dispatch})).id
assert.equal((await root('services')).total, 0)
assert.deepEqual(await owner('public/references'), await other('public/references'))
assert.equal((await other('services?q=' + encodeURIComponent('付款'))).total, 0)
const page = await owner('services?limit=1')
assert.equal(page.total, 2)
assert.equal((await owner('services?cursor=' + page.nextCursor)).items[0].id, refund)
for (const api of [read, owner]) {
  await api('services/' + delivery, null, 404)
  await api('services/99999', null, 404)
  await api('admin/accounts', null, 403)
}
await read('services', {name:'拒絕', projectId:shop}, 403)
await dev('projects', {name:'拒絕', teamId:ship}, 403)
assert.ok(!(await read('services/' + payment)).canWork)
const grants = 'services/' + payment + '/grants'
await owner(grants, { version:1, teamIds:[ship] }, 200, 'PUT')
await owner(grants, { version:1, teamIds:[] }, 409, 'PUT')
assert.equal((await other('services')).total, 2)
await other('services/' + refund, null, 404)
const shared = await other('services/' + payment)
assert.equal(shared.ownerId, pay)
assert.ok(!shared.canManage && !shared.canDeploy)
assert.ok((await dev('services/' + payment)).canWork)
await other(grants, {version:2, teamIds:[]}, 403, 'PUT')
await owner(grants, {version:2, teamIds:[]}, 200, 'PUT')
await other('services/' + payment, null, 404)
console.log('Two-team detail/search/count, grant, conflict and revocation OK')

await oidc('sec', false, 403)
await oidc('sys', false, 403)
await oidc('unknown', true, 401)
await oidc('sys', true, 401, true)
const sec = await oidc('sec', true, 303)
assert.equal((await sec('services')).total, 3)
assert.ok((await sec('services/' + payment)).canDeploy)
await sec('admin/accounts', null, 403)
const sso = await oidc('read', false, 303)
assert.deepEqual(await read('services'), await sso('services'))
await sso('services/' + delivery, null, 404)
const sys = await oidc('sys', true, 303)
assert.ok(!(await sys('services/' + payment)).canDeploy)
console.log('S01 signed test issuer, PKCE, nonce, mapped subject, administrator MFA and roles OK')

const locked = await client()
for (let i = 0; i < 3; i++) await locked('sessions', {name:'locked', password:random()}, 401)
await locked('sessions', {name:'locked', password}, 429)
await root('admin/accounts/' + readID + '/sessions', null, 200, 'DELETE')
await read('me', null, 401)
const reader = await local('reader')
const update = { version:1, enabled:false, roles:[], memberships:viewer }
await root('admin/accounts/' + readID, update, 200, 'PUT')
await root('admin/accounts/' + readID, update, 409, 'PUT')
await reader('me', null, 401)
console.log('S02 lockout, forced logout and disabling account OK')

const [oldKey, newKey] = keys
sensitive.push(oldKey, newKey)
const input = { name:'test cd', kind:'cd', serviceId:payment, environment:'test', secret:oldKey }
const target = 'admin/credentials'
await dev(target, input, 403)
await sys(target, { ...input, serviceId:delivery }, 404)
const credential = (await sys(target, input)).id
const endpoint = target + '/' + credential
const cd = (key, status, service = payment, environment = 'test') =>
  root('services/' + service + '/deployment-access', { environment }, status, 'POST',
    { Authorization: 'Bearer ' + credential + '.' + key })
assert.equal((await root(target)).total, 0)
await root(endpoint, { version:1, secret:newKey }, 404, 'PUT')
await root(endpoint, { version:1 }, 404, 'DELETE')
await cd(oldKey, 200)
await root('services/' + payment + '/deployment-access', {environment:'test'}, 401)
await sys(endpoint, { version:1, secret:newKey }, 200, 'PUT')
await cd(oldKey, 401)
await cd(newKey, 403, payment, 'production')
await cd(newKey, 403, delivery)
await cd(newKey, 200)
assert.ok((await sys(target)).items[0].lastUsedAt)
await sys(endpoint, { version:1 }, 409, 'DELETE')
await sys(endpoint, { version:2 }, 200, 'DELETE')
await cd(newKey, 401)
await root(target, { name:'mail', kind:'smtp', secret:oldKey })
const otherSecret = (await root(target)).items[0]
await root(target + '/' + otherSecret.id, { version:1, secret:newKey }, 200, 'PUT')
const events = (await root('admin/audit?limit=100')).items
assert.ok(events.some(e => e.action === 'cd.access' && e.result === 'denied'))
for (const action of ['account.create','service.grants','integration.rotate','integration.revoke']) {
  assert.ok(events.some(e => e.action === action && e.actor && e.at))
}
console.log('S03 CD scope, rotation, revocation, redaction and audit OK')

const browserKey = enrollmentKey()
await account({name:'web', password, totp:browserKey.totp, roles:system, memberships:payOwner})
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const page = await browser.newPage({ baseURL: origin, ignoreHTTPSErrors: true })
  const errors = []
  page.on('pageerror', () => errors.push('Unexpected browser error'))
  page.setDefaultTimeout(8000)
  const click = (name, role = 'button') => page.getByRole(role, { name, exact: true }).click()
  await page.goto('/')
  await page.getByLabel('帳號', {exact:true}).fill('web')
  await page.getByLabel('密碼', {exact:true}).fill(password)
  await click('登入')
  const input = page.getByLabel('驗證器的六位數代碼')
  await input.waitFor()
  if (Date.now() % 30000 > 28000) await pause(2100)
  await input.fill(totp(browserKey.seed))
  await click('驗證')
  await page.getByText('付款', {exact:true}).waitFor()
  await click('新增專案或服務')
  await page.getByLabel('所屬專案').selectOption(String(shop))
  await page.getByLabel('名稱', {exact:true}).fill('對帳')
  await click('儲存')
  await page.getByText('對帳', {exact:true}).waitFor()
  await click('團隊與帳號', 'link')
  await page.getByLabel('團隊名稱').fill('稽核組')
  await click('新增團隊')
  await page.getByText('稽核組').waitFor()
  await click('新增帳號')
  await page.getByLabel('帳號名稱').fill('browseruser')
  await page.getByLabel('密碼（至少 12 字元）').fill(password)
  await page.getByLabel('付款組').selectOption('viewer')
  await click('儲存帳號')
  await page.getByText('browseruser').waitFor()
  await click('整合憑證', 'link')
  await click('新增憑證')
  await page.getByLabel('名稱', {exact:true}).fill('browser cd')
  await page.getByLabel('授權服務').selectOption(String(payment))
  await page.getByLabel('環境').fill('stage')
  await page.getByLabel('新密鑰').fill(random())
  await click('儲存憑證')
  await page.getByText('browser cd').waitFor()
  await click('稽核紀錄', 'link')
  await page.getByText('integration.create').first().waitFor()
  clean(await page.locator('body').innerText())
  await click('登出')
  await page.getByRole('heading', { name:'登入情報站' }).waitFor()
  await page.setViewportSize({ width:390, height:844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  assert.deepEqual(errors, [])
  console.log('Chrome MFA, project service, team, account, integration, audit and logout OK')
} finally {
  await browser.close()
}
