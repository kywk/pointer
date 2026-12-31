// Two teams and two synthetic inventories: formats 1.6 and 1.7, coverage,
// dependency paths, rejected files and access, through the API and browser.
import { chromium, request } from 'playwright-core'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { client as connect, random, sensitive } from './client.mjs'

const { admin, seed, origin } = JSON.parse(readFileSync(0, 'utf8'))
const samples = new URL('../samples/', import.meta.url)
const sample = version => readFileSync(new URL(`payment-${version}.cdx.json`, samples))
const password = random()
sensitive.push(admin.password, admin.totp, password)

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const [pay, ship] = [(await root('teams', { name: '清冊付款組' })).id, (await root('teams', { name: '清冊物流組' })).id]
const member = async (name, teamId, role) => {
  await root('admin/accounts', { name, password, memberships: [{ teamId, role }] })
  return (await connect(origin)).login(name, password)
}
const owner = await member('sbom-owner', pay, 'team_owner')
const reader = await member('sbom-reader', pay, 'viewer')
const other = await member('sbom-other', ship, 'team_owner')
const project = (await owner('projects', { name: '清冊專案', teamId: pay })).id
const service = (await owner('services', { name: '合成付款服務', projectId: project })).id
const path = 'services/' + service + '/sboms'

const send = (api, buffer, fields, status = 202, key = random()) => api(path, undefined, status, 'POST', { 'Idempotency-Key': key },
  { ...fields, file: { name: 'bom.json', mimeType: 'application/json', buffer } })
const accepted = {}
for (const version of ['1.4', '1.5']) {
  accepted[version] = await send(owner, sample(version), { buildId: 'b' + version, version })
  const job = await owner.job(accepted[version].jobId)
  assert.equal(job.result.components, 9)
  const sbom = await reader('sboms/' + accepted[version].sbomId)
  assert.equal(sbom.specVersion, version === '1.4' ? '1.6' : '1.7')
  assert.ok(sbom.effective)
  assert.deepEqual(sbom.coverage.map(c => c.category + ' ' + c.state),
    ['base_image listed', 'os listed', 'runtime listed', 'direct listed', 'indirect partial'])
}
const old = accepted['1.4'].sbomId
assert.equal((await send(owner, sample('1.4'), { buildId: 'b1.4', version: '1.4' })).sbomId, old)
const [ledger] = (await reader('sboms/' + old + '/components?q=org.example/ledger')).items
const detail = await reader('sboms/' + old + '/components/' + ledger.id)
assert.deepEqual(detail.paths.map(p => p.map(s => s.name)), [['payment-service', 'org.example/web-kit'], ['payment-service', 'org.example/report-kit']])
console.log('CycloneDX 1.6 and 1.7, five classes with gaps, repeated import and dependency paths OK')

const text = sample('1.4').toString()
const target = { buildId: 'b1.4', version: '1.4' }
for (const [body, status, code] of [['{"bomFormat":', 422, 'sbom_format'], [text.replace('"1.6"', '"1.5"'), 422, 'sbom_version'],
  [text.replace('"name": "web-kit"', '"name": ""'), 422, 'sbom_structure'], [text.replace('"ref": "web"', '"ref": "gone"'), 422, 'sbom_reference'],
  [Buffer.alloc(21 << 20, ' '), 413, 'sbom_too_large'], [Buffer.alloc(65 << 20, ' '), 413, 'too_large']]) {
  // The web server answers the largest one itself, with the general code.
  assert.ok((await send(owner, Buffer.from(body), target, status)).code.endsWith(code), code)
}
await send(owner, sample('1.5'), { ...target, version: '1.5' }, 409)
assert.equal((await reader(path)).total, 2)
assert.ok((await reader('sboms/' + old)).effective)
console.log('Broken, unsupported, inconsistent and oversized files refused, effective inventory kept OK')

await send(reader, sample('1.4'), target, 403)
await send(other, sample('1.4'), target, 404)
for (const api of [other, root]) {
  for (const hidden of [path, 'sboms/' + old, 'sboms/' + old + '/components', 'sboms/' + old + '/components/' + ledger.id, 'jobs/' + accepted['1.4'].jobId]) {
    await api(hidden, null, 404)
  }
}
await reader('builds/' + (await reader('sboms/' + old)).build.id + '/retirement', { version: 1, retired: true, evidence: 'x' }, 403, 'PUT')
console.log('Other teams and system administrators cannot read, import or follow jobs OK')

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await owner.browserState() })
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  page.setDefaultTimeout(8000)
  await page.goto('/services')
  await page.locator('.record', { hasText: '合成付款服務' }).getByRole('link', { name: '軟體清冊' }).click()
  await page.getByText('共 2 份').waitFor()
  await page.getByLabel('清冊檔案').setInputFiles({ name: 'broken.json', mimeType: 'application/json', buffer: Buffer.from('{') })
  await page.getByLabel('建置識別碼').fill('b1.3')
  await page.getByLabel('版本', { exact: true }).fill('1.3')
  await page.getByLabel('這是補登的歷史版本').check()
  await page.getByRole('button', { name: '匯入清冊' }).click()
  await page.getByText('檔案不是完整的 CycloneDX JSON。').waitFor()
  await page.getByLabel('清冊檔案').setInputFiles({ name: 'old.json', mimeType: 'application/json', buffer: Buffer.from(text.replaceAll('1.4', '1.3')) })
  await page.getByRole('button', { name: '匯入清冊' }).click()
  await page.getByText('匯入完成。').waitFor({ timeout: 20000 })
  await page.getByRole('link', { name: '建置 b1.3 · 版本 1.3' }).click()
  await page.getByText('未綁定原始碼座標').waitFor()
  await page.getByRole('row', { name: /間接相依 部分列出/ }).getByText('缺少可比對版本 1 個').waitFor()
  await page.getByLabel('名稱或套件座標').fill('org.example/ledger')
  await page.getByRole('button', { name: '篩選' }).click()
  await page.getByText('共 1 個元件').waitFor()
  await page.getByRole('button', { name: '相依路徑' }).click()
  await page.getByText('payment-service 1.3 → org.example/web-kit 3.1.0 →').waitFor()
  await page.getByLabel('證據與查證方式').fill('合成下架紀錄')
  await page.getByRole('button', { name: '登錄已停止運行' }).click()
  await page.getByRole('button', { name: '撤回證據' }).waitFor()
  await page.setViewportSize({ width: 390, height: 844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))

  await page.goto('/services/' + service + '?view=tokens')
  await page.getByRole('heading', { name: 'CI/CD 推送權杖' }).waitFor()
  await page.getByLabel('權杖名稱').fill('husky-ci')
  await page.getByRole('button', { name: '建立推送權杖' }).click()
  await page.getByText('此權杖僅於建立或輪替當下顯示一次，請立即妥善保存。').waitFor()
  const ingestToken = (await page.locator('.token-value').innerText()).trim()
  assert.match(ingestToken, /^\d+\..+$/)
  sensitive.push(ingestToken)
  await page.locator('.ingest-tokens summary').click()
  const snippet = await page.locator('.curl-snippet').innerText()
  assert.ok(!snippet.includes(ingestToken))
  assert.ok(snippet.includes('$POINTER_CI_TOKEN') && snippet.includes('$POINTER_CD_CREDENTIAL'))
  assert.ok(snippet.includes('/api/v1/services/' + service + '/sboms/ingest'))
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))

  const tokensPage = await owner('services/' + service + '/ingest-tokens')
  assert.equal(tokensPage.total, 1)
  await reader('services/' + service + '/ingest-tokens', null, 403)
  await other('services/' + service + '/ingest-tokens', null, 404)
  await root('services/' + service + '/ingest-tokens', null, 404)

  const ci = await request.newContext({ ignoreHTTPSErrors: true, baseURL: origin + '/api/v1/' })
  try {
    const commitSha = '0123456789abcdef0123456789abcdef01234567'
    const repoUrl = 'https://github.com/example/payment-service'
    const res = await ci.post('services/' + service + '/sboms/ingest', {
      headers: { Authorization: 'Bearer ' + ingestToken, 'User-Agent': 'husky/9.0' },
      data: {
        buildId: 'b-ci-1',
        version: '1.8.0',
        repoUrl,
        commitSha,
        branch: 'main',
        sourceProvider: 'github',
        sbom: JSON.parse(text),
      },
    })
    assert.equal(res.status(), 202)
    const acceptedCi = await res.json()
    assert.equal(acceptedCi.buildName, 'b-ci-1')
    await owner.job(acceptedCi.jobId)

    await page.goto('/services/' + service + '/sboms')
    const ciRecord = page.locator('.record', { hasText: '建置 b-ci-1 · 版本 1.8.0' })
    await ciRecord.getByText('Husky CI/CD').waitFor()
    await ciRecord.getByText('分支 main').waitFor()
    await ciRecord.getByText(commitSha.slice(0, 8)).waitFor()
    await ciRecord.getByRole('link', { name: '建置 b-ci-1 · 版本 1.8.0' }).click()
    await page.getByRole('heading', { name: '原始碼座標' }).waitFor()
    await page.getByText('GitHub', { exact: true }).waitFor()
    await page.locator('code', { hasText: repoUrl }).waitFor()
    assert.equal(await page.getByRole('link', { name: repoUrl }).count(), 0)
    await page.locator('code', { hasText: commitSha }).waitFor()
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  } finally {
    await ci.dispose()
  }

  await page.goto('/services/' + service + '?view=tokens')
  await page.locator('.ingest-tokens .record', { hasText: 'husky-ci' }).getByRole('button', { name: '撤銷' }).click()
  await page.locator('dialog[open]').getByRole('button', { name: '撤銷權杖' }).click()
  await page.locator('.ingest-tokens .record', { hasText: 'husky-ci' }).getByText('已撤銷').waitFor()
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
console.log('Chrome upload, refusal, history, coverage, component path and retirement evidence OK')
