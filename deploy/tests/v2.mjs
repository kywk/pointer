// Pointer v2 end-to-end acceptance suite (V2-01..V2-10):
// Husky CI ingest + coordinates, public AI surface extraction, controlled
// analysis agent dispatch/HMAC callback/timeout/Corgi retry/cache dedup,
// non-silencing not_used + human confirmation, 5 severity tiers, two-stage
// Markdown/PDF & OpenVEX/CycloneDX VEX export, 3-layer overview & responsive
// sidebar across 5 viewports, and unlisted_version handling.
import { chromium, request } from 'playwright-core'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHmac, randomUUID } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { client as connect, enrollmentKey, pause, random, sensitive } from './client.mjs'
import { advisory, site } from './feeds.mjs'

const { admin, seed, origin, feeds, inbox, sql } = JSON.parse(readFileSync(0, 'utf8'))
const files = site(feeds)
const password = random()
const modelSecret = 'aikey-' + random()
const callbackSecret = random()
sensitive.push(admin.password, admin.totp, password, modelSecret, callbackSecret)

const query = text => execFileSync(sql[0], [...sql.slice(1), text], { encoding: 'utf8' }).trim()
const model = change => writeFileSync(join(inbox, 'model.json'), JSON.stringify({ key: modelSecret, ...change }), { mode: 0o644 })
const asked = () => (existsSync(join(inbox, 'asked.jsonl'))
  ? readFileSync(join(inbox, 'asked.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line))
  : [])
const until = async (check, what, seconds = 60) => {
  for (const end = Date.now() + seconds * 1000; ; await pause(200)) {
    const value = await check()
    if (value) return value
    assert.ok(Date.now() < end, what)
  }
}
const settled = () => until(
  () => query("SELECT count(*) FROM job WHERE kind='match' AND state IN ('queued','running')") === '0',
  'matching did not finish',
)

model()
const baseAsked = asked().length
const v2Asked = () => asked().slice(baseAsked)

const root = await connect(origin)
await root.login(admin.name, admin.password, seed)
const payTeam = (await root('teams', { name: 'V2付款組' })).id
const shipTeam = (await root('teams', { name: 'V2物流組' })).id

const member = async (name, memberships) => {
  await root('admin/accounts', { name, password, memberships })
  return (await connect(origin)).login(name, password)
}
const payOwner = await member('v2-pay-owner', [{ teamId: payTeam, role: 'team_owner' }])
const payDev = await member('v2-pay-dev', [{ teamId: payTeam, role: 'developer' }])
const shipOwner = await member('v2-ship-owner', [{ teamId: shipTeam, role: 'team_owner' }])
const secKey = enrollmentKey()
await root('admin/accounts', { name: 'v2-security', password, roles: ['security_admin'], memberships: [], totp: secKey.totp })
const security = await (await connect(origin)).login('v2-security', password, secKey.seed)

const payProj = (await payOwner('projects', { name: 'V2付款專案', teamId: payTeam })).id
const paySvc = (await payOwner('services', { name: 'V2付款服務', projectId: payProj })).id
const shipProj = (await shipOwner('projects', { name: 'V2物流專案', teamId: shipTeam })).id
const shipSvc = (await shipOwner('services', { name: 'V2物流服務', projectId: shipProj })).id

const makeBom = (appName, appVersion, ledgerVersion, extraComps = [], extraDeps = []) => ({
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  serialNumber: 'urn:uuid:' + randomUUID(),
  version: 1,
  metadata: { component: { type: 'application', 'bom-ref': 'app', name: appName, version: appVersion } },
  components: [
    {
      type: 'container',
      'bom-ref': 'image',
      name: 'eclipse-temurin',
      version: '21-jre-alpine',
      purl: 'pkg:oci/eclipse-temurin@sha256%3Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?tag=21-jre-alpine',
    },
    {
      type: 'library',
      'bom-ref': 'oslib',
      name: 'v2-os-lib',
      version: '1.0.0-r0',
      purl: 'pkg:apk/alpine/v2-os-lib@1.0.0-r0?arch=x86_64&distro=alpine-3.20.3&upstream=v2-os-lib',
    },
    {
      type: 'platform',
      'bom-ref': 'java',
      name: 'openjdk',
      version: '21.0.5',
      cpe: 'cpe:2.3:a:oracle:openjdk:21.0.5:*:*:*:*:*:*:*',
    },
    {
      type: 'framework',
      'bom-ref': 'gateway',
      group: 'org.v2',
      name: 'web-gateway',
      version: '2.0.0',
      purl: 'pkg:maven/org.v2/web-gateway@2.0.0',
    },
    ...(ledgerVersion ? [{
      type: 'library',
      'bom-ref': 'ledger',
      group: 'org.v2',
      name: 'ledger',
      version: ledgerVersion,
      purl: 'pkg:maven/org.v2/ledger@' + ledgerVersion,
    }] : []),
    ...extraComps,
  ],
  dependencies: [
    { ref: 'app', dependsOn: ['gateway', ...extraComps.map(c => c['bom-ref'])] },
    { ref: 'gateway', dependsOn: ledgerVersion ? ['ledger'] : [] },
    ...(ledgerVersion ? [{ ref: 'ledger', dependsOn: [] }] : []),
    ...extraDeps,
  ],
})

const signCallback = (secret, payload) => {
  const ts = String(Math.floor(Date.now() / 1000))
  const raw = JSON.stringify(payload)
  const sig = 'sha256=' + createHmac('sha256', secret).update(`${ts}.${raw}`).digest('hex')
  return {
    raw,
    headers: {
      'Content-Type': 'application/json',
      'X-Pointer-Timestamp': ts,
      'X-Pointer-Signature': sig,
    },
  }
}

const postCallback = async (jobId, payload, expectedStatus = 200) => {
  const ctx = await request.newContext({ ignoreHTTPSErrors: true, baseURL: origin + '/api/v1/' })
  try {
    const { raw, headers } = signCallback(callbackSecret, payload)
    const res = await ctx.post(`internal/analysis-jobs/${jobId}/result`, { data: raw, headers })
    const text = await res.text()
    assert.equal(res.status(), expectedStatus, `callback ${jobId} got ${res.status()}: ${text}`)
    return JSON.parse(text)
  } finally {
    await ctx.dispose()
  }
}

const ingestWithToken = async (serviceId, token, payload, expectedStatus = 202) => {
  const ctx = await request.newContext({ ignoreHTTPSErrors: true, baseURL: origin + '/api/v1/' })
  try {
    const res = await ctx.post(`services/${serviceId}/sboms/ingest`, {
      headers: { Authorization: 'Bearer ' + token, 'User-Agent': 'husky/9.0' },
      data: payload,
    })
    const body = await res.json()
    assert.equal(res.status(), expectedStatus, `ingest service ${serviceId} got ${res.status()}: ${JSON.stringify(body)}`)
    return body
  } finally {
    await ctx.dispose()
  }
}

const fetchRaw = async (api, path) => {
  const ctx = await request.newContext({
    ignoreHTTPSErrors: true,
    baseURL: origin + '/api/v1/',
    storageState: await api.browserState(),
  })
  try {
    const res = await ctx.get(path)
    const body = await res.body()
    return {
      status: res.status(),
      headers: res.headers(),
      body,
      text: async () => body.toString('utf8'),
    }
  } finally {
    await ctx.dispose()
  }
}

const findAssessment = async (api, serviceId, vulnKey, buildName) => {
  const page = await api(`assessments?limit=100&service=${serviceId}&q=${encodeURIComponent(vulnKey)}`)
  return page.items.find(a => a.build.name === buildName)
}

const latestJobForAssessment = assessId => {
  const raw = query(
    `SELECT j.id FROM analysis_job j JOIN code_usage_assessment cu ON cu.id=j.code_usage_id WHERE cu.assessment_id=${assessId} ORDER BY j.id DESC LIMIT 1`,
  )
  return raw ? Number(raw) : 0
}

const waitJobStatus = (jobId, targetStatuses) => until(() => {
  const st = query(`SELECT status FROM analysis_job WHERE id=${jobId}`)
  return targetStatuses.includes(st) ? st : false
}, `analysis_job ${jobId} did not reach ${targetStatuses.join(',')}`)

// ---------------------------------------------------------------------------
// V2-01: Husky CI SBOM Ingest & RBAC/Audit
// ---------------------------------------------------------------------------
const payToken = await payOwner(`services/${paySvc}/ingest-tokens`, { name: 'husky-v2' })
sensitive.push(payToken.token)
const payRepo = 'https://github.com/v2-org/pay-service'
const payCommit14 = 'aaaa1111bbbb2222cccc3333dddd4444eeee5555'

const ingPay14 = await ingestWithToken(paySvc, payToken.token, {
  buildId: 'b-pay-1.4',
  version: '1.4',
  repoUrl: payRepo,
  commitSha: payCommit14,
  branch: 'main',
  sourceProvider: 'github',
  sbom: makeBom('v2-pay', '1.4', '1.4'),
})
await payOwner.job(ingPay14.jobId)
await settled()

const sbomPay14 = await payOwner('sboms/' + ingPay14.sbomId)
assert.equal(sbomPay14.build.repoUrl, payRepo)
assert.equal(sbomPay14.build.commitSha, payCommit14)
assert.equal(sbomPay14.build.branch, 'main')
assert.equal(sbomPay14.build.sourceProvider, 'github')
assert.equal(sbomPay14.build.ingestSource, 'husky')
assert.equal(sbomPay14.ingestTokenId, payToken.id)
assert.ok(sbomPay14.coverage.every(c => c.state === 'listed'), JSON.stringify(sbomPay14.coverage))

await ingestWithToken(shipSvc, payToken.token, {
  buildId: 'b-cross-deny',
  version: '1.0',
  sbom: makeBom('v2-ship', '1.0', '1.4'),
}, 403)
const auditAfterV201 = await root('admin/audit?limit=100')
assert.ok(auditAfterV201.items.some(e => e.action === 'sbom.ingest.access' && e.result === 'denied'))
console.log('V2-01 Husky CI SBOM ingest, coordinates, coverage and RBAC/audit OK')

// ---------------------------------------------------------------------------
// V2-02: Stage-1 Confirmed + PAI Surface + Auto-Dispatch
// ---------------------------------------------------------------------------
const aiCredId = (await root('admin/credentials', { name: 'v2-ai-key', kind: 'ai', secret: modelSecret })).id
const agentOutCredId = (await root('admin/credentials', { name: 'v2-agent-out', kind: 'agent', secret: modelSecret })).id
const agentCbCredId = (await root('admin/credentials', { name: 'v2-agent-cb', kind: 'agent', secret: callbackSecret })).id

const reachNow = await root('admin/code-analysis')
await root('admin/code-analysis', {
  version: reachNow.version,
  mode: 'webhook',
  endpoint: 'https://ai/reachability/analyze',
  project: '',
  agent: '',
  credentialId: agentOutCredId,
  callbackCredentialId: agentCbCredId,
  timeoutSeconds: 900,
}, 200, 'PUT')

const nowIso = new Date().toISOString()
files.put('v2-cve/deltaLog.json', [{ fetchTime: nowIso, new: [{ cveId: 'CVE-2026-99001' }] }])
files.put('v2-cve/2026/99xxx/CVE-2026-99001.json', {
  cveMetadata: {
    cveId: 'CVE-2026-99001',
    state: 'PUBLISHED',
    datePublished: '2026-12-27T00:00:00Z',
    dateUpdated: nowIso,
  },
  containers: {
    cna: {
      providerMetadata: { orgId: '00000000-0000-0000-0000-000000000000', shortName: 'v2-cna' },
      title: 'V2 Ledger JSONParser Vulnerability',
      descriptions: [{
        lang: 'en',
        value: 'JSONParser.parsePayload in org.v2/ledger before 1.5 allows remote code execution when parsing untrusted payloads.',
      }],
      references: [{ url: 'https://vendor.example/v2/CVE-2026-99001', tags: ['vendor-advisory'] }],
      metrics: [{ cvssV3_1: { vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }],
      affected: [{
        packageName: 'org.v2:ledger',
        collectionURL: 'https://repo.maven.apache.org/maven2',
        defaultStatus: 'unknown',
        versions: [{ version: '1.0', lessThan: '1.5', status: 'affected', versionType: 'maven' }],
      }],
    },
  },
})

const kevDoc = entries => ({
  catalogVersion: '2026.12.28-' + entries.length,
  dateReleased: nowIso,
  count: entries.length,
  vulnerabilities: entries.map(cveID => ({
    cveID,
    vendorProject: 'V2Org',
    product: 'Ledger',
    vulnerabilityName: 'V2 KEV ' + cveID,
    dateAdded: '2026-12-27',
    shortDescription: 'v2kev exploited vulnerability ' + cveID,
    requiredAction: 'Upgrade org.v2/ledger',
    dueDate: '2027-01-15',
    knownRansomwareCampaignUse: 'Unknown',
    notes: '',
  })),
})
files.put('v2-kev.json', kevDoc(['CVE-2026-99001']))

const createTrustedSource = async (name, kind, path) => {
  const id = (await root('sources', { name, kind, url: 'https://feeds/' + path, intervalMinutes: 1440 })).id
  const rev = (await root(`sources/${id}/trust-reviews`, { level: 'A', reason: 'V2 E2E 合成來源' })).id
  await security(`trust-reviews/${rev}`, { approve: true }, 200, 'PUT')
  await root.job((await root(`sources/${id}/sync`, null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
  await settled()
  return id
}

const v2CveSrc = await createTrustedSource('V2 CVE 來源', 'cve', 'v2-cve/deltaLog.json')
const v2KevSrc = await createTrustedSource('V2 KEV 來源', 'kev', 'v2-kev.json')

const configureAI = async values => {
  const { usage, test, ...aiNow } = await root('admin/ai')
  await root('admin/ai', { ...aiNow, dailyLimit: 5000, ...values }, 200, 'PUT')
}
await configureAI({ mode: 'openai', endpoint: 'https://ai/v1/', model: 'synthetic-1', credentialId: aiCredId })

// Wait for public AI surface extraction on CVE-2026-99001 BEFORE production deploy.
const surface99001 = await until(async () => {
  const s = await payOwner('vulnerabilities/CVE-2026-99001/surfaces')
  return s.state === 'done' && s
}, 'CVE-2026-99001 surfaces did not reach state=done')
assert.ok(surface99001.items.length >= 1 && surface99001.items[0].status === 'ready', JSON.stringify(surface99001))
assert.ok(surface99001.items[0].affectedModules.includes('JSONParser'))
assert.ok(surface99001.items[0].affectedSymbols.includes('JSONParser.parsePayload'))

// Turn public AI off once CVE-2026-99001 surface is persisted so older CVEs do not add noise to asked.jsonl.
await configureAI({ mode: 'off', endpoint: '', model: '', project: '', agent: '', credentialId: null })

let deployClock = Date.now() - 120000
const deployManual = async (api, serviceId, members) => api(`services/${serviceId}/deployments/manual`, {
  environment: 'production',
  complete: true,
  observedAt: new Date(deployClock += 1000).toISOString(),
  evidence: 'V2 正式環境部署快照',
  members,
}, 200, 'POST', { 'Idempotency-Key': random() })

await deployManual(payOwner, paySvc, [{ buildId: 'b-pay-1.4', count: 3 }])

const payAssess14 = await until(() => findAssessment(payOwner, paySvc, 'CVE-2026-99001', 'b-pay-1.4'), 'pay 1.4 assessment')
assert.equal(payAssess14.verdict, 'confirmed')
const payJobId = await until(() => latestJobForAssessment(payAssess14.id), 'pay 1.4 analysis job')
await waitJobStatus(payJobId, ['running'])

const dispatchReq = await until(() => {
  const hits = v2Asked().filter(r => r.path === '/reachability/analyze')
  return hits.find(r => JSON.parse(r.body).analysisJobId === payJobId)
}, 'webhook dispatch entry in asked.jsonl')
const dispatchBody = JSON.parse(dispatchReq.body)
assert.equal(dispatchBody.vulnerability.key, 'CVE-2026-99001')
assert.equal(dispatchBody.source.commitSha, payCommit14)
assert.ok(Array.isArray(dispatchBody.dependencyPaths) && dispatchBody.dependencyPaths.length >= 1)
assert.ok(dispatchBody.vulnerableSurface?.affectedSymbols?.includes('JSONParser.parsePayload'))
for (const secretItem of [modelSecret, callbackSecret, payToken.token, password, admin.password]) {
  assert.ok(!dispatchReq.body.includes(secretItem), 'secret leaked in dispatch payload')
}
console.log('V2-02 Stage-1 confirmed, PAI surface extracted, and stage-2 auto-dispatched OK')

// ---------------------------------------------------------------------------
// V2-03: Controlled Agent `used` Evidence Chain & Top Priority
// ---------------------------------------------------------------------------
await postCallback(payJobId, {
  verdict: 'used',
  confidence: 0.96,
  callSites: [{
    file: 'src/PayHandler.java',
    line: 42,
    column: 12,
    symbol: 'JSONParser.parsePayload',
    snippet: 'return JSONParser.parsePayload(body);',
    kind: 'direct_call',
  }],
  searchScope: 'src/**',
  sourceHash: 'src-hash-pay-14',
  externalTaskId: 'ext-' + payJobId,
})

const payAssessDetail = await payOwner('assessments/' + payAssess14.id)
assert.equal(payAssessDetail.codeUsage.verdict, 'used')
assert.equal(payAssessDetail.codeUsage.evidenceChain[0].callSites[0].file, 'src/PayHandler.java')
assert.equal(payAssessDetail.codeUsage.evidenceChain[0].callSites[0].line, 42)
assert.ok(payAssessDetail.codeUsage.evidenceChain[0].dependencyPath.some(s => s.name === 'org.v2/web-gateway'))
const payCuId = payAssessDetail.codeUsage.id

const payAlert = await until(
  async () => (await payOwner(`alerts?service=${paySvc}&q=CVE-2026-99001&kind=production`)).items[0],
  'pay production alert',
)
const payAlertDetail = await payOwner('alerts/' + payAlert.id)
assert.equal(payAlertDetail.codeUsageVerdict, 'used')
assert.equal(payAlertDetail.versions[0].codeUsage.evidenceChain[0].callSites[0].line, 42)

const impact99001 = await payOwner('vulnerabilities/CVE-2026-99001/impact')
const payImpact = impact99001.items.find(i => i.service.id === paySvc)
assert.ok(payImpact.hits[0].codeUsage.evidenceChain[0].callSites[0].file === 'src/PayHandler.java')

const payOverviewBefore = await payOwner('overview')
assert.equal(payOverviewBefore.alerts.items[0].id, payAlert.id)
console.log('V2-03 Controlled agent used evidence chain and Layer-2 top priority OK')

// ---------------------------------------------------------------------------
// V2-04: `not_used` Non-Silencing & Human Confirmation
// ---------------------------------------------------------------------------
const shipToken = await shipOwner(`services/${shipSvc}/ingest-tokens`, { name: 'husky-ship' })
sensitive.push(shipToken.token)
const shipCommit21 = '1111aaaa2222bbbb3333cccc4444dddd5555eeee'

const ingShip21 = await ingestWithToken(shipSvc, shipToken.token, {
  buildId: 'b-ship-2.1',
  version: '2.1',
  repoUrl: 'https://github.com/v2-org/ship-service',
  commitSha: shipCommit21,
  branch: 'main',
  sourceProvider: 'github',
  sbom: makeBom('v2-ship', '2.1', '1.4'),
})
await shipOwner.job(ingShip21.jobId)
await settled()

await deployManual(shipOwner, shipSvc, [{ buildId: 'b-ship-2.1', count: 2 }])
const shipAssess21 = await until(() => findAssessment(shipOwner, shipSvc, 'CVE-2026-99001', 'b-ship-2.1'), 'ship 2.1 assessment')
const shipJobId = await until(() => latestJobForAssessment(shipAssess21.id), 'ship 2.1 analysis job')
await waitJobStatus(shipJobId, ['running'])

await postCallback(shipJobId, {
  verdict: 'not_used',
  confidence: 0.88,
  searchScope: 'src/**',
  sourceHash: 'src-hash-ship-21',
  externalTaskId: 'ext-' + shipJobId,
})

const shipAlertBefore = await until(
  async () => (await shipOwner(`alerts?service=${shipSvc}&q=CVE-2026-99001`)).items[0],
  'ship alert',
)
assert.equal(shipAlertBefore.state, 'open')
assert.equal(shipAlertBefore.standing, 'affected')
assert.equal(shipAlertBefore.codeUsageVerdict, 'not_used')
const shipAlertDetailBefore = await shipOwner('alerts/' + shipAlertBefore.id)
assert.equal(shipAlertDetailBefore.versions[0].codeUsage.reviewedBy, null)

// Unreviewed AI not_used MUST NOT emit not_affected in OpenVEX or CycloneDX VEX.
const unreviewedOpenVex = await shipOwner(`services/${shipSvc}/vex?format=openvex`)
assert.equal(unreviewedOpenVex.statements[0].status, 'affected')
const unreviewedCdxVex = await shipOwner(`services/${shipSvc}/vex?format=cyclonedx`)
assert.equal(unreviewedCdxVex.vulnerabilities[0].analysis.state, 'exploitable')

// Confirm not_used (exclude) via Playwright Chrome so the UI label and workflow are both exercised.
{
  const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
  try {
    const ctx = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await shipOwner.browserState() })
    const page = await ctx.newPage()
    page.setDefaultTimeout(15000)
    await page.goto('/alerts/' + shipAlertBefore.id + '?tab=code')
    const usagePanel = page.locator('.usage-panel').first()
    await usagePanel.getByText('AI 研判，待人工確認').first().waitFor()
    await usagePanel.getByRole('button', { name: '確認未使用', exact: true }).click()
    await usagePanel.getByLabel('排除受影響版本（符合條件時以不受影響結案）').check()
    await usagePanel.getByLabel('確認依據（必填）').fill('已確認未使用 JSONParser')
    await usagePanel.getByRole('button', { name: '送出確認', exact: true }).click()
    await usagePanel.getByText('人工確認稽核紀錄', { exact: true }).waitFor()
    await usagePanel.getByText('已確認未使用 JSONParser', { exact: true }).waitFor()
  } finally {
    await browser.close()
  }
}

const shipAlertAfter = await shipOwner('alerts/' + shipAlertBefore.id)
assert.equal(shipAlertAfter.state, 'excluded')
assert.equal(shipAlertAfter.standing, 'cleared')
const auditAfterConfirm = await root('admin/audit?limit=100')
assert.ok(auditAfterConfirm.items.some(e => e.action === 'code_usage.confirm'))
console.log('V2-04 Unreviewed not_used non-silencing + VEX guard + human confirmation OK')

// ---------------------------------------------------------------------------
// V2-05: Missing Coordinates & Timeout -> `undetermined` + Corgi Retry
// ---------------------------------------------------------------------------
const upNoCoords = await payOwner(`services/${paySvc}/sboms`, undefined, 202, 'POST', { 'Idempotency-Key': random() }, {
  buildId: 'b-pay-nocoords',
  version: '1.4.0',
  file: {
    name: 'bom.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(makeBom('v2-pay', '1.4.0', '1.4'))),
  },
})
await payOwner.job(upNoCoords.jobId)
await settled()

const reachBeforeNoCoords = v2Asked().filter(r => r.path === '/reachability/analyze' || r.path.includes('code-checker')).length
await deployManual(payOwner, paySvc, [
  { buildId: 'b-pay-1.4', count: 3 },
  { buildId: 'b-pay-nocoords', count: 1 },
])

const noCoordsAssess = await until(() => findAssessment(payOwner, paySvc, 'CVE-2026-99001', 'b-pay-nocoords'), 'no-coords assessment')
const noCoordsDetail = await until(async () => {
  const d = await payOwner('assessments/' + noCoordsAssess.id)
  return d.codeUsage ? d : false
}, 'no-coords codeUsage')
assert.equal(noCoordsDetail.codeUsage.verdict, 'undetermined')
assert.equal(noCoordsDetail.codeUsage.failureReason, 'missing_coordinates')
assert.equal(v2Asked().filter(r => r.path === '/reachability/analyze' || r.path.includes('code-checker')).length, reachBeforeNoCoords)

// Timeout scenario -> deterministic backdating of analysis_job.timeout_at -> ReapTimeouts -> Corgi retry.
const ingTimeout = await ingestWithToken(paySvc, payToken.token, {
  buildId: 'b-pay-timeout',
  version: '1.4.2',
  repoUrl: payRepo,
  commitSha: 'bbbb2222cccc3333dddd4444eeee5555ffff6666',
  branch: 'main',
  sourceProvider: 'github',
  sbom: makeBom('v2-pay', '1.4.2', '1.4'),
})
await payOwner.job(ingTimeout.jobId)
await settled()

await deployManual(payOwner, paySvc, [
  { buildId: 'b-pay-1.4', count: 3 },
  { buildId: 'b-pay-nocoords', count: 1 },
  { buildId: 'b-pay-timeout', count: 1 },
])
const timeoutAssess = await until(() => findAssessment(payOwner, paySvc, 'CVE-2026-99001', 'b-pay-timeout'), 'timeout assessment')
const timeoutJobId = await until(() => latestJobForAssessment(timeoutAssess.id), 'timeout job')
await waitJobStatus(timeoutJobId, ['running'])

query(`UPDATE analysis_job SET timeout_at=now()-interval '1 second' WHERE id=${timeoutJobId}`)
const timedOutDetail = await until(async () => {
  const d = await payOwner('assessments/' + timeoutAssess.id)
  return d.codeUsage?.verdict === 'undetermined' && d.codeUsage?.failureReason === 'agent_timeout' ? d : false
}, 'ReapTimeouts did not transition b-pay-timeout to agent_timeout')
assert.equal(timedOutDetail.codeUsage.failureReason, 'agent_timeout')
assert.equal((await payOwner('alerts/' + payAlert.id)).state, 'open')

// Switch reachability to Corgi mode and exercise retry button in Chrome.
const reachBeforeCorgi = await root('admin/code-analysis')
await root('admin/code-analysis', {
  version: reachBeforeCorgi.version,
  mode: 'corgi',
  endpoint: 'https://ai/gw',
  project: 'security',
  agent: 'code-checker',
  credentialId: agentOutCredId,
  callbackCredentialId: agentCbCredId,
  timeoutSeconds: 900,
}, 200, 'PUT')

{
  const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
  try {
    const ctx = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, storageState: await payOwner.browserState() })
    const page = await ctx.newPage()
    page.setDefaultTimeout(15000)
    await page.goto('/assessments/' + timeoutAssess.id)
    const usagePanel = page.locator('.usage-panel')
    await usagePanel.getByText('受控分析代理分析逾時').waitFor()
    const retryBtn = usagePanel.getByRole('button', { name: '重試分析', exact: true })
    await retryBtn.waitFor()
    await retryBtn.click()
    await usagePanel.getByText('已排程受控分析代理作業。', { exact: true }).waitFor()
  } finally {
    await browser.close()
  }
}

const retryJobId = await until(() => {
  const id = latestJobForAssessment(timeoutAssess.id)
  return id > timeoutJobId ? id : 0
}, 'corgi retry job')
await waitJobStatus(retryJobId, ['running'])
const extTask = query(`SELECT external_task_id FROM analysis_job WHERE id=${retryJobId}`)
assert.ok(extTask.startsWith('corgi-reach-'), `unexpected corgi external_task_id: ${extTask}`)
assert.ok(v2Asked().some(r => r.method === 'GET' && r.path === '/gw/v1/projects/security/agents/code-checker'))
assert.ok(v2Asked().some(r => r.method === 'POST' && r.path === '/gw/v1/projects/prj_2/agents/code-checker/http/v1/message:send'))

// Resolve the retry job deterministically as undetermined (unsupported_language) so no running job remains.
await postCallback(retryJobId, {
  verdict: 'undetermined',
  failureReason: 'unsupported_language',
  externalTaskId: extTask,
})
console.log('V2-05 Missing coordinates, deterministic timeout reap, and Corgi retry OK')

// ---------------------------------------------------------------------------
// V2-06: Cross-Build Deduplication Cache
// ---------------------------------------------------------------------------
const reachCountBeforeCache = v2Asked().filter(
  r => r.path === '/reachability/analyze' || r.path.includes('code-checker'),
).length

const ingPay141 = await ingestWithToken(paySvc, payToken.token, {
  buildId: 'b-pay-1.4.1',
  version: '1.4.1',
  repoUrl: payRepo,
  commitSha: payCommit14,
  branch: 'main',
  sourceProvider: 'github',
  sbom: makeBom('v2-pay', '1.4.1', '1.4'),
})
await payOwner.job(ingPay141.jobId)
await settled()

await deployManual(payOwner, paySvc, [
  { buildId: 'b-pay-1.4', count: 3 },
  { buildId: 'b-pay-nocoords', count: 1 },
  { buildId: 'b-pay-timeout', count: 1 },
  { buildId: 'b-pay-1.4.1', count: 2 },
])

const payAssess141 = await until(() => findAssessment(payOwner, paySvc, 'CVE-2026-99001', 'b-pay-1.4.1'), 'pay 1.4.1 assessment')
const payDetail141 = await until(async () => {
  const d = await payOwner('assessments/' + payAssess141.id)
  return d.codeUsage ? d : false
}, 'pay 1.4.1 cached codeUsage')
assert.equal(payDetail141.codeUsage.verdict, 'used')
assert.equal(payDetail141.codeUsage.cachedFromId, payCuId)
assert.equal(payDetail141.codeUsage.evidenceChain[0].callSites[0].file, 'src/PayHandler.java')
assert.equal(
  v2Asked().filter(r => r.path === '/reachability/analyze' || r.path.includes('code-checker')).length,
  reachCountBeforeCache,
)
console.log('V2-06 Cross-build deduplication cache reused without new agent request OK')

// ---------------------------------------------------------------------------
// V2-07: CVSS 4-Tier + Unscored KEV + Immediate
// ---------------------------------------------------------------------------
const tierSvc = (await payOwner('services', { name: 'V2分級服務', projectId: payProj })).id
const tierPackages = [
  ['tier-low', 'CVE-2026-99002', 'CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:L/I:L/A:N'],
  ['tier-medium', 'CVE-2026-99003', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'],
  ['tier-high', 'CVE-2026-99004', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'],
  ['tier-crit', 'CVE-2026-99005', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
  ['tier-kev', 'CVE-2026-99006', null],
]
const tierComps = tierPackages.map(([pkg]) => ({
  type: 'library',
  'bom-ref': pkg,
  group: 'org.v2',
  name: pkg,
  version: '1.0',
  purl: `pkg:maven/org.v2/${pkg}@1.0`,
}))
const tierDeps = tierPackages.map(([pkg]) => ({ ref: pkg, dependsOn: [] }))
const upTier = await payOwner(`services/${tierSvc}/sboms`, undefined, 202, 'POST', { 'Idempotency-Key': random() }, {
  buildId: 'b-tier-1.0',
  version: '1.0',
  file: {
    name: 'bom.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(makeBom('v2-tier', '1.0', null, tierComps, tierDeps))),
  },
})
await payOwner.job(upTier.jobId)

files.osv('v2-osv', tierPackages.map(([pkg, cve, vector], idx) => ({
  ...advisory('V2-TIER-' + (idx + 2), {
    modified: new Date(Date.now() - (5 - idx) * 1000).toISOString(),
    aliases: [cve],
    summary: `v2tiercheck severity tier ${cve}`,
    affected: [{
      package: { ecosystem: 'Maven', name: 'org.v2:' + pkg },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }],
    }],
  }),
  severity: vector ? [{ type: 'CVSS_V3', score: vector }] : [],
})))
files.put('v2-kev.json', kevDoc(['CVE-2026-99001', 'CVE-2026-99006']))
await createTrustedSource('V2 OSV 分級來源', 'osv', 'v2-osv/')
await root.job((await root(`sources/${v2KevSrc}/sync`, null, 202, 'POST', { 'Idempotency-Key': random() })).jobId)
await settled()

const tierVulns = (await payOwner('vulnerabilities?limit=50&q=v2tiercheck')).items
assert.equal(tierVulns.length, 5)
const byCve = Object.fromEntries(tierVulns.map(v => [v.key, v]))
assert.equal(byCve['CVE-2026-99002'].score, 3.1)
assert.equal(byCve['CVE-2026-99003'].score, 5.3)
assert.equal(byCve['CVE-2026-99004'].score, 7.5)
assert.equal(byCve['CVE-2026-99005'].score, 9.8)
assert.equal(byCve['CVE-2026-99006'].score, null)
assert.equal(byCve['CVE-2026-99006'].kev, true)

const tierAssess = (await payOwner(`assessments?limit=50&service=${tierSvc}`)).items
assert.equal(tierAssess.length, 5)
assert.equal((await payOwner(`alerts?limit=50&service=${tierSvc}&severity=high`)).total, 1)
assert.equal((await payOwner(`alerts?limit=50&service=${tierSvc}&severity=critical`)).total, 1)
assert.equal((await payOwner(`alerts?limit=50&service=${tierSvc}&severity=unscored`)).total, 1)
assert.equal((await payOwner(`alerts?limit=50&service=${tierSvc}&severity=low`)).total, 0)
assert.equal((await payOwner(`alerts?limit=50&service=${tierSvc}&severity=medium`)).total, 0)

const payOverviewBands = (await payOwner('overview')).severityBands
assert.ok(payOverviewBands.critical >= 2 && payOverviewBands.high >= 1 && payOverviewBands.unscored >= 1 && payOverviewBands.immediate >= 3)
console.log('V2-07 CVSS 4-tier + unscored KEV + severityBands filtering OK')

// ---------------------------------------------------------------------------
// V2-10: `unlisted_version` (`unlisted is unknown`)
// ---------------------------------------------------------------------------
const ingPay20 = await ingestWithToken(paySvc, payToken.token, {
  buildId: 'b-pay-2.0',
  version: '2.0',
  repoUrl: payRepo,
  commitSha: 'cccc3333dddd4444eeee5555ffff666600001111',
  branch: 'main',
  sourceProvider: 'github',
  sbom: makeBom('v2-pay', '2.0', '2.0'),
})
await payOwner.job(ingPay20.jobId)
await settled()

await deployManual(payOwner, paySvc, [
  { buildId: 'b-pay-1.4', count: 3 },
  { buildId: 'b-pay-nocoords', count: 1 },
  { buildId: 'b-pay-timeout', count: 1 },
  { buildId: 'b-pay-1.4.1', count: 2 },
  { buildId: 'b-pay-2.0', count: 1 },
])

const allPayAlerts99001 = (await payOwner(`alerts?limit=50&service=${paySvc}&q=CVE-2026-99001`)).items
assert.ok(!allPayAlerts99001.some(a => a.versions.some(v => v.name === 'b-pay-2.0')))
const payAlerts99001 = (await payOwner(`alerts?limit=50&service=${paySvc}&kind=production&q=CVE-2026-99001`)).items
assert.equal(payAlerts99001.length, 1)
assert.ok(!payAlerts99001[0].versions.some(v => v.name === 'b-pay-2.0'))

const unlistedAssess = (await payOwner(`assessments?limit=50&service=${paySvc}&verdict=undetermined&reason=unlisted_version`)).items
assert.ok(unlistedAssess.some(a => a.build.name === 'b-pay-2.0' && a.vulnerability?.key === 'CVE-2026-99001'))

const impactAfter20 = await payOwner('vulnerabilities/CVE-2026-99001/impact')
const payImpactAfter20 = impactAfter20.items.find(i => i.service.id === paySvc)
const prod20 = payImpactAfter20.environments[0].versions.find(v => v.build === 'b-pay-2.0')
assert.equal(prod20.verdict, 'unknown')
assert.equal(prod20.reason, 'unlisted_version')
console.log('V2-10 unlisted_version opens no alert and surfaces unknown status OK')

// ---------------------------------------------------------------------------
// V2-08: Two-Stage Markdown/PDF Reports & OpenVEX/CycloneDX VEX Export
// ---------------------------------------------------------------------------
const vMdRes = await fetchRaw(payOwner, 'vulnerabilities/CVE-2026-99001/report?format=markdown')
assert.equal(vMdRes.status, 200)
assert.ok(vMdRes.headers['content-type']?.includes('text/markdown'))
const vMdText = await vMdRes.text()
assert.ok(vMdText.includes('CVE-2026-99001'))
assert.ok(vMdText.includes('區塊一') && vMdText.includes('區塊二'))
assert.ok(vMdText.includes('JSONParser.parsePayload') && vMdText.includes('src/PayHandler.java'))
assert.ok(vMdText.includes('版本範圍不明（未知）') || vMdText.includes('unlisted_version'))

const vPdfRes = await fetchRaw(payOwner, 'vulnerabilities/CVE-2026-99001/report?format=pdf')
assert.equal(vPdfRes.status, 200)
assert.ok(vPdfRes.headers['content-type']?.includes('application/pdf'))
assert.ok(vPdfRes.body.subarray(0, 5).toString() === '%PDF-' && vPdfRes.body.length > 500)

const aMdRes = await fetchRaw(payOwner, `alerts/${payAlert.id}/report?format=markdown`)
assert.equal(aMdRes.status, 200)
const aMdText = await aMdRes.text()
assert.ok(aMdText.includes('CVE-2026-99001') && aMdText.includes('src/PayHandler.java:42') && aMdText.includes('JSONParser.parsePayload'))

const aPdfRes = await fetchRaw(payOwner, `alerts/${payAlert.id}/report?format=pdf`)
assert.equal(aPdfRes.status, 200)
assert.ok(aPdfRes.body.subarray(0, 5).toString() === '%PDF-' && aPdfRes.body.length > 500)

// VEX for shipSvc (human-confirmed not_used -> exclude => not_affected)
const shipOpenVex = await shipOwner(`services/${shipSvc}/vex?format=openvex`)
assert.equal(shipOpenVex['@context'], 'https://openvex.dev/ns/v0.2.0')
const shipOvStmt = shipOpenVex.statements.find(s => s.vulnerability?.name === 'CVE-2026-99001')
assert.ok(shipOvStmt)
assert.equal(shipOvStmt.status, 'not_affected')
assert.equal(shipOvStmt.justification, 'vulnerable_code_not_present')
assert.ok(shipOvStmt.impact_statement.includes('v2-ship-owner') && shipOvStmt.impact_statement.includes('已確認未使用 JSONParser'))

const shipCdxVex = await shipOwner(`services/${shipSvc}/vex?format=cyclonedx`)
assert.equal(shipCdxVex.bomFormat, 'CycloneDX')
assert.equal(shipCdxVex.specVersion, '1.6')
assert.ok(shipCdxVex.serialNumber.startsWith('urn:uuid:'))
const shipCdxVuln = shipCdxVex.vulnerabilities.find(v => v.id === 'CVE-2026-99001')
assert.ok(shipCdxVuln)
assert.equal(shipCdxVuln.analysis.state, 'not_affected')
assert.equal(shipCdxVuln.analysis.justification, 'code_not_reachable')
assert.ok(shipCdxVuln.analysis.detail.includes('v2-ship-owner') && shipCdxVuln.analysis.detail.includes('已確認未使用 JSONParser'))

// VEX for paySvc (used, missing_coordinates, agent_timeout/unsupported_language, unlisted_version => NEVER not_affected)
const payOpenVex = await payOwner(`services/${paySvc}/vex?format=openvex`)
assert.ok(payOpenVex.statements.length >= 4)
assert.ok(payOpenVex.statements.every(s => s.status !== 'not_affected'))
assert.ok(payOpenVex.statements.some(s => s.status === 'affected'))
assert.ok(payOpenVex.statements.some(s => s.status === 'under_investigation'))

const payCdxVex = await payOwner(`services/${paySvc}/vex?format=cyclonedx`)
assert.ok(payCdxVex.vulnerabilities.length >= 4)
assert.ok(payCdxVex.vulnerabilities.every(v => v.analysis.state !== 'not_affected'))
assert.ok(payCdxVex.vulnerabilities.some(v => v.analysis.state === 'exploitable'))
assert.ok(payCdxVex.vulnerabilities.some(v => v.analysis.state === 'in_triage'))

const b20Id = Number(query(`SELECT id FROM build WHERE service_id=${paySvc} AND name='b-pay-2.0'`))
const bNoCoordsId = Number(query(`SELECT id FROM build WHERE service_id=${paySvc} AND name='b-pay-nocoords'`))
assert.equal((await payOwner(`services/${paySvc}/vex?format=openvex&buildId=${b20Id}`)).statements[0].status, 'under_investigation')
assert.equal((await payOwner(`services/${paySvc}/vex?format=cyclonedx&buildId=${b20Id}`)).vulnerabilities[0].analysis.state, 'in_triage')
assert.equal((await payOwner(`services/${paySvc}/vex?format=openvex&buildId=${bNoCoordsId}`)).statements[0].status, 'affected')
assert.equal((await payOwner(`services/${paySvc}/vex?format=cyclonedx&buildId=${bNoCoordsId}`)).vulnerabilities[0].analysis.state, 'exploitable')

const vexDump = JSON.stringify([shipOpenVex, shipCdxVex, payOpenVex, payCdxVex])
for (const forbidden of [
  modelSecret,
  callbackSecret,
  payToken.token,
  shipToken.token,
  'https://ai/reachability/analyze',
  'return JSONParser.parsePayload(body);',
]) {
  assert.ok(!vexDump.includes(forbidden), 'VEX leaked forbidden detail: ' + forbidden)
}
console.log('V2-08 Two-stage Markdown/PDF reports and OpenVEX/CycloneDX VEX safety rules OK')

// ---------------------------------------------------------------------------
// V2-09: 3-Layer Overview, Severity Tiers UI & Responsive Sidebar (5 viewports)
// ---------------------------------------------------------------------------
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const pageErrors = []
  const openPage = async (api, width, height) => {
    const context = await browser.newContext({
      baseURL: origin,
      ignoreHTTPSErrors: true,
      viewport: { width, height },
      reducedMotion: 'reduce',
      acceptDownloads: true,
      storageState: await api.browserState(),
    })
    const page = await context.newPage()
    page.on('pageerror', err => pageErrors.push(err.message))
    page.setDefaultTimeout(15000)
    return { context, page }
  }

  // Healthy overview bar converges to a single green status row when no anomalies exist.
  {
    const { context, page } = await openPage(shipOwner, 1440, 900)
    await page.goto('/')
    await page.getByText('系統健康', { exact: true }).waitFor()
    assert.equal(await page.locator('.health-banner').count(), 0)
    await context.close()
  }

  // Security overview Layer 2 check.
  {
    const { context, page } = await openPage(security, 1440, 900)
    await page.goto('/')
    await page.getByRole('heading', { name: '全公司嚴重與已遭利用告警' }).waitFor()
    await page.getByRole('heading', { name: '14 天內到期的接受風險' }).waitFor()
    await context.close()
  }

  // PayOwner browser checks across 5 viewports + two-stage detail + downloads + 5-tier badges.
  for (const [width, height] of [[1440, 900], [1280, 800], [1024, 768], [960, 700], [390, 844]]) {
    const { context, page } = await openPage(payOwner, width, height)
    await page.goto('/')
    await page.getByRole('heading', { name: '風險篩減漏斗' }).waitFor()
    await page.getByRole('heading', { name: '急迫性與嚴重度分數分布' }).waitFor()
    await page.getByRole('heading', { name: '待處理告警' }).waitFor()

    if (width >= 1120) {
      const leftBox = await page.locator('.priority-alerts').boundingBox()
      const rightBox = await page.locator('.layer-2-side').boundingBox()
      assert.ok(leftBox && rightBox && leftBox.y === rightBox.y && leftBox.width > rightBox.width)
    }

    const rail = page.locator('.rail')
    const primary = page.getByRole('button', { name: '主要導覽', exact: true })
    const collapse = page.getByRole('button', { name: '收合側欄', exact: true })
    const expand = page.getByRole('button', { name: '展開側欄', exact: true })
    const menu = page.getByRole('button', { name: '更多功能', exact: true })

    if (width >= 1280) {
      assert.equal(Math.round((await rail.boundingBox()).width), 248)
      await collapse.click()
      assert.equal(Math.round((await rail.boundingBox()).width), 68)
      await expand.click()
      assert.equal(Math.round((await rail.boundingBox()).width), 248)
      await page.evaluate(() => localStorage.removeItem('pointer.sidebar'))
      await menu.focus()
      await page.keyboard.press('Enter')
      await page.keyboard.press('Tab')
      assert.ok(await page.getByRole('link', { name: '登入安全', exact: true }).evaluate(el => el === document.activeElement))
      await page.keyboard.press('Escape')
      assert.ok(await menu.evaluate(el => el === document.activeElement))
    } else if (width > 960) {
      assert.equal(Math.round((await rail.boundingBox()).width), 68)
    } else {
      await primary.click()
      await page.locator('#sidebar-nav').waitFor({ state: 'visible' })
      await page.keyboard.press('Escape')
      await page.locator('#sidebar-nav').waitFor({ state: 'hidden' })
      assert.ok(await primary.evaluate(el => el === document.activeElement))
    }

    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `overflow on / at ${width}`)

    if (width === 1440 || width === 390) {
      // Layer 1 clickable funnel + severity band filtering.
      await page.locator('a[href="/alerts?state=active&severity=critical"]').click()
      await page.waitForURL(origin + '/alerts?state=active&severity=critical')
      await page.locator('article.record').first().waitFor()
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `overflow on alerts critical at ${width}`)

      await page.goto('/')
      await page.locator('a[href="/alerts?state=active&codeUsage=used,possibly_used"]').click()
      await page.waitForURL(origin + '/alerts?state=active&codeUsage=used,possibly_used')
      await page.getByRole('link', { name: 'CVE-2026-99001 · V2付款服務' }).first().waitFor()

      // Alert detail two-stage check + Markdown/PDF/VEX downloads.
      await page.goto('/alerts/' + payAlert.id)
      await page.getByRole('heading', { name: '版本與部署影響', level: 2 }).waitFor()
      await page.getByRole('tab', { name: '程式碼使用', exact: true }).click()
      await page.getByRole('heading', { name: '受影響功能面與程式碼使用分析', level: 2 }).waitFor()
      await page.getByText('src/PayHandler.java:42:12').first().waitFor()
      await page.getByText('JSONParser.parsePayload').first().waitFor()
      if (width === 1440) {
        await page.getByRole('button', { name: '匯出', exact: true }).click()
        const [mdDl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: '匯出 Markdown', exact: true }).click()])
        assert.equal(mdDl.suggestedFilename(), `pointer-alert-${payAlert.id}-CVE-2026-99001-report.md`)
        const [pdfDl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: '匯出 PDF', exact: true }).click()])
        assert.equal(pdfDl.suggestedFilename(), `pointer-alert-${payAlert.id}-CVE-2026-99001-report.pdf`)
        const [ovDl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: '匯出 OpenVEX JSON', exact: true }).click()])
        assert.equal(ovDl.suggestedFilename(), `pointer-service-${paySvc}-openvex.json`)
        const [cdxDl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: '匯出 CycloneDX VEX', exact: true }).click()])
        assert.equal(cdxDl.suggestedFilename(), `pointer-service-${paySvc}-cyclonedx-vex.json`)
      }
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `overflow on alert detail at ${width}`)

      // Vulnerability detail two-stage + unlisted_version check.
      await page.goto('/vulnerabilities/CVE-2026-99001')
      await page.getByRole('tab', { name: '公司影響', exact: true }).click()
      await page.getByRole('heading', { name: '版本與部署影響', level: 2 }).waitFor()
      await page.getByRole('tabpanel').getByText('版本範圍不明（未知）').first().waitFor()
      await page.getByRole('tab', { name: '程式碼使用', exact: true }).click()
      await page.getByRole('heading', { name: '受影響功能面與程式碼使用分析', level: 2 }).waitFor()
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `overflow on vuln detail at ${width}`)

      // 5 severity tier badges on /vulnerabilities and /assessments.
      for (const path of ['/vulnerabilities?q=v2tiercheck', `/assessments?service=${tierSvc}`]) {
        await page.goto(path)
        for (const badge of ['CVSS 3.1 · 輕', 'CVSS 5.3 · 中', 'CVSS 7.5 · 重', 'CVSS 9.8 · 嚴重', 'CVSS 未評分', '立即處理']) {
          await page.locator('article.record').getByText(badge, { exact: true }).first().waitFor()
        }
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `overflow on ${path} at ${width}`)
      }
    }

    await context.close()
  }

  assert.deepEqual(pageErrors, [])
} finally {
  await browser.close()
}

// Keep payDev active as a smoke check on non-owner member visibility.
assert.equal((await payDev(`services/${paySvc}`)).id, paySvc)
assert.equal((await payDev(`services/${shipSvc}`, null, 404)).code, 'not_found')

console.log('V2-09 3-layer overview, responsive sidebar across 5 viewports, and browser checks OK')
