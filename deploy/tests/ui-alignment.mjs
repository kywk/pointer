// Standalone UI regression against apps/web/dist. No server or real accounts.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { lowContrast } from './contrast.mjs'
import { checkSidebarToggle } from './sidebar-toggle.mjs'
import { chromium } from 'playwright-core'

const dist = fileURLToPath(new URL('../../apps/web/dist/', import.meta.url))
const origin = 'https://pointer.invalid'
const at = '2026-12-25T02:15:00Z'
const list = (items = []) => ({ items, total: items.length, nextCursor: null })

const codeUsageVerdicts = ['used', 'possibly_used', 'not_used']
const severities = ['critical', 'high', 'medium']
const alerts = ['範例訂單服務', '範例報表服務', '範例庫存服務'].map((name, i) => ({
  id: i + 1,
  state: ['open', 'working', 'acknowledged'][i],
  kind: i === 1 ? 'production' : 'build',
  standing: 'affected',
  service: { id: i + 1, name },
  vulnerability: { id: i + 1, key: 'CVE-2099-1000' + i },
  urgency: i === 2 ? 'daily' : 'immediate',
  score: 9.8 - i * 1.5,
  kev: i === 0,
  openedAt: at,
  closedAt: null,
  acceptedUntil: null,
  codeUsageVerdict: codeUsageVerdicts[i],
  severity: severities[i],
  environment: i === 1 ? { id: 2, name: 'production', state: 'confirmed', completeAt: at } : null,
  assignee: i ? { id: i, name: i === 1 ? '測試人員' : '範例維運' } : null,
  pending: false,
  versions: [{ id: 1, name: 'demo-12', version: '1.2.0', state: 'affected' }],
}))

const alertLines = alerts.map(a => ({
  id: a.id,
  state: a.state,
  urgency: a.urgency,
  score: a.score,
  kev: a.kev,
  openedAt: a.openedAt,
  closedAt: a.closedAt,
  acceptedUntil: a.acceptedUntil,
  codeUsageVerdict: a.codeUsageVerdict,
  severity: a.severity,
  vulnerability: a.vulnerability,
  service: a.service,
  environment: a.environment,
  assignee: a.assignee,
}))

const sampleSource = {
  repoUrl: 'https://git.example.invalid/org/demo-orders',
  commitSha: '0123456789abcdef0123456789abcdef01234567',
  branch: 'main',
  sourceProvider: 'gitlab',
}

const sampleSurface = {
  id: 11,
  packageKey: 'maven:org.example/demo-core',
  revision: 1,
  status: 'ready',
  summary: '反序列化函式未驗證輸入類別導致遠端程式執行。',
  affectedModules: ['org.example.codec'],
  affectedSymbols: ['Decoder.decodePayload'],
  requiredConditions: '啟用 JSON 多型反序列化',
  citations: [
    {
      documentId: 5,
      revisionId: 8,
      number: 1,
      title: 'Vendor Advisory',
      url: 'https://advisory.example.invalid/CVE-2099-10000',
      source: 'NVD',
      trust: 'A',
    },
  ],
  provider: 'openai',
  generator: 'gpt-5',
  confidence: 0.91,
  generatedAt: at,
}

const baseCodeUsage = {
  id: 301,
  assessmentId: 101,
  verdict: 'used',
  confidence: 0.94,
  surfaceRevision: 1,
  surface: sampleSurface,
  source: sampleSource,
  evidenceChain: [
    {
      dependencyPath: [
        { id: 1, name: 'demo-api', version: '2.1.0' },
        { id: 2, name: 'org.example/demo-core', version: '1.2.0' },
      ],
      callSites: [
        {
          file: 'src/handler/OrderCodec.java',
          line: 88,
          column: 15,
          symbol: 'Decoder.decodePayload',
          snippet: 'return Decoder.decodePayload(body);',
          kind: 'direct_call',
        },
      ],
    },
  ],
  searchScope: 'src/handler/**',
  failureReason: '',
  sourceHash: 'hash-1',
  cachedFromId: null,
  triggerKind: 'auto',
  triggeredBy: null,
  reviewedBy: null,
  reviewedAt: null,
  reviewConclusion: null,
  reviewAction: null,
  reviewNote: null,
  createdAt: at,
  updatedAt: at,
}

const vulnItems = alerts.map(a => ({
  id: a.vulnerability.id,
  key: a.vulnerability.key,
  title: `${a.vulnerability.key} 示範漏洞`,
  score: a.score,
  kev: a.kev,
  confirmed: true,
  withdrawn: false,
  products: ['Demo Library'],
  publishedAt: at,
  updatedAt: at,
  notedAt: at,
  articles: 2,
}))

const overview = {
  role: 'team',
  health: {
    status: 'healthy',
    agentMode: 'webhook',
    agentUndetermined: 0,
    agentFailed: 0,
    issues: [],
  },
  funnel: {
    publicMajor: 5,
    versionConfirmed: 3,
    used: 1,
    possiblyUsed: 1,
    codeUsed: 2,
    notUsed: 1,
    pendingAnalysis: 0,
  },
  severityBands: {
    total: 3,
    immediate: 2,
    critical: 1,
    high: 1,
    medium: 1,
    low: 0,
    unscored: 0,
  },
  alerts: { immediate: 2, other: 1, waiting: 1, assigned: 1, items: alertLines },
  progress: {
    states: { open: 1, working: 1, acknowledged: 1 },
    items: [{ ...alertLines[1], affected: ['1.2.0'], exited: [] }],
  },
  upgrades: {
    total: 1,
    items: [
      {
        name: 'org.example/demo-core',
        version: '1.2.0',
        package: 'maven:org.example/demo-core',
        services: [{ id: 1, name: '範例訂單服務' }],
        vulnerabilities: 1,
        unfixed: 0,
        score: 9.8,
        kev: true,
        target: '1.5.0',
      },
    ],
  },
  inventory: { services: 3, comparison: 'done', missing: 0, incomplete: 0, assessed: true, items: [] },
  news: { kind: 'related', articles: [], vulnerabilities: vulnItems },
  sources: { enabled: 3, overdue: [], failing: 0, latest: at, offline: 0, imported: at, collected: at },
  unconfirmed: list(),
  teams: null,
  expiring: null,
}

async function exercise(browser, width, height) {
  const context = await browser.newContext({ viewport: { width, height }, reducedMotion: 'reduce', acceptDownloads: true })
  const page = await context.newPage()
  page.setDefaultTimeout(5000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))

  let signedIn = false
  let roles = ['system_admin']
  let acknowledged = false
  let failSearch = true
  let failTrend = false
  let currentCodeUsage = structuredClone(baseCodeUsage)
  let codeAnalysisSettings = {
    version: 1,
    mode: 'off',
    endpoint: '',
    project: '',
    agent: '',
    credentialId: null,
    callbackCredentialId: null,
    timeoutSeconds: 900,
  }
  const credentials = [
    { id: 10, name: 'agent-callback', kind: 'agent', environment: null, serviceId: null, version: 1, revokedAt: null, lastUsedAt: null },
  ]
  const exportedFormats = []
  // Chinese that the answers contain. It stays as it is in English.
  const served = new Set()

  await page.route('**/*', async route => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/v1/')) {
      const path = request.isNavigationRequest() ? 'index.html' : url.pathname.slice(1)
      return route.fulfill({ path: dist + path })
    }
    const key = url.pathname.slice(8)
    const reply = (json, status = 200) => {
      JSON.stringify(json, (_, value) => {
        if (typeof value === 'string' && /\p{Script=Han}/u.test(value)) served.add(value)
        return value
      })
      return route.fulfill({ json, status })
    }
    switch (key) {
      case 'status': return reply({ version: 'dev', status: 'ready' })
      case 'sessions/options': return reply({ oidc: true, csrf: 'fixture' })
      case 'sessions': return request.postDataJSON().name === 'demo'
        ? reply({ mfaRequired: true }) : reply({ message: '帳號或密碼錯誤。' }, 401)
      case 'sessions/mfa': signedIn = true; return reply({ mfaRequired: false })
      case 'sessions/current': signedIn = false; return reply({})
      case 'me': return signedIn ? reply({ id: 1, name: '測試人員', roles, memberships: [] }) : reply({}, 401)
      case 'overview': return reply(roles.includes('security_admin') ? {
        ...overview,
        role: 'security',
        health: {
          status: 'warning',
          agentMode: 'webhook',
          agentUndetermined: 1,
          agentFailed: 0,
          issues: [
            { kind: 'comparison', severity: 'warning', code: 'comparison_missing', message: '尚未匯入軟體清冊。', target: '/services' },
            { kind: 'agent', severity: 'warning', code: 'agent_undetermined', params: { count: 1 }, message: '有 1 筆無法判定。', target: '/assessments?codeUsage=undetermined' },
          ],
        },
        alerts: { immediate: 0, other: 0, waiting: 0, assigned: 0, items: [] },
        news: { ...overview.news, kind: 'major', vulnerabilities: vulnItems.slice(0, 1) },
        inventory: { ...overview.inventory, comparison: 'missing', missing: 3, assessed: false },
        sources: {
          ...overview.sources,
          overdue: [{ id: 9, name: 'NVD 情資來源', lastSuccess: at, failures: 1 }],
        },
        teams: [{ team: { id: 1, name: '範例團隊' }, unfinished: 1, immediate: 1, waiting: 1, accepted: 0, before: 0, oldest: at }],
        expiring: { total: 0, items: [] },
        upgrades: null,
        progress: null,
      } : overview)
      case 'notifications/status': return reply({ unread: 120, popups: 0 })
      case 'articles': case 'documents': case 'components': case 'deliveries':
      case 'assessments': case 'sources': case 'digests': case 'alerts/1/activities':
      case 'alerts/2/activities': case 'alerts/2/remediations':
        return reply(list())
      case 'services':
        return reply(list([{ id: 1, name: '範例訂單服務' }]))
      case 'services/1':
        return reply({
          id: 1,
          name: '範例訂單服務',
          projectId: 1,
          ownerId: 1,
          version: 1,
          canManage: true,
          canDeploy: true,
          canWork: true,
          project: { id: 1, name: '核心商務' },
          team: { id: 1, name: '範例團隊' },
          alerts: { immediate: 1, other: 1 },
          assessed: true,
          comparison: 'done',
          running: ['production'],
        })
      case 'services/1/environments':
        return reply(list([{ id: 1, name: 'production', production: true, source: 'inherited', version: 1 }]))
      case 'services/1/deployments':
        return reply({
          items: [
            {
              id: 1,
              name: 'production',
              production: true,
              state: 'confirmed',
              completeAt: at,
              updatedAt: at,
              conflicts: [],
              versions: [
                {
                  buildId: 'demo-12',
                  imageDigest: 'sha256:demo12',
                  count: 2,
                  status: 'running',
                  observedAt: at,
                  reportId: 1,
                  version: '1.2.0',
                  historical: false,
                  gap: null,
                  sbomId: 1,
                  risks: { immediate: 1, daily: 0, watch: 0, suspected: 0 },
                },
              ],
            },
          ],
        })
      case 'services/1/sboms':
        return reply(list([
          {
            id: 1,
            number: 1,
            specVersion: '1.6',
            digest: 'sha256:sbom1',
            state: 'ready',
            errorCode: null,
            effective: true,
            components: 12,
            coverage: [{ category: 'direct', state: 'listed', count: 12, gaps: [] }],
            unlistedUnknown: 0,
            createdAt: at,
            createdBy: 1,
            ingestTokenId: null,
            jobId: null,
            service: { id: 1, name: '範例訂單服務' },
            build: {
              id: 1,
              name: 'demo-12',
              version: '1.2.0',
              imageDigest: 'sha256:demo12',
              historical: false,
              rowVersion: 1,
              retiredAt: null,
              retiredBy: null,
              retirementEvidence: null,
              repoUrl: sampleSource.repoUrl,
              commitSha: sampleSource.commitSha,
              branch: sampleSource.branch,
              sourceProvider: sampleSource.sourceProvider,
              ingestSource: 'husky',
            },
          },
        ]))
      case 'services/1/ingest-tokens':
        return reply(list())
      case 'services/1/trend':
        if (failTrend) {
          failTrend = false
          return reply({ message: '暫時無法取得趨勢。' }, 503)
        }
        return reply({
          builds: [{ id: 1, sbomId: 1, name: 'demo', version: '1.0', importedAt: at, historical: false,
            running: [], critical: 1, high: 0, medium: 0, low: 0, unscored: 0, suspected: 0, kev: 0 }],
          weeks: Array.from({ length: 8 }, (_, i) => ({
            from: new Date(Date.UTC(2026, 9, 12 + i * 7)).toISOString(),
            to: new Date(Date.UTC(2026, 9, 19 + i * 7)).toISOString(),
            opened: 1, closed: 0, unfinished: i + 1,
          })),
        })
      case 'services/1/vex': {
        const format = url.searchParams.get('format') ?? 'openvex'
        exportedFormats.push(`${key}:${format}`)
        if (format === 'cyclonedx') {
          return route.fulfill({
            status: 200,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'content-disposition': 'attachment; filename="pointer-service-1-cyclonedx-vex.json"',
            },
            body: JSON.stringify({
              bomFormat: 'CycloneDX',
              specVersion: '1.6',
              serialNumber: 'urn:uuid:11111111-1111-4111-8111-111111111111',
              version: 1,
              vulnerabilities: [],
            }),
          })
        }
        return route.fulfill({
          status: 200,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'content-disposition': 'attachment; filename="pointer-service-1-openvex.json"',
          },
          body: JSON.stringify({
            '@context': 'https://openvex.dev/ns/v0.2.0',
            '@id': `${origin}/api/v1/services/1/vex?format=openvex`,
            author: 'Pointer',
            role: 'Document Creator',
            timestamp: at,
            version: 1,
            statements: [],
          }),
        })
      }
      case 'vulnerabilities':
        return reply(list(url.searchParams.get('major') === 'true' ? vulnItems.slice(0, 1) : []))
      case 'vulnerabilities/CVE-2099-10000':
        return reply({
          ...vulnItems[0],
          aliases: ['GHSA-demo-0001'],
          description: { text: '示範漏洞說明', documentId: 5, source: 'NVD' },
          exploitation: null,
          affected: [
            {
              package: 'maven:org.example/demo-core',
              release: '',
              otherwise: 'unknown',
              conditional: false,
              spans: [{ before: '1.5.0', status: 'affected' }],
              documentId: 5,
              source: 'NVD',
              trust: 'A',
              fixed: ['1.5.0'],
            },
          ],
          documents: [],
          news: [],
          history: [],
        })
      case 'vulnerabilities/CVE-2099-10000/digest':
        return reply({ state: 'none', outdated: false, digest: null, fixes: [] })
      case 'vulnerabilities/CVE-2099-10000/surfaces':
        return reply({ state: 'done', outdated: false, items: [sampleSurface] })
      case 'vulnerabilities/CVE-2099-10001/surfaces':
        return reply({ state: 'done', outdated: false, items: [] })
      case 'vulnerabilities/CVE-2099-10000/impact':
        return reply({
          items: [
            {
              service: { id: 1, name: '範例訂單服務' },
              project: { id: 1, name: '核心商務' },
              team: { id: 1, name: '範例團隊' },
              canWork: true,
              alerts: [alertLines[0]],
              environments: [
                {
                  id: 1,
                  name: 'production',
                  production: true,
                  state: 'confirmed',
                  completeAt: at,
                  versions: [
                    { build: 'demo-12', version: '1.2.0', count: 2, status: 'running', verdict: 'confirmed', reason: null },
                    { build: 'demo-13', version: '1.3.0', count: 1, status: 'running', verdict: 'unknown', reason: 'unlisted_version' },
                  ],
                },
              ],
              hits: [
                {
                  assessmentId: 101,
                  verdict: 'confirmed',
                  reason: 'version_in_range',
                  urgency: 'immediate',
                  exempt: false,
                  build: { id: 1, name: 'demo-12', version: '1.2.0' },
                  sbomId: 1,
                  running: [{ environment: 'production', production: true, count: 2, status: 'running' }],
                  source: sampleSource,
                  codeUsage: currentCodeUsage,
                  component: { id: 2, softwareId: 2, name: 'org.example/demo-core', version: '1.2.0', category: 'direct' },
                  path: [{ id: 1, name: 'demo-api', version: '2.1.0' }],
                  parents: 1,
                },
              ],
              total: 1,
            },
          ],
          nextCursor: null,
          total: 1,
        })
      case 'vulnerabilities/CVE-2099-10000/report':
      case 'alerts/1/report': {
        const format = url.searchParams.get('format') ?? 'json'
        exportedFormats.push(`${key}:${format}`)
        if (format === 'markdown') {
          return route.fulfill({
            status: 200,
            headers: {
              'content-type': 'text/markdown; charset=utf-8',
              'content-disposition': `attachment; filename="pointer-${key.startsWith('alerts') ? 'alert-1-CVE-2099-10000-report' : 'CVE-2099-10000-impact-report'}.md"`,
            },
            body: '# 影響評估報告\n',
          })
        }
        if (format === 'pdf') {
          return route.fulfill({
            status: 200,
            headers: {
              'content-type': 'application/pdf',
              'content-disposition': `attachment; filename="pointer-${key.startsWith('alerts') ? 'alert-1-CVE-2099-10000-report' : 'CVE-2099-10000-impact-report'}.pdf"`,
            },
            body: Buffer.from('%PDF-1.4\n%%EOF\n'),
          })
        }
        return reply({})
      }
      case 'alerts': {
        if (url.searchParams.get('q') && failSearch) {
          failSearch = false
          return reply({ message: '查詢暫時失敗。' }, 503)
        }
        let filtered = alerts
        if (url.searchParams.get('q')) filtered = filtered.slice(0, 1)
        const sev = url.searchParams.get('severity')
        if (sev) filtered = filtered.filter(a => a.severity === sev)
        const cu = url.searchParams.get('codeUsage')
        if (cu) {
          const tokens = cu.split(',')
          filtered = filtered.filter(a => tokens.includes(a.codeUsageVerdict ?? 'unanalyzed'))
        }
        return reply(list(filtered))
      }
      case 'alerts/2':
        return reply({
          ...alerts[1], canWork: false, actions: [], version: 1, waitingSince: null,
          predecessor: null, successor: null, requests: [], conflicts: [],
          blockers: [{ code: 'still_affected', builds: ['demo-12'] }],
          versions: [{ ...alerts[1].versions[0], changedAt: at, count: 2, status: 'running',
            sbomId: null, source: null, assessment: null, codeUsage: null }],
        })
      case 'alerts/1':
        return reply({
          ...alerts[0],
          canWork: true,
          actions: acknowledged ? ['start'] : ['acknowledge'],
          state: acknowledged ? 'acknowledged' : 'open',
          version: 1,
          waitingSince: at,
          predecessor: null,
          successor: null,
          requests: [],
          blockers: [{ code: 'still_affected', builds: ['demo-12'] }],
          conflicts: [],
          versions: [
            {
              id: 1,
              name: 'demo-12',
              version: '1.2.0',
              state: 'affected',
              changedAt: at,
              sbomId: 1,
              count: 2,
              status: 'running',
              source: sampleSource,
              assessment: {
                id: 101,
                verdict: 'confirmed',
                reason: 'version_in_range',
                component: 'org.example/demo-core 1.2.0',
              },
              codeUsage: currentCodeUsage,
            },
          ],
        })
      case 'alerts/1/actions':
        acknowledged = request.postDataJSON().action === 'acknowledge'
        return reply({})
      case 'assessments/101/code-usage/analyze':
        currentCodeUsage = { ...currentCodeUsage, triggerKind: 'manual', triggeredBy: { id: 1, name: '測試人員' } }
        return reply({ analysisJobId: null, codeUsage: currentCodeUsage })
      case 'assessments/101/code-usage/confirm': {
        const body = request.postDataJSON()
        currentCodeUsage = {
          ...currentCodeUsage,
          verdict: body.conclusion,
          reviewedBy: { id: 1, name: '測試人員' },
          reviewedAt: at,
          reviewConclusion: body.conclusion,
          reviewAction: body.action ?? null,
          reviewNote: body.note,
        }
        return reply(currentCodeUsage)
      }
      case 'admin/retention':
        return reply({
          version: 1, sources: [], inventories: 90, articles: 30,
          digests: 90, alerts: 365, audit: 365, notifications: 90, runs: 30, nextRun: at,
        })
      case 'admin/code-analysis':
        if (request.method() === 'PUT') {
          const next = request.postDataJSON()
          codeAnalysisSettings = { ...codeAnalysisSettings, ...next, version: codeAnalysisSettings.version + 1 }
          return reply({ id: 1 })
        }
        return reply(codeAnalysisSettings)
      case 'admin/credentials':
        return reply(list(credentials))
      default:
        errors.push(key)
        return reply({}, 404)
    }
  })

  const button = name => page.getByRole('button', { name, exact: true })
  const link = name => page.getByRole('link', { name, exact: true })
  const tab = name => page.getByRole('tab', { name, exact: true })
  const exports = button('匯出')
  const menu = button('更多功能')
  const primary = button('主要導覽')
  const collapse = button('收合側欄')
  const expand = button('展開側欄')
  const rail = page.locator('.rail')
  const sidebarNav = page.locator('#sidebar-nav')
  const mobile = width <= 960

  async function checkToggle(expanded) {
    const toggle = expanded ? collapse : expand
    const bar = await page.locator('.topbar').boundingBox()
    const box = await toggle.boundingBox()
    assert.equal(bar.height, 64)
    assert.deepEqual(box, { x: (expanded ? 248 : 68) + 20, y: bar.y + 14, width: 36, height: 36 })
    await checkSidebarToggle(page, expanded)
    assert.deepEqual(await toggle.evaluate(el => {
      const css = getComputedStyle(el)
      return [el === el.parentElement.firstElementChild, css.border, css.borderRadius, css.backgroundColor]
    }), [true, '1px solid rgb(223, 229, 236)', '8px', 'rgb(255, 255, 255)'])
    assert.deepEqual(await page.locator('.brand img').evaluate(el => {
      const css = getComputedStyle(el)
      return [css.borderWidth, css.boxShadow, css.backgroundColor]
    }), ['0px', 'none', 'rgba(0, 0, 0, 0)'])
  }

  async function check(scene) {
    if (scene === 'menu') {
      const panel = await page.locator('#personal').boundingBox()
      const trigger = await menu.boundingBox()
      assert.ok(panel.y >= 0 && panel.y + panel.height <= height && panel.x + panel.width <= width)
      if ((await rail.boundingBox()).width === 68) {
        assert.equal(panel.x, 76)
        assert.equal(panel.width, 240)
      } else {
        assert.deepEqual([panel.x, panel.width], [14, 220])
        assert.deepEqual([panel.x, panel.width], [trigger.x, trigger.width])
        assert.ok(panel.y + panel.height <= trigger.y)
      }
    }
    await page.evaluate(() => document.fonts.ready)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), scene + width)
    assert.deepEqual(errors, [])
    assert.ok(await page.locator('main .primary:visible').count() <= 1, scene + width + ' has one main action')
    if (process.env.SCREENS) await page.screenshot({ path: process.env.SCREENS + '/pointer-' + scene + '-' + width + '.png' })
  }

  await page.goto(origin)
  await link('使用企業帳號登入').waitFor()
  await page.locator('.poster img').evaluate(img => img.decode())
  const name = page.getByLabel('帳號', { exact: true })
  assert.equal(await name.evaluate(el => el.offsetHeight), 48)
  await check('login')

  // Theme and language share one menu. It stays open, applies at once and keeps what was typed.
  const ground = () => page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor)
  const [light, dark] = ['rgb(245, 247, 250)', 'rgb(17, 22, 27)']
  assert.equal(await ground(), light)
  await page.emulateMedia({ colorScheme: 'dark' })
  assert.equal(await ground(), dark, 'follows the system')
  await name.fill('尚未送出')
  await button('顯示設定').click()
  await button('淺色').click()
  assert.equal(await ground(), light)
  await page.emulateMedia({ colorScheme: 'light' })
  await button('深色').click()
  assert.equal(await button('深色').getAttribute('aria-pressed'), 'true')
  assert.equal(await ground(), dark)
  // English is fetched on first use. Without it the language stays and a second try works.
  const english = /\/assets\/locale-en-[^/]+\.js$/
  await page.route(english, route => route.abort())
  await button('English').click()
  await page.getByText('語言載入失敗。請再選一次，或重新整理頁面。').waitFor()
  assert.equal(await page.evaluate(() => document.documentElement.lang + localStorage.getItem('dogstack.locale')), 'zh-TWnull')
  assert.equal(await button('繁體中文').getAttribute('aria-pressed'), 'true')
  await check('locale-failed')
  await page.unroute(english)
  await button('English').click()
  await button('Dark').waitFor()
  assert.equal(await page.evaluate(() => document.documentElement.lang), 'en')
  assert.equal(await page.getByLabel('Username', { exact: true }).inputValue(), '尚未送出')
  await button('繁體中文').click()
  assert.equal(await name.inputValue(), '尚未送出')
  assert.deepEqual(await page.evaluate(lowContrast), [])
  await check('login-dark')
  await page.keyboard.press('Escape')
  await button('深色').waitFor({ state: 'hidden' })
  await page.reload()
  await link('使用企業帳號登入').waitFor()
  assert.equal(await ground(), dark, 'keeps the choice')
  await page.emulateMedia({ media: 'print' })
  assert.equal(await ground(), light, 'prints on white')
  await page.emulateMedia({ media: null })
  await button('顯示設定').click()
  await button('系統').click()
  assert.equal(await ground(), light)
  await page.keyboard.press('Escape')
  for (const user of ['invalid', 'demo']) {
    await name.fill(user)
    await page.getByLabel('密碼').fill('fixture')
    await button('登入').click()
    if (user === 'invalid') {
      await page.getByRole('alert').waitFor()
      await check('error')
    }
  }
  const verification = page.getByLabel('驗證器的六位數代碼')
  assert.ok(await verification.evaluate(el => el === document.activeElement))
  await verification.fill('123456')
  await button('驗證').click()
  await page.getByText('待處理告警', { exact: true }).waitFor()
  await page.getByText('系統健康', { exact: true }).waitFor()
  await page.locator('.count').waitFor({ state: 'attached' })
  assert.ok((await page.locator('.count').innerText()).includes('99+'))
  assert.equal(await page.locator('.ring strong').innerText(), '3')
  if (width >= 1120) {
    const leftBox = await page.locator('.priority-alerts').boundingBox()
    const rightBox = await page.locator('.layer-2-side').boundingBox()
    assert.ok(leftBox && rightBox && leftBox.y === rightBox.y && leftBox.width > rightBox.width)
  }
  await check('home')

  // The same menu after sign-in, then the main pages in the dark.
  const pick = async theme => {
    if (mobile) await primary.click()
    await menu.click()
    await button(theme).click()
    await link('登入安全').waitFor()
    if (theme === '深色') await check('prefs-dark')
    await page.keyboard.press('Escape')
    if (mobile) await page.keyboard.press('Escape')
  }
  await pick('深色')
  for (const [path, ready] of [['/', '待處理告警'], ['/alerts', '共 3 筆告警'], ['/alerts/1', '以修復結案的條件'], ['/alerts/1?tab=code', '建置程式碼使用分析'], ['/services/1', '風險趨勢']]) {
    await page.goto(origin + path)
    await page.getByText(ready, { exact: true }).first().waitFor()
    assert.equal(await ground(), dark)
    assert.deepEqual(await page.evaluate(lowContrast), [], path + ' in the dark')
    await check('dark' + path.replace(/\W/g, '-'))
  }
  await page.goto(origin)
  await page.getByText('系統健康', { exact: true }).waitFor()
  await pick('系統')
  assert.equal(await ground(), light)

  // English on every page: the choice survives a new address, nothing widens the
  // page, and the only Chinese left came from the fixtures.
  if (mobile) await primary.click()
  await menu.click()
  await button('English').click()
  await link('Sign-in security').waitFor()
  assert.equal(await page.evaluate(() => localStorage.getItem('dogstack.locale')), 'en')
  for (const [path, ready] of [
    ['/', 'Open alerts'], ['/alerts', '3 alerts'], ['/alerts/1', 'Requirements to close as fixed'], ['/alerts/1?tab=code', 'Code usage analysis by build'],
    ['/alerts/1?tab=work', 'Activity history'], ['/services/1', 'Risk trend'], ['/retention', 'Retention periods in days'], ['/integrations', 'Add credential'],
    ['/code-analysis', 'Save settings'], ['/security', 'After the change, you must sign in again on all devices.'],
  ]) {
    await page.goto(origin + path)
    await page.getByText(ready, { exact: true }).first().waitFor()
    assert.equal(await page.evaluate(() => document.documentElement.lang), 'en')
    const left = (await page.evaluate(() => {
      const found = [document.title]
      const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
      while (texts.nextNode()) if (!texts.currentNode.parentElement.closest('script, style, noscript')) found.push(texts.currentNode.data)
      for (const el of document.querySelectorAll('[aria-label], [title], [alt], [placeholder]')) {
        for (const name of ['aria-label', 'title', 'alt', 'placeholder']) found.push(el.getAttribute(name) ?? '')
      }
      return found
    })).map(text => [...served].sort((a, b) => b.length - a.length).reduce((rest, own) => rest.replaceAll(own, ''), text)).map(text => text.trim())
      .filter(text => /\p{Script=Han}/u.test(text) && text !== '繁體中文' && ![...served].some(own => own.includes(text)))
    assert.deepEqual(left, [], path + ' in English')
    await check('en' + path.replace(/\W/g, '-'))
  }
  await page.goto(origin)
  if (mobile) await button('Primary navigation').click()
  await button('More').click()
  await button('繁體中文').click()
  await link('登入安全').waitFor()
  await page.keyboard.press('Escape')
  if (mobile) await page.keyboard.press('Escape')

  if (mobile) {
    await sidebarNav.waitFor({ state: 'hidden' })
    assert.equal(await primary.getAttribute('aria-expanded'), 'false')
    await page.evaluate(() => localStorage.setItem('pointer.sidebar', 'compact'))
    await primary.click()
    await sidebarNav.waitFor({ state: 'visible' })
    assert.equal(await primary.getAttribute('aria-expanded'), 'true')
    assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'compact')
    await check('nav')

    await menu.focus()
    await page.keyboard.press('Enter')
    await page.keyboard.press('Tab')
    assert.ok(await link('登入安全').evaluate(el => el === document.activeElement))
    await check('menu')
    // Esc closes #personal first without closing the modal drawer, restoring focus to 更多功能.
    await page.keyboard.press('Escape')
    await link('登入安全').waitFor({ state: 'hidden' })
    assert.ok(await menu.evaluate(el => el === document.activeElement))
    await sidebarNav.waitFor({ state: 'visible' })
    // Second Esc closes the modal drawer and restores focus to 主要導覽.
    await page.keyboard.press('Escape')
    await sidebarNav.waitFor({ state: 'hidden' })
    assert.equal(await primary.getAttribute('aria-expanded'), 'false')
    assert.ok(await primary.evaluate(el => el === document.activeElement))
    assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'compact')
    await page.evaluate(() => localStorage.removeItem('pointer.sidebar'))

    if (width === 960 || width === 390) {
      await primary.click()
      await sidebarNav.waitFor({ state: 'visible' })
      await page.setViewportSize({ width: 1280, height })
      await page.locator('dialog.rail-drawer[open]').waitFor({ state: 'detached' })
      await page.setViewportSize({ width, height })
    }
  } else {
    const initialBox = await rail.boundingBox()
    const activeBorder = await page.locator('.side-link.current').evaluate(el => getComputedStyle(el).borderLeftWidth)
    assert.equal(activeBorder, '0px')
    if (width >= 1280) {
      assert.equal(Math.round(initialBox.width), 248)
      await checkToggle(true)
      await collapse.press('Enter')
      await checkToggle(false)
      assert.equal(Math.round((await rail.boundingBox()).width), 68)
      assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'compact')
      if (width === 1440 || width === 1280) {
        await page.reload()
        await expand.waitFor()
        assert.equal(Math.round((await rail.boundingBox()).width), 68)
      }
      await expand.click()
      assert.equal(Math.round((await rail.boundingBox()).width), 248)
      assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'expanded')
      await page.evaluate(() => localStorage.removeItem('pointer.sidebar'))
    } else {
      assert.equal(Math.round(initialBox.width), 68)
      await checkToggle(false)
      const alertsLink = link('告警與處理')
      assert.equal(await alertsLink.getAttribute('aria-label'), '告警與處理')
      assert.equal(await alertsLink.getAttribute('title'), '告警與處理')
      await alertsLink.hover()
      assert.equal(await alertsLink.evaluate(el => getComputedStyle(el, '::after').content), '"告警與處理"')
      await link('軟體資產').focus()
      await page.keyboard.press('Tab')
      assert.ok(await alertsLink.evaluate(el => el === document.activeElement))
      assert.equal(await alertsLink.evaluate(el => getComputedStyle(el, '::after').content), '"告警與處理"')
      await check('collapsed')
    }

    await menu.focus()
    await page.keyboard.press('Enter')
    await page.keyboard.press('Tab')
    assert.ok(await link('登入安全').evaluate(el => el === document.activeElement))
    await check('menu')
    if (width === 1024) await page.setViewportSize({ width: 1280, height })
    else await page.keyboard.press('Escape')
    await link('登入安全').waitFor({ state: 'hidden' })
    assert.ok(await menu.evaluate(el => el === document.activeElement))
    if (width === 1024) await page.setViewportSize({ width, height })
  }

  if (width === 1440) {
    await menu.click()
    await page.locator('h1').click({ position: { x: 4, y: 8 } })
    await link('登入安全').waitFor({ state: 'hidden' })
    assert.ok(await menu.evaluate(el => el === document.activeElement))
  }
  if (width === 390) {
    await primary.click()
    await sidebarNav.waitFor({ state: 'visible' })
    await page.mouse.click(340, 200)
    await sidebarNav.waitFor({ state: 'hidden' })
    assert.ok(await primary.evaluate(el => el === document.activeElement))
  }

  // Layer 1 clickable funnel & severity navigation on 1440 / 390.
  if (width === 1440 || width === 390) {
    await page.locator('a[href="/vulnerabilities?major=true"]').click()
    await page.waitForURL(origin + '/vulnerabilities?major=true')
    await page.getByText('共 1 個漏洞', { exact: true }).waitFor()
    await page.goto(origin)
    await page.locator('a[href="/alerts?state=active&codeUsage=used,possibly_used"]').click()
    await page.waitForURL(origin + '/alerts?state=active&codeUsage=used,possibly_used')
    await page.getByText('共 2 筆告警', { exact: true }).waitFor()
    assert.equal(await page.getByLabel('程式碼使用').inputValue(), 'used,possibly_used')
    await page.goto(origin)
    await page.locator('a[href="/alerts?state=active&severity=critical"]').click()
    await page.waitForURL(origin + '/alerts?state=active&severity=critical')
    await page.getByText('共 1 筆告警', { exact: true }).waitFor()
    assert.equal(await page.getByLabel('嚴重度').inputValue(), 'critical')
  }

  if (mobile) await primary.click()
  await link('告警與處理').click()
  await page.getByText('共 3 筆告警').waitFor()
  if (width <= 640) {
    const timing = await page.getByLabel('處理時機').boundingBox()
    const kind = await page.getByLabel('類型').boundingBox()
    assert.equal(timing.y, kind.y)
    assert.ok((await button('篩選').boundingBox()).width >= timing.width + kind.width)
  }
  await check('alerts')
  // Every menu shows its arrow and has room for its longest option.
  const cut = await page.locator('main select').evaluateAll(all => all.flatMap(el => {
    const style = getComputedStyle(el), pen = document.createElement('canvas').getContext('2d')
    pen.font = style.font
    const room = el.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
    return [...el.options].filter(o => pen.measureText(o.text).width > room + 1 || style.backgroundImage === 'none').map(o => o.text)
  }))
  assert.deepEqual(cut, [], 'menus at ' + width)
  const timing = page.getByRole('combobox', { name: /^處理時機/ })
  await timing.focus()
  await page.keyboard.press('Space')
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('Enter')
  assert.equal(await timing.inputValue(), 'immediate')
  await timing.selectOption('')
  await page.getByLabel('漏洞編號').fill(alerts[0].vulnerability.key)
  await button('篩選').click()
  await page.getByText('查詢暫時失敗。').waitFor()
  assert.equal(await page.locator('article.record').count(), 0)
  await button('重試查詢').click()
  await page.getByText('共 1 筆告警').waitFor()
  await link('清除條件').click()
  await page.getByText('共 3 筆告警').waitFor()
  assert.equal(await page.getByLabel('漏洞編號').inputValue(), '')
  await page.goBack()
  await page.getByText('共 1 筆告警').waitFor()
  assert.equal(await page.getByLabel('漏洞編號').inputValue(), alerts[0].vulnerability.key)
  await page.locator('article.record a').click()
  await page.getByRole('heading', { name: '版本與部署影響', level: 2 }).waitFor()
  // A record shows one row of tabs, its own. The path in the bar leads back to the list.
  assert.equal(await page.locator('.ds-tabs').count(), 1)
  assert.equal(await page.locator('.topbar-title a').last().getAttribute('href'), '/alerts')
  await page.getByText('尚無證據顯示這個建置已停止運行').waitFor()
  await check('detail')
  // One tab at a time, by mouse and by keyboard. The address keeps the choice.
  await tab('程式碼使用').click()
  await page.getByRole('heading', { name: '受影響功能面與程式碼使用分析', level: 2 }).waitFor()
  await page.getByText('src/handler/OrderCodec.java:88:15').waitFor()
  await page.getByText('尚無證據顯示這個建置已停止運行').waitFor({ state: 'hidden' })
  assert.ok(page.url().endsWith('/alerts/1?tab=code'))
  await check('detail-code')
  await tab('程式碼使用').press('ArrowRight')
  assert.ok(await tab('處理與歷程').evaluate(el => el === document.activeElement && el.ariaSelected === 'true'))
  await button('接手').waitFor()
  await page.getByLabel('備註').fill('尚未送出')
  await page.keyboard.press('Shift+Tab')
  await tab('處理與歷程').press('Home')
  await page.getByText('尚無證據顯示這個建置已停止運行').waitFor()
  await tab('版本與部署').press('End')
  assert.equal(await page.getByLabel('備註').inputValue(), '尚未送出')
  await page.getByLabel('備註').fill('')
  await check('detail-work')
  await page.emulateMedia({ media: 'print' })
  for (const text of ['尚無證據顯示這個建置已停止運行', 'src/handler/OrderCodec.java:88:15']) await page.getByText(text).waitFor()
  await page.getByRole('heading', { name: '活動歷程' }).waitFor()
  await page.emulateMedia({ media: null })
  await button('接手').click()
  await button('開始處理').waitFor()

  if (width === 1440 || width === 390) {
    // Two-stage actions on AlertDetailPage: manual trigger, confirm, and report exports.
    await page.goto(origin + '/alerts/1?tab=code')
    await button('強制重新分析').click()
    await page.getByText('已完成程式碼使用分析。').waitFor()
    await button('確認未使用').click()
    await page.getByLabel('確認依據（必填）').fill('經檢視呼叫點設定並未啟用反序列化路徑')
    await button('送出確認').click()
    await page.getByText('人工確認稽核紀錄').waitFor()
    await page.getByText('經檢視呼叫點設定並未啟用反序列化路徑').waitFor()

    await button('匯出 Markdown').waitFor({ state: 'hidden' })
    await exports.click()
    const [mdDl] = await Promise.all([page.waitForEvent('download'), button('匯出 Markdown').click()])
    assert.equal(mdDl.suggestedFilename(), 'pointer-alert-1-CVE-2099-10000-report.md')
    const [pdfDl] = await Promise.all([page.waitForEvent('download'), button('匯出 PDF').click()])
    assert.equal(pdfDl.suggestedFilename(), 'pointer-alert-1-CVE-2099-10000-report.pdf')
    const [alertOpenVexDl] = await Promise.all([page.waitForEvent('download'), button('匯出 OpenVEX JSON').click()])
    assert.equal(alertOpenVexDl.suggestedFilename(), 'pointer-service-1-openvex.json')
    await page.getByText('已匯出 VEX pointer-service-1-openvex.json').waitFor()
    const [alertCdxVexDl] = await Promise.all([page.waitForEvent('download'), button('匯出 CycloneDX VEX').click()])
    assert.equal(alertCdxVexDl.suggestedFilename(), 'pointer-service-1-cyclonedx-vex.json')
    await page.getByText('已匯出 VEX pointer-service-1-cyclonedx-vex.json').waitFor()

    await check('export')
    await page.keyboard.press('Escape')
    assert.ok(await exports.evaluate(el => el === document.activeElement && el.ariaExpanded === 'false'))

    // Two-stage VulnerabilityDetailPage including unlisted_version and exports.
    await page.goto(origin + '/vulnerabilities/CVE-2099-10000')
    await page.getByText('示範漏洞說明').waitFor()
    await check('vuln-about')
    // An unknown range is told above the tabs, whichever is open.
    await page.getByText('不能視為安全。詳見「公司影響」').waitFor()
    await tab('公司影響').click()
    await page.getByRole('heading', { name: '版本與部署影響', level: 2 }).waitFor()
    await page.getByRole('tabpanel').getByText('版本範圍不明（未知）').first().waitFor()
    await check('vuln-impact')
    await tab('程式碼使用').click()
    await page.getByRole('heading', { name: '受影響功能面與程式碼使用分析', level: 2 }).waitFor()
    await page.getByRole('tabpanel').getByText('Decoder.decodePayload').first().waitFor()
    await exports.click()
    const [vMdDl] = await Promise.all([page.waitForEvent('download'), button('匯出 Markdown').click()])
    assert.equal(vMdDl.suggestedFilename(), 'pointer-CVE-2099-10000-impact-report.md')
    await check('vuln-detail')
  }

  await page.goto(origin + '/alerts/2?tab=work')
  await page.getByText('尚無修復紀錄。').scrollIntoViewIfNeeded()
  await check('remediations')

  // ServiceDetailPage VEX export and overflow check across all 8 viewports.
  failTrend = true
  await page.goto(origin + '/services/1')
  await page.getByRole('heading', { name: '範例訂單服務', level: 1 }).waitFor()
  await page.getByRole('heading', { name: '風險趨勢', level: 2 }).waitFor()
  assert.equal(await link('概況').getAttribute('aria-current'), 'page')
  const failure = page.getByRole('alert').filter({ hasText: '暫時無法取得趨勢。' })
  await failure.getByRole('button', { name: '重試查詢' }).click()
  const weekly = page.locator('figure').filter({ hasText: '期末未結' })
  const periods = weekly.getByRole('button')
  await periods.last().waitFor()
  assert.equal(await periods.count(), 8)
  assert.equal(await periods.last().getAttribute('aria-pressed'), 'true')
  await periods.nth(3).hover()
  assert.equal(await periods.nth(3).getAttribute('aria-pressed'), 'true')
  await periods.first().focus()
  await periods.first().press('ArrowRight')
  assert.equal(await periods.nth(1).getAttribute('aria-pressed'), 'true')
  assert.match(await weekly.locator('strong').innerText(), /未結 2/)
  await periods.nth(1).press('End')
  assert.equal(await periods.last().getAttribute('aria-pressed'), 'true')
  await check('service-trend')
  const dates = await weekly.locator('.labels .label > span').evaluateAll(labels => labels
    .filter(label => getComputedStyle(label).visibility === 'visible')
    .map(label => {
      const { left, right, height } = label.getBoundingClientRect()
      return { left, right, lines: height / parseFloat(getComputedStyle(label).lineHeight) }
    }))
  assert.ok(dates.length >= 4)
  for (const [i, date] of dates.entries()) {
    assert.ok(date.lines < 1.1 && date.right <= width, 'weekly date stays on one line')
    if (i) assert.ok(date.left > dates[i - 1].right, 'weekly dates do not overlap')
  }
  await page.evaluate(() => window.scrollTo(0, 0))
  await check('service-detail')
  await exports.click()
  await button('匯出 OpenVEX JSON').waitFor()
  await button('匯出 CycloneDX VEX').waitFor()
  await check('service-export')
  if (width === 1440 || width === 390) {
    const [svcOpenVexDl] = await Promise.all([page.waitForEvent('download'), button('匯出 OpenVEX JSON').click()])
    assert.equal(svcOpenVexDl.suggestedFilename(), 'pointer-service-1-openvex.json')
    await page.getByText('已匯出 VEX pointer-service-1-openvex.json').waitFor()
    const [svcCdxVexDl] = await Promise.all([page.waitForEvent('download'), button('匯出 CycloneDX VEX').click()])
    assert.equal(svcCdxVexDl.suggestedFilename(), 'pointer-service-1-cyclonedx-vex.json')
    await page.getByText('已匯出 VEX pointer-service-1-cyclonedx-vex.json').waitFor()
  }

  await page.keyboard.press('Escape')
  await link('環境與推送權杖').click()
  await button('編輯分類').scrollIntoViewIfNeeded()
  await check('service-environments')

  if (mobile) await primary.click()
  await link('Pointer').click()
  await page.locator('h1').getByText('總覽').waitFor()
  if (width === 1440 || width === 390) {
    for (const [path, unit] of [
      ['news', '篇'], ['vulnerabilities', '個漏洞'], ['kev', '個漏洞'],
      ['intelligence', '筆情資'], ['components', '個元件'], ['deliveries', '筆派送'],
      ['assessments?service=7&verdict=suspected', '筆判定'],
    ]) {
      await page.goto(origin + '/' + path)
      await page.getByText('共 0 ' + unit, { exact: true }).waitFor()
      await check(path.split('?')[0])
    }
    await link('清除條件').click()
    await page.waitForURL(origin + '/assessments?service=7')
    await page.getByText('只顯示指定的服務。').waitFor()
    await page.goto(origin + '/security')
    await page.getByRole('heading', { name: '登入安全' }).waitFor()
    assert.equal((await page.locator('.topbar-title').innerText()).trim(), '登入安全')
  }
  if (width === 1440) {
    await page.goto(origin + '/retention')
    await button('儲存').click()
    const success = page.getByText('已儲存，下次清理時生效。')
    await success.waitFor()
    await check('success')
    await success.waitFor({ state: 'hidden' })

    // Verify /integrations agent option & /code-analysis admin page.
    await page.goto(origin + '/integrations')
    await button('新增憑證').click()
    assert.ok(await page.getByLabel('用途').locator('option[value="agent"]').count() === 1)
    await page.goto(origin + '/code-analysis')
    await page.getByRole('heading', { name: '程式碼分析代理' }).waitFor()
    await page.getByLabel('分析模式').selectOption('webhook')
    await page.getByLabel('分析端點網址（HTTPS）').fill('https://agent.example.invalid/analyze')
    await page.getByLabel('回呼驗證憑證').selectOption('10')
    await button('儲存設定').click()
    await page.getByText('已儲存受控程式碼分析代理設定。').waitFor()
    await check('code-analysis')
  }
  if (width === 1440 || width === 390) {
    roles = ['security_admin']
    await page.goto(origin)
    await page.locator('strong', { hasText: '公司風險尚未評估。' }).waitFor()
    assert.equal(await page.getByText('目前沒有待處理的告警。').count(), 0)
    await page.getByRole('cell', { name: '範例團隊' }).waitFor()
    if (width >= 1120) {
      const leftBox = await page.locator('.priority-alerts').boundingBox()
      const rightBox = await page.locator('.layer-2-side').boundingBox()
      assert.ok(leftBox && rightBox && leftBox.y === rightBox.y && leftBox.width > rightBox.width)
    }
    await check('security')
    if (mobile) await primary.click()
    assert.equal(await link('系統管理').getAttribute('href'), '/retention')
    roles = []
    await page.reload()
    if (mobile) {
      await primary.waitFor()
      await primary.click()
    } else {
      await menu.waitFor()
    }
    assert.equal(await link('系統管理').count(), 0)
    if (mobile) {
      await page.keyboard.press('Escape')
      await sidebarNav.waitFor({ state: 'hidden' })
    }
    await page.goto(origin + '/accounts')
    await page.getByText('無管理權限。').waitFor()
  }
  if (mobile) await primary.click()
  await menu.click()
  await button('登出').click()
  await name.waitFor()
  assert.deepEqual(errors, [])
  await context.close()
  console.log(width, height, 'OK')
}

const browser = await chromium.launch({ executablePath: process.env.CHROME })
try {
  // VIEWPORTS=1440x900,390x844 runs a part, so that several parts can run side by side.
  const sizes = process.env.VIEWPORTS ?? '1440x900,390x844,1920x1080,1280x800,1024x768,960x700,640x400,320x568'
  for (const [w, h] of sizes.split(',').map(size => size.split('x').map(Number))) {
    await exercise(browser, w, h)
  }
} finally { await browser.close() }
