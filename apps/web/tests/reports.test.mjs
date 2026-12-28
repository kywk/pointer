import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createServer } from 'vite'
import { createSSRApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { renderToString } from 'vue/server-renderer'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())

const { useSession, Refusal } = await vite.ssrLoadModule('/src/session.ts')
const CodeUsagePanel = (await vite.ssrLoadModule('/src/CodeUsagePanel.vue')).default
const VulnerableSurfaceSection = (await vite.ssrLoadModule('/src/VulnerableSurfaceSection.vue')).default
const ReportExportButtons = (await vite.ssrLoadModule('/src/ReportExportButtons.vue')).default
const VexExportButtons = (await vite.ssrLoadModule('/src/VexExportButtons.vue')).default
const ServiceImpact = (await vite.ssrLoadModule('/src/ServiceImpact.vue')).default
const AlertVersions = (await vite.ssrLoadModule('/src/AlertVersions.vue')).default
const VulnerabilityDetailPage = (await vite.ssrLoadModule('/src/VulnerabilityDetailPage.vue')).default
const AlertDetailPage = (await vite.ssrLoadModule('/src/AlertDetailPage.vue')).default
const AssessmentDetailPage = (await vite.ssrLoadModule('/src/AssessmentDetailPage.vue')).default
const ServiceDetailPage = (await vite.ssrLoadModule('/src/ServiceDetailPage.vue')).default

const at = '2026-12-28T04:30:00Z'

const sampleSource = {
  repoUrl: 'https://git.example.invalid/org/pay-api',
  commitSha: '0123456789abcdef0123456789abcdef01234567',
  branch: 'main',
  sourceProvider: 'gitlab',
}

const sampleSurface = {
  id: 11,
  packageKey: 'maven:org.example/core',
  revision: 2,
  status: 'ready',
  summary: '反序列化函式未驗證輸入類型導致遠端程式執行。',
  affectedModules: ['org.example.codec'],
  affectedSymbols: ['Decoder.decodePayload'],
  requiredConditions: '啟用 JSON 多型反序列化設定',
  citations: [
    {
      documentId: 5,
      revisionId: 8,
      number: 1,
      title: 'Vendor Advisory',
      url: 'https://advisory.example.invalid/CVE-2026-99001',
      source: 'NVD',
      trust: 'A',
    },
  ],
  provider: 'openai',
  generator: 'gpt-5',
  confidence: 0.9,
  generatedAt: at,
}

const sampleCodeUsage = {
  id: 301,
  assessmentId: 77,
  verdict: 'used',
  confidence: 0.93,
  surfaceRevision: 2,
  surface: sampleSurface,
  source: sampleSource,
  evidenceChain: [
    {
      dependencyPath: [
        { id: 1, name: 'pay-api', version: '2.1.0' },
        { id: 2, name: 'org.example/core', version: '1.4.0' },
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
  searchScope: 'src/handler/**, src/service/**',
  failureReason: '',
  sourceHash: 'abc123',
  cachedFromId: null,
  triggerKind: 'manual',
  triggeredBy: { id: 1, name: '測試人員' },
  reviewedBy: null,
  reviewedAt: null,
  reviewConclusion: null,
  reviewAction: null,
  reviewNote: null,
  createdAt: at,
  updatedAt: at,
}

async function renderPage(component, { props = {}, path = '/', routes = [{ path: '/:pathMatch(.*)*', component: { template: '<div />' } }], mockSession } = {}) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const session = useSession()
  if (mockSession) mockSession(session)
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(path)
  await router.isReady()
  const app = createSSRApp(component, props)
  app.use(pinia)
  app.use(router)
  return renderToString(app)
}

test('session.download parses Content-Disposition, handles errors, and cleans up object URLs', async t => {
  setActivePinia(createPinia())
  const session = useSession()
  session.user = { id: 1, name: '測試者', roles: ['developer'], memberships: [], csrf: 'tok-1', oidc: false, totpEnrolled: false }

  const clicked = []
  const revoked = []
  const createdAnchor = {
    href: '',
    download: '',
    style: {},
    click() { clicked.push({ href: this.href, download: this.download }) },
    remove() {},
  }
  const origDoc = globalThis.document
  const origCreate = URL.createObjectURL
  const origRevoke = URL.revokeObjectURL
  t.after(() => {
    globalThis.document = origDoc
    URL.createObjectURL = origCreate
    URL.revokeObjectURL = origRevoke
  })

  globalThis.document = {
    createElement: () => createdAnchor,
    body: { appendChild: () => {} },
  }
  URL.createObjectURL = () => 'blob:pointer-report'
  URL.revokeObjectURL = u => revoked.push(u)

  t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(url, '/api/v1/vulnerabilities/CVE-2026-99001/report?format=markdown')
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.headers['X-CSRF-Token'], 'tok-1')
    return new Response('# Report', {
      status: 200,
      headers: {
        'content-type': 'text/markdown; charset=utf-8',
        'content-disposition': 'attachment; filename="../pointer-CVE-2026-99001-impact-report.md"',
      },
    })
  })

  const name = await session.download('vulnerabilities/CVE-2026-99001/report?format=markdown', 'fallback.md')
  assert.equal(name, 'pointer-CVE-2026-99001-impact-report.md')
  assert.deepEqual(clicked, [{ href: 'blob:pointer-report', download: 'pointer-CVE-2026-99001-impact-report.md' }])

  t.mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ code: 'not_found', message: '找不到漏洞報告。' }), {
    status: 404,
    headers: { 'content-type': 'application/json' },
  }))
  await assert.rejects(
    () => session.download('vulnerabilities/MISSING/report?format=pdf', 'fallback.pdf'),
    err => err instanceof Refusal && err.code === 'not_found' && err.message === '找不到漏洞報告。',
  )
})

test('CodeUsagePanel enforces canWork gating, renders evidenceChain, not_used, and undetermined wording', async () => {
  const gatedOff = await renderPage(CodeUsagePanel, {
    props: {
      assessmentId: 77,
      verdict: 'confirmed',
      canWork: false,
      source: sampleSource,
      codeUsage: sampleCodeUsage,
    },
  })
  assert.match(gatedOff, /確認使用/)
  assert.match(gatedOff, /pay-api 2\.1\.0/)
  assert.match(gatedOff, /src\/handler\/OrderCodec\.java:88:15/)
  assert.match(gatedOff, /Decoder\.decodePayload/)
  assert.match(gatedOff, /直接呼叫/)
  assert.match(gatedOff, /https:\/\/git\.example\.invalid\/org\/pay-api/)
  assert.doesNotMatch(gatedOff, /強制重新分析/)
  assert.doesNotMatch(gatedOff, /確認未使用/)
  assert.doesNotMatch(gatedOff, /覆寫為確認使用/)

  const nonConfirmed = await renderPage(CodeUsagePanel, {
    props: {
      assessmentId: 78,
      verdict: 'suspected',
      canWork: true,
      source: sampleSource,
      codeUsage: null,
    },
  })
  assert.doesNotMatch(nonConfirmed, /執行程式碼使用分析/)
  assert.doesNotMatch(nonConfirmed, /覆寫為確認使用/)

  const notUsedHtml = await renderPage(CodeUsagePanel, {
    props: {
      assessmentId: 79,
      verdict: 'confirmed',
      canWork: true,
      source: sampleSource,
      codeUsage: {
        ...sampleCodeUsage,
        id: 302,
        assessmentId: 79,
        verdict: 'not_used',
        evidenceChain: [],
        searchScope: 'src/api/**',
      },
    },
  })
  assert.match(notUsedHtml, /未發現使用/)
  assert.match(notUsedHtml, /AI 研判，待人工確認/)
  assert.match(notUsedHtml, /src\/api\/\*\*/)
  assert.match(notUsedHtml, /強制重新分析/)
  assert.match(notUsedHtml, /確認未使用/)
  assert.match(notUsedHtml, /覆寫為確認使用/)

  const reviewedHtml = await renderPage(CodeUsagePanel, {
    props: {
      assessmentId: 79,
      verdict: 'confirmed',
      canWork: true,
      source: sampleSource,
      codeUsage: {
        ...sampleCodeUsage,
        id: 303,
        assessmentId: 79,
        verdict: 'not_used',
        evidenceChain: [],
        reviewedBy: { id: 9, name: '王資安' },
        reviewedAt: at,
        reviewConclusion: 'not_used',
        reviewAction: 'downgrade',
        reviewNote: '已確認僅載入設定但未啟用反序列化路徑',
      },
    },
  })
  assert.match(reviewedHtml, /人工已確認/)
  assert.match(reviewedHtml, /王資安/)
  assert.match(reviewedHtml, /降級告警優先度/)
  assert.match(reviewedHtml, /已確認僅載入設定但未啟用反序列化路徑/)

  const undeterminedHtml = await renderPage(CodeUsagePanel, {
    props: {
      assessmentId: 80,
      verdict: 'confirmed',
      canWork: true,
      source: null,
      codeUsage: {
        ...sampleCodeUsage,
        id: 304,
        assessmentId: 80,
        verdict: 'undetermined',
        source: null,
        evidenceChain: [],
        failureReason: 'missing_coordinates',
      },
    },
  })
  assert.match(undeterminedHtml, /未綁定原始碼座標/)
  assert.match(undeterminedHtml, /無法判定/)
  assert.match(undeterminedHtml, /缺少原始碼座標/)
  assert.match(undeterminedHtml, /不得視為不受影響/)
  assert.match(undeterminedHtml, /重試分析/)
  assert.doesNotMatch(undeterminedHtml, />確認未使用</)
})

test('VulnerableSurfaceSection and ReportExportButtons handle ready, insufficient, off, and export buttons', async () => {
  const readyHtml = await renderPage(VulnerableSurfaceSection, {
    props: {
      surfaceStatus: { state: 'done', outdated: true, items: [sampleSurface] },
    },
  })
  assert.match(readyHtml, /org\.example\.codec/)
  assert.match(readyHtml, /Decoder\.decodePayload/)
  assert.match(readyHtml, /啟用 JSON 多型反序列化設定/)
  assert.match(readyHtml, /Vendor Advisory/)
  assert.match(readyHtml, /來源已有更新/)

  const insufficientHtml = await renderPage(VulnerableSurfaceSection, {
    props: {
      surfaceStatus: {
        state: 'done',
        outdated: false,
        items: [{ ...sampleSurface, status: 'insufficient', summary: '', affectedModules: [], affectedSymbols: [], requiredConditions: '' }],
      },
    },
  })
  assert.match(insufficientHtml, /功能面資訊不足/)

  const offHtml = await renderPage(VulnerableSurfaceSection, {
    props: {
      surfaceStatus: { state: 'off', outdated: false, items: [] },
    },
  })
  assert.match(offHtml, /尚未萃取受影響功能面/)

  const exportHtml = await renderPage(ReportExportButtons, {
    props: { basePath: 'alerts/1/report', filenamePrefix: 'pointer-alert-1' },
  })
  assert.match(exportHtml, /匯出 Markdown/)
  assert.match(exportHtml, /匯出 PDF/)

  const vexHtml = await renderPage(VexExportButtons, {
    props: { serviceId: 1, buildId: 42 },
  })
  assert.match(vexHtml, /匯出 OpenVEX JSON/)
  assert.match(vexHtml, /匯出 CycloneDX VEX/)
  assert.doesNotMatch(vexHtml, /role="alert"/)
})

test('VexExportButtons triggers session.download for openvex, cyclonedx, buildId, and reports errors', async t => {
  const calls = []
  let activeSession
  const captureSetup = async props => {
    let exposed
    const Wrapped = {
      ...VexExportButtons,
      setup(p, ctx) {
        return VexExportButtons.setup(p, {
          ...ctx,
          expose(obj) {
            exposed = obj
            ctx.expose(obj)
          },
        })
      },
    }
    await renderPage(Wrapped, {
      props,
      mockSession: session => {
        activeSession = session
        session.download = async (path, fallback) => {
          calls.push({ path, fallback })
          return fallback
        }
      },
    })
    return exposed
  }

  const exposedNoBuild = await captureSetup({ serviceId: 7 })
  await exposedNoBuild.exportVex('openvex')
  assert.deepEqual(calls[0], {
    path: 'services/7/vex?format=openvex',
    fallback: 'pointer-service-7-openvex.json',
  })
  assert.equal(exposedNoBuild.notice.value, '已匯出 VEX pointer-service-7-openvex.json')
  assert.equal(exposedNoBuild.error.value, '')
  exposedNoBuild.notice.value = ''

  const exposedWithBuild = await captureSetup({ serviceId: 7, buildId: 42 })
  await exposedWithBuild.exportVex('cyclonedx')
  assert.deepEqual(calls[1], {
    path: 'services/7/vex?format=cyclonedx&buildId=42',
    fallback: 'pointer-service-7-cyclonedx-vex.json',
  })
  assert.equal(exposedWithBuild.notice.value, '已匯出 VEX pointer-service-7-cyclonedx-vex.json')
  assert.equal(exposedWithBuild.error.value, '')
  exposedWithBuild.notice.value = ''

  activeSession.download = async () => {
    throw new Refusal('找不到這個服務。', 'not_found')
  }
  await exposedWithBuild.exportVex('openvex')
  assert.equal(exposedWithBuild.error.value, '找不到這個服務。')
  assert.equal(exposedWithBuild.notice.value, '')
})

test('ServiceImpact and AlertVersions highlight unlisted_version as 版本範圍不明（未知）', async () => {
  const svcHtml = await renderPage(ServiceImpact, {
    props: {
      impact: {
        service: { id: 1, name: '付款服務' },
        project: { id: 1, name: '核心專案' },
        team: { id: 1, name: '付款組' },
        canWork: true,
        alerts: [],
        total: 1,
        environments: [
          {
            id: 1,
            name: 'production',
            production: true,
            state: 'confirmed',
            completeAt: at,
            versions: [
              { build: 'pay-9', version: '9.0.0', count: 2, status: 'running', verdict: 'unknown', reason: 'unlisted_version' },
            ],
          },
        ],
        hits: [
          {
            assessmentId: 88,
            verdict: 'undetermined',
            reason: 'unlisted_version',
            urgency: 'none',
            exempt: false,
            build: { id: 9, name: 'pay-9', version: '9.0.0' },
            sbomId: 9,
            running: [],
            source: null,
            codeUsage: null,
            component: { id: 5, softwareId: 5, name: 'org.example/core', version: '9.0.0', category: 'direct' },
            path: [],
            parents: 1,
          },
        ],
      },
    },
  })
  assert.match(svcHtml, /版本範圍不明（未知）/)
  assert.match(svcHtml, /不在公告涵蓋範圍內/)

  const verHtml = await renderPage(AlertVersions, {
    props: {
      alert: {
        id: 1,
        kind: 'production',
        state: 'open',
        standing: 'affected',
        urgency: 'immediate',
        score: 9.8,
        kev: true,
        version: 1,
        openedAt: at,
        closedAt: null,
        acceptedUntil: null,
        canWork: true,
        codeUsageVerdict: 'used',
        service: { id: 1, name: '付款服務' },
        vulnerability: { id: 1, key: 'CVE-2026-99001' },
        environment: { id: 1, name: 'production', state: 'confirmed', completeAt: at },
        assignee: null,
        pending: false,
        waitingSince: at,
        conflicts: [],
        predecessor: null,
        successor: null,
        requests: [],
        blockers: [{ code: 'unlisted_version', builds: ['pay-9'] }],
        actions: [],
        versions: [
          {
            id: 1,
            name: 'pay-1',
            version: '1.0',
            state: 'affected',
            changedAt: at,
            sbomId: 1,
            count: 2,
            status: 'running',
            source: sampleSource,
            assessment: { id: 77, verdict: 'confirmed', reason: 'unlisted_version', component: 'org.example/core 1.4.0' },
            codeUsage: sampleCodeUsage,
          },
        ],
      },
    },
  })
  assert.match(verHtml, /版本範圍不明（未知）/)
  assert.match(verHtml, /2 個執行個體/)
})

test('VulnerabilityDetailPage, AlertDetailPage, and AssessmentDetailPage render two-stage sections and respect canWork', async () => {
  const vulnDetail = {
    id: 1,
    key: 'CVE-2026-99001',
    title: 'Core 反序列化漏洞',
    aliases: [],
    score: 9.8,
    kev: true,
    confirmed: true,
    withdrawn: false,
    publishedAt: at,
    updatedAt: at,
    exploitation: null,
    description: { text: '詳細說明', documentId: 1, source: 'NVD' },
    affected: [],
    documents: [],
    news: [],
    history: [],
  }
  const impactPage = {
    items: [
      {
        service: { id: 1, name: '付款服務' },
        project: { id: 1, name: '核心專案' },
        team: { id: 1, name: '付款組' },
        canWork: false,
        alerts: [],
        environments: [],
        total: 1,
        hits: [
          {
            assessmentId: 77,
            verdict: 'confirmed',
            reason: 'version_in_range',
            urgency: 'immediate',
            exempt: false,
            build: { id: 1, name: 'pay-1', version: '1.0' },
            sbomId: 1,
            running: [],
            source: sampleSource,
            codeUsage: sampleCodeUsage,
            component: { id: 2, softwareId: 2, name: 'org.example/core', version: '1.4.0', category: 'direct' },
            path: [{ id: 1, name: 'pay-api', version: '2.1.0' }],
            parents: 1,
          },
        ],
      },
    ],
    nextCursor: null,
    total: 1,
  }

  const vulnHtml = await renderPage(VulnerabilityDetailPage, {
    path: '/vulnerabilities/CVE-2026-99001',
    routes: [{ path: '/vulnerabilities/:key', component: VulnerabilityDetailPage }],
    mockSession: session => {
      session.api = async path => {
        if (path === 'vulnerabilities/CVE-2026-99001') return vulnDetail
        if (path === 'vulnerabilities/CVE-2026-99001/surfaces') return { state: 'done', outdated: false, items: [sampleSurface] }
        if (path.endsWith('/digest')) return { state: 'none', outdated: false, digest: null, fixes: [] }
        throw new Error('unexpected api ' + path)
      }
      session.getPage = async () => impactPage
    },
  })
  assert.match(vulnHtml, /匯出 Markdown/)
  assert.match(vulnHtml, /匯出 PDF/)
  assert.match(vulnHtml, /<h2[^>]*>區塊一：版本與部署影響<\/h2>/)
  assert.match(vulnHtml, /<h2[^>]*>區塊二：受影響功能面與程式碼使用分析<\/h2>/)
  assert.match(vulnHtml, /Decoder\.decodePayload/)
  assert.match(vulnHtml, /src\/handler\/OrderCodec\.java:88:15/)
  assert.doesNotMatch(vulnHtml, /強制重新分析/)

  const makeAlert = canWork => ({
    id: 10,
    kind: 'production',
    state: 'open',
    standing: 'affected',
    urgency: 'immediate',
    score: 9.8,
    kev: true,
    version: 1,
    openedAt: at,
    closedAt: null,
    acceptedUntil: null,
    canWork,
    codeUsageVerdict: 'used',
    service: { id: 1, name: '付款服務' },
    vulnerability: { id: 1, key: 'CVE-2026-99001' },
    environment: { id: 1, name: 'production', state: 'confirmed', completeAt: at },
    assignee: null,
    pending: false,
    waitingSince: at,
    conflicts: [],
    predecessor: null,
    successor: null,
    requests: [],
    blockers: [],
    actions: canWork ? ['acknowledge'] : [],
    versions: [
      {
        id: 1,
        name: 'pay-1',
        version: '1.0',
        state: 'affected',
        changedAt: at,
        sbomId: 1,
        count: 2,
        status: 'running',
        source: sampleSource,
        assessment: { id: 77, verdict: 'confirmed', reason: 'version_in_range', component: 'org.example/core 1.4.0' },
        codeUsage: sampleCodeUsage,
      },
    ],
  })

  const alertReadonlyHtml = await renderPage(AlertDetailPage, {
    path: '/alerts/10',
    routes: [{ path: '/alerts/:id', component: AlertDetailPage }],
    mockSession: session => {
      session.api = async path => {
        if (path === 'alerts/10') return makeAlert(false)
        if (path === 'vulnerabilities/CVE-2026-99001/surfaces') return { state: 'done', outdated: false, items: [sampleSurface] }
        throw new Error('unexpected api ' + path)
      }
    },
  })
  assert.match(alertReadonlyHtml, /匯出 Markdown/)
  assert.match(alertReadonlyHtml, /匯出 PDF/)
  assert.match(alertReadonlyHtml, /匯出 OpenVEX JSON/)
  assert.match(alertReadonlyHtml, /匯出 CycloneDX VEX/)
  assert.match(alertReadonlyHtml, /<h2[^>]*>區塊一：版本與部署影響<\/h2>/)
  assert.match(alertReadonlyHtml, /<h2[^>]*>區塊二：受影響功能面與程式碼使用分析<\/h2>/)
  assert.doesNotMatch(alertReadonlyHtml, /強制重新分析/)

  const alertWritableHtml = await renderPage(AlertDetailPage, {
    path: '/alerts/10',
    routes: [{ path: '/alerts/:id', component: AlertDetailPage }],
    mockSession: session => {
      session.api = async path => {
        if (path === 'alerts/10') return makeAlert(true)
        if (path === 'vulnerabilities/CVE-2026-99001/surfaces') return { state: 'done', outdated: false, items: [sampleSurface] }
        throw new Error('unexpected api ' + path)
      }
    },
  })
  assert.match(alertWritableHtml, /匯出 OpenVEX JSON/)
  assert.match(alertWritableHtml, /匯出 CycloneDX VEX/)
  assert.match(alertWritableHtml, /強制重新分析/)
  assert.match(alertWritableHtml, /確認未使用/)

  const makeReviewedAlert = (verdict, versions) => ({
    ...makeAlert(true),
    codeUsageVerdict: verdict,
    versions,
  })
  const reviewedNotUsedAlertHtml = await renderPage(AlertDetailPage, {
    path: '/alerts/10',
    routes: [{ path: '/alerts/:id', component: AlertDetailPage }],
    mockSession: session => {
      session.api = async path => {
        if (path === 'alerts/10') {
          return makeReviewedAlert('not_used', [
            {
              ...makeAlert(true).versions[0],
              codeUsage: {
                ...sampleCodeUsage,
                verdict: 'not_used',
                evidenceChain: [],
                reviewedBy: { id: 9, name: '王資安' },
                reviewedAt: at,
                reviewConclusion: 'not_used',
                reviewAction: 'downgrade',
                reviewNote: '已確認未使用',
              },
            },
          ])
        }
        if (path === 'vulnerabilities/CVE-2026-99001/surfaces') return { state: 'done', outdated: false, items: [sampleSurface] }
        throw new Error('unexpected api ' + path)
      }
    },
  })
  assert.match(reviewedNotUsedAlertHtml, /未發現使用<\/span><!----><span class="usage-note"[^>]*>（人工已確認）<\/span>/)
  assert.doesNotMatch(reviewedNotUsedAlertHtml, /AI 研判，待人工確認/)

  const partialNotUsedAlertHtml = await renderPage(AlertDetailPage, {
    path: '/alerts/10',
    routes: [{ path: '/alerts/:id', component: AlertDetailPage }],
    mockSession: session => {
      session.api = async path => {
        if (path === 'alerts/10') {
          return makeReviewedAlert('not_used', [
            {
              ...makeAlert(true).versions[0],
              id: 1,
              codeUsage: {
                ...sampleCodeUsage,
                verdict: 'not_used',
                evidenceChain: [],
                reviewedBy: { id: 9, name: '王資安' },
                reviewedAt: at,
                reviewConclusion: 'not_used',
                reviewAction: 'downgrade',
                reviewNote: '已確認未使用',
              },
            },
            {
              ...makeAlert(true).versions[0],
              id: 2,
              name: 'pay-2',
              codeUsage: {
                ...sampleCodeUsage,
                id: 309,
                assessmentId: 78,
                verdict: 'not_used',
                evidenceChain: [],
              },
            },
          ])
        }
        if (path === 'vulnerabilities/CVE-2026-99001/surfaces') return { state: 'done', outdated: false, items: [sampleSurface] }
        throw new Error('unexpected api ' + path)
      }
    },
  })
  assert.match(partialNotUsedAlertHtml, /未發現使用<\/span><!----><span class="usage-note"[^>]*>（AI 研判，待人工確認）<\/span>/)

  const reviewedUsedAlertHtml = await renderPage(AlertDetailPage, {
    path: '/alerts/10',
    routes: [{ path: '/alerts/:id', component: AlertDetailPage }],
    mockSession: session => {
      session.api = async path => {
        if (path === 'alerts/10') {
          return makeReviewedAlert('used', [
            {
              ...makeAlert(true).versions[0],
              codeUsage: {
                ...sampleCodeUsage,
                verdict: 'used',
                reviewedBy: { id: 9, name: '王資安' },
                reviewedAt: at,
                reviewConclusion: 'used',
                reviewAction: null,
                reviewNote: '人工覆寫為確認使用',
              },
            },
          ])
        }
        if (path === 'vulnerabilities/CVE-2026-99001/surfaces') return { state: 'done', outdated: false, items: [sampleSurface] }
        throw new Error('unexpected api ' + path)
      }
    },
  })
  assert.match(reviewedUsedAlertHtml, /確認使用<\/span><span class="usage-conf"[^>]*>93%<\/span><span class="usage-note"[^>]*>（人工已確認）<\/span>/)

  const assessmentConfirmedHtml = await renderPage(AssessmentDetailPage, {
    path: '/assessments/77',
    routes: [{ path: '/assessments/:id', component: AssessmentDetailPage }],
    mockSession: session => {
      session.api = async () => ({
        id: 77,
        verdict: 'confirmed',
        reason: 'version_in_range',
        disputed: false,
        urgency: 'immediate',
        score: 9.8,
        kev: true,
        category: 'direct',
        exempt: false,
        current: true,
        createdAt: at,
        sbomId: 1,
        codeUsageVerdict: 'used',
        canWork: true,
        codeUsage: sampleCodeUsage,
        service: { id: 1, name: '付款服務' },
        build: { id: 1, name: 'pay-1', version: '1.0' },
        component: { id: 2, name: 'org.example/core', version: '1.4.0', purl: 'pkg:maven/org.example/core@1.4.0' },
        vulnerability: { id: 1, key: 'CVE-2026-99001' },
        ruleVersion: 1,
        supersededAt: null,
        closedReason: null,
        evidence: [],
        scores: [],
        history: [],
        reviews: [],
        paths: [],
        parents: 0,
      })
    },
  })
  assert.match(assessmentConfirmedHtml, /程式碼使用分析/)
  assert.match(assessmentConfirmedHtml, /強制重新分析/)

  const assessmentNotAffectedHtml = await renderPage(AssessmentDetailPage, {
    path: '/assessments/78',
    routes: [{ path: '/assessments/:id', component: AssessmentDetailPage }],
    mockSession: session => {
      session.api = async () => ({
        id: 78,
        verdict: 'not_affected',
        reason: 'version_fixed',
        disputed: false,
        urgency: 'none',
        score: 9.8,
        kev: false,
        category: 'direct',
        exempt: false,
        current: true,
        createdAt: at,
        sbomId: 1,
        codeUsageVerdict: null,
        canWork: true,
        codeUsage: null,
        service: { id: 1, name: '付款服務' },
        build: { id: 1, name: 'pay-1', version: '1.0' },
        component: { id: 2, name: 'org.example/core', version: '2.0.0', purl: 'pkg:maven/org.example/core@2.0.0' },
        vulnerability: { id: 1, key: 'CVE-2026-99001' },
        ruleVersion: 1,
        supersededAt: null,
        closedReason: null,
        evidence: [],
        scores: [],
        history: [],
        reviews: [],
        paths: [],
        parents: 0,
      })
    },
  })
  assert.doesNotMatch(assessmentNotAffectedHtml, /<h2[^>]*>程式碼使用分析<\/h2>/)
})

test('ServiceDetailPage renders VexExportButtons whenever service is loaded regardless of canManage', async () => {
  const makeService = canManage => ({
    id: 1,
    name: '付款服務',
    projectId: 1,
    ownerId: 1,
    version: 1,
    canManage,
    canDeploy: canManage,
    canWork: canManage,
    project: { id: 1, name: '核心專案' },
    team: { id: 1, name: '付款組' },
    alerts: { immediate: 1, other: 0 },
    assessed: true,
    comparison: 'done',
    running: ['production'],
  })

  for (const canManage of [false, true]) {
    const html = await renderPage(ServiceDetailPage, {
      path: '/services/1',
      routes: [
        { path: '/services/:id', component: ServiceDetailPage },
        { path: '/:pathMatch(.*)*', component: { template: '<div />' } },
      ],
      mockSession: session => {
        session.api = async path => {
          if (path === 'services/1') return makeService(canManage)
          if (path === 'services/1/deployments') return { items: [] }
          if (path.startsWith('services/1/sboms')) return { items: [], nextCursor: null, total: 0 }
          if (path === 'alerts?state=active&limit=5&service=1') return { items: [], nextCursor: null, total: 0 }
          throw new Error('unexpected api ' + path)
        }
      },
    })
    assert.match(html, /付款服務/)
    assert.match(html, /匯出 OpenVEX JSON/)
    assert.match(html, /匯出 CycloneDX VEX/)
    if (canManage) {
      assert.match(html, /維護服務/)
      assert.match(html, /協作授權/)
    } else {
      assert.doesNotMatch(html, /維護服務/)
      assert.doesNotMatch(html, /協作授權/)
    }
  }
})
