import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createSSRApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { renderToString } from 'vue/server-renderer'
import { load } from './vite.mjs'

const {
  codeUsageFilterOptions,
  codeUsageIndividualOptions,
  codeUsageFunnelGroupOptions,
  codeUsageLabel,
  codeUsageTone,
  failureReasonText,
} = await load('codeUsage.ts')
const { actionText } = await load('alert.ts')
const { visibleSections } = await load('navigation.ts')

const CodeUsageBadge = (await load('CodeUsageBadge.vue')).default
const OverviewHealth = (await load('OverviewHealth.vue')).default
const OverviewSources = (await load('OverviewSources.vue')).default
const OverviewFunnel = (await load('OverviewFunnel.vue')).default
const OverviewSeverity = (await load('OverviewSeverity.vue')).default
const AlertLines = (await load('AlertLines.vue')).default
const AlertPage = (await load('AlertPage.vue')).default
const VulnerabilityPage = (await load('VulnerabilityPage.vue')).default
const AssessmentPage = (await load('AssessmentPage.vue')).default
const AiSettingsPage = (await load('AiSettingsPage.vue')).default
const IntegrationPage = (await load('IntegrationPage.vue')).default

async function renderWithRouter(component, props = {}, initialUrl = '/') {
  const pinia = createPinia()
  setActivePinia(pinia)
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/:pathMatch(.*)*', component: { template: '<div />' } },
    ],
  })
  await router.push(initialUrl)
  await router.isReady()
  const app = createSSRApp(component, props)
  app.use(pinia)
  app.use(router)
  return renderToString(app)
}

test('codeUsage helpers expose labels, tones, failure reasons, and filter options', () => {
  assert.equal(codeUsageLabel('used'), '確認使用')
  assert.equal(codeUsageLabel('possibly_used'), '疑似使用')
  assert.equal(codeUsageLabel('not_used'), '未發現使用')
  assert.equal(codeUsageLabel('undetermined'), '無法判定')
  assert.equal(codeUsageLabel('pending'), '分析中')
  assert.equal(codeUsageLabel(null), '尚未分析')

  assert.equal(codeUsageTone('used'), 'danger')
  assert.equal(codeUsageTone('possibly_used'), 'warn')
  assert.equal(codeUsageTone('pending'), 'warn')
  assert.equal(codeUsageTone('not_used'), 'safe')
  assert.equal(codeUsageTone('undetermined'), 'neutral')
  assert.equal(codeUsageTone(null), 'neutral')

  assert.match(failureReasonText('missing_coordinates'), /缺少原始碼座標/)
  assert.match(failureReasonText('agent_timeout'), /逾時/)

  const individual = ['used', 'possibly_used', 'not_used', 'undetermined', 'pending', 'unanalyzed']
  assert.deepEqual(codeUsageIndividualOptions.map(o => o.value), individual)
  assert.deepEqual(
    codeUsageFunnelGroupOptions.map(o => o.value),
    ['used,possibly_used', 'not_used,undetermined,pending,unanalyzed'],
  )
  assert.deepEqual(codeUsageFilterOptions.map(o => o.value), [...individual, ...codeUsageFunnelGroupOptions.map(o => o.value)])
})

test('CodeUsageBadge renders verdicts, confidence, and review suffix cleanly', async () => {
  const render = props => renderToString(createSSRApp(CodeUsageBadge, props))

  const usedHtml = await render({ verdict: 'used', confidence: 0.92 })
  assert.match(usedHtml, /確認使用/)
  assert.match(usedHtml, /92%/)
  assert.match(usedHtml, /tone-danger/)

  const unreviewedNotUsed = await render({ verdict: 'not_used', confidence: 0.85, reviewed: false })
  assert.match(unreviewedNotUsed, /未發現使用/)
  assert.match(unreviewedNotUsed, /85%/)
  assert.match(unreviewedNotUsed, /AI 研判，待人工確認/)
  assert.match(unreviewedNotUsed, /tone-safe/)

  const reviewedNotUsed = await render({ verdict: 'not_used', reviewed: true })
  assert.match(reviewedNotUsed, /人工已確認/)

  const unanalyzed = await render({ verdict: null })
  assert.match(unanalyzed, /尚未分析/)
  assert.match(unanalyzed, /tone-neutral/)
})

test('OverviewHealth renders single-line healthy bar and expanded warning banner with exact selectors', async () => {
  const baseSources = {
    enabled: 2,
    failing: 0,
    overdue: [],
    latest: '2026-12-28T01:00:00Z',
    offline: 0,
    imported: null,
    collected: null,
  }
  const healthyHtml = await renderWithRouter(OverviewHealth, {
    health: { status: 'healthy', agentMode: 'webhook', agentUndetermined: 0, agentFailed: 0, issues: [] },
    inventory: { services: 3, missing: 0, incomplete: 0, assessed: true, comparison: 'done', items: [] },
    sources: baseSources,
  })
  assert.match(healthyHtml, /系統健康/)
  assert.doesNotMatch(healthyHtml, /class="warning/)
  assert.doesNotMatch(healthyHtml, /公司風險尚未評估/)

  const missingHtml = await renderWithRouter(OverviewHealth, {
    health: {
      status: 'warning',
      agentMode: 'off',
      agentUndetermined: 1,
      agentFailed: 0,
      issues: [
        { kind: 'comparison', severity: 'warning', code: 'comparison_missing', message: '尚未匯入軟體清冊。', target: '/services' },
        { kind: 'agent', severity: 'warning', code: 'agent_undetermined', params: { count: 1 }, message: '有 1 筆無法判定。', target: '/assessments?codeUsage=undetermined' },
      ],
    },
    inventory: { services: 2, missing: 2, incomplete: 0, assessed: false, comparison: 'missing', items: [] },
    sources: {
      ...baseSources,
      overdue: [{ id: 9, name: '情報已遭利用', lastSuccess: '2026-12-26T00:00:00Z', failures: 2 }],
    },
  })
  assert.match(missingHtml, /<strong[^>]*>公司風險尚未評估。<\/strong>/)
  assert.match(missingHtml, /href="\/services"/)
  assert.match(missingHtml, /href="\/assessments\?codeUsage=undetermined"/)
  assert.match(missingHtml, /情報已遭利用 上次成功 /)
  assert.match(missingHtml, /連續失敗 2 次/)
  assert.doesNotMatch(missingHtml, /offline-note/)

  const offlineHealthyHtml = await renderWithRouter(OverviewHealth, {
    health: { status: 'healthy', agentMode: 'off', agentUndetermined: 0, agentFailed: 0, issues: [] },
    inventory: { services: 3, missing: 0, incomplete: 0, assessed: true, comparison: 'done', items: [] },
    sources: {
      ...baseSources,
      enabled: 0,
      latest: null,
      offline: 3,
      imported: '2026-12-28T02:00:00Z',
    },
  })
  assert.match(offlineHealthyHtml, /系統健康/)
  assert.match(offlineHealthyHtml, /情資來源正常（3 個來源由離線情資包更新，最近匯入 /)
  assert.doesNotMatch(offlineHealthyHtml, /0 個啟用/)

  const mixedHealthyHtml = await renderWithRouter(OverviewHealth, {
    health: { status: 'healthy', agentMode: 'webhook', agentUndetermined: 0, agentFailed: 0, issues: [] },
    inventory: { services: 3, missing: 0, incomplete: 0, assessed: true, comparison: 'done', items: [] },
    sources: {
      ...baseSources,
      enabled: 2,
      offline: 3,
      imported: '2026-12-28T02:00:00Z',
    },
  })
  assert.match(mixedHealthyHtml, /情資來源正常（2 個啟用、3 個來源由離線情資包更新，最近更新 /)

  const offlineWarningHtml = await renderWithRouter(OverviewHealth, {
    health: {
      status: 'warning',
      agentMode: 'off',
      agentUndetermined: 0,
      agentFailed: 0,
      issues: [{ kind: 'comparison', severity: 'warning', code: 'comparison_missing', message: '尚未匯入軟體清冊。', target: '/services' }],
    },
    inventory: { services: 2, missing: 2, incomplete: 0, assessed: false, comparison: 'missing', items: [] },
    sources: {
      ...baseSources,
      enabled: 0,
      latest: null,
      offline: 3,
      imported: '2026-12-28T02:00:00Z',
    },
  })
  assert.match(offlineWarningHtml, /class="offline-note"/)
  assert.match(offlineWarningHtml, /3 個來源由離線情資包更新，最近匯入 /)

  const sourcesHtml = await renderWithRouter(OverviewSources, {
    sources: {
      enabled: 1,
      failing: 0,
      overdue: [{ id: 9, name: '情報已遭利用', lastSuccess: '2026-12-26T00:00:00Z', failures: 2 }],
      latest: '2026-12-28T01:00:00Z',
      offline: 3,
      imported: '2026-12-28T02:00:00Z',
      collected: '2026-12-28T00:30:00Z',
    },
  })
  assert.match(sourcesHtml, /離線情資包來源：3 個/)
  assert.match(sourcesHtml, /啟用 1 個，1 個逾期/)
  assert.doesNotMatch(sourcesHtml, /個來源由離線情資包更新/)
  assert.doesNotMatch(sourcesHtml, /上次成功/)
})

test('OverviewFunnel and OverviewSeverity render clickable RouterLinks and incomplete matching warning', async () => {
  const funnelHtml = await renderWithRouter(OverviewFunnel, {
    funnel: {
      publicMajor: 12,
      versionConfirmed: 10,
      used: 2,
      possiblyUsed: 1,
      codeUsed: 3,
      notUsed: 4,
      pendingAnalysis: 3,
    },
    comparison: 'pending',
  })
  assert.match(funnelHtml, /清冊比對中/)
  assert.match(funnelHtml, /href="\/vulnerabilities\?major=true"/)
  assert.match(funnelHtml, /href="\/alerts\?state=active"/)
  assert.match(funnelHtml, /href="\/alerts\?state=active&amp;codeUsage=used,possibly_used"/)
  assert.match(funnelHtml, /href="\/alerts\?state=active&amp;codeUsage=not_used,undetermined,pending,unanalyzed"/)
  assert.match(funnelHtml, /確認使用 2 · 疑似使用 1/)

  const severityHtml = await renderWithRouter(OverviewSeverity, {
    bands: { total: 10, immediate: 3, critical: 2, high: 3, medium: 2, low: 2, unscored: 1 },
  })
  assert.match(severityHtml, /href="\/alerts\?state=active&amp;urgency=immediate"/)
  assert.match(severityHtml, /href="\/alerts\?state=active&amp;severity=critical"/)
  assert.match(severityHtml, /href="\/alerts\?state=active&amp;severity=high"/)
  assert.match(severityHtml, /href="\/alerts\?state=active&amp;severity=medium"/)
  assert.match(severityHtml, /href="\/alerts\?state=active&amp;severity=low"/)
  assert.match(severityHtml, /href="\/alerts\?state=active&amp;severity=unscored"/)
  assert.match(severityHtml, /CVSS 未評分/)
})

test('AlertLines renders SeverityBadge and CodeUsageBadge together', async () => {
  const html = await renderWithRouter(AlertLines, {
    items: [
      {
        id: 1,
        state: 'open',
        urgency: 'immediate',
        score: 9.8,
        kev: true,
        openedAt: '2026-12-25T02:15:00Z',
        closedAt: null,
        acceptedUntil: null,
        codeUsageVerdict: 'used',
        severity: 'critical',
        vulnerability: { id: 1, key: 'CVE-2026-99001' },
        service: { id: 1, name: '付款服務' },
        environment: 'production',
        assignee: null,
      },
    ],
  })
  assert.match(html, /class="mono"[^>]*>CVE-2026-99001<\/span> · 付款服務/)
  assert.match(html, /立即處理/)
  assert.match(html, /確認使用/)
})

test('AlertPage, VulnerabilityPage, and AssessmentPage expose Stage-2 and major/severity filters', async () => {
  const alertHtml = await renderWithRouter(AlertPage, {}, '/alerts?severity=critical&codeUsage=used,possibly_used')
  assert.match(alertHtml, /嚴重度/)
  assert.match(alertHtml, /程式碼使用/)
  assert.match(alertHtml, /value="used,possibly_used"/)
  assert.match(alertHtml, /value="not_used,undetermined,pending,unanalyzed"/)
  assert.match(alertHtml, /實際用到（確認＋疑似）/)
  assert.match(alertHtml, /未發現使用／待分析/)

  const vulnHtml = await renderWithRouter(VulnerabilityPage, {}, '/vulnerabilities?major=true')
  assert.match(vulnHtml, /只顯示公開重大情資/)
  assert.match(vulnHtml, /清除重大篩選/)

  const assessHtml = await renderWithRouter(AssessmentPage, {}, '/assessments?service=7&codeUsage=undetermined')
  assert.match(assessHtml, /程式碼使用/)
  assert.match(assessHtml, /清除條件/)
  assert.match(assessHtml, /href="\/assessments\?service=7"/)
})

test('alert activity text and navigation include Stage-2 code analysis admin page', async () => {
  assert.match(actionText({
    id: 1, action: 'code_usage_downgraded', from: null, to: null, actor: null, note: null, at: '', detail: {},
  }), /人工確認未使用/)

  const sysAdmin = visibleSections(admin => !admin || admin === true || admin === 'any')
  const secAdmin = visibleSections(admin => !admin || admin === 'any')
  assert.ok(sysAdmin.find(s => s.id === 'administration').pages.some(p => p.to === '/code-analysis'))
  assert.ok(!secAdmin.find(s => s.id === 'administration').pages.some(p => p.to === '/code-analysis'))

  const aiHtml = await renderWithRouter(AiSettingsPage)
  assert.match(aiHtml, /AI 助理/)

  const integrationHtml = await renderWithRouter(IntegrationPage)
  assert.match(integrationHtml, /整合憑證/)
  assert.match(integrationHtml, /新增憑證/)
})

test('weekly trend selects the latest period and exposes every count in text and a table', async () => {
  const chart = (await load('AlertTrendChart.vue')).default
  const weeks = [
    { from: '2026-01-01T00:00', to: '2026-01-07T00:00', unfinished: 4, opened: 3, closed: 1 },
    { from: '2026-01-08T00:00', to: '2026-01-14T00:00', unfinished: 0, opened: 0, closed: 4 },
  ]
  const html = await renderToString(createSSRApp(chart, { weeks }))
  assert.equal(html.match(/aria-pressed="true"/g)?.length, 1)
  assert.match(html, /<strong[^>]*>未結 0<\/strong>/)
  assert.match(html, /aria-label="[^"]*未結 4，新增 3，結案 1"/)
  assert.match(html, /<tbody[^>]*>.*1\/7.*1\/14.*<\/tbody>/)
  assert.doesNotMatch(html, /NaN|Infinity/)
})
