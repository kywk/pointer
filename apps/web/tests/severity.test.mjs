import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createServer } from 'vite'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())

const { severityTier, isImmediate } = await vite.ssrLoadModule('/src/severity.ts')
const { severities, severityOf } = await vite.ssrLoadModule('/src/reading.ts')
const { reasonText } = await vite.ssrLoadModule('/src/assessment.ts')
const { blockerText } = await vite.ssrLoadModule('/src/alert.ts')
const { versionVerdicts } = await vite.ssrLoadModule('/src/exposure.ts')
const { titleOf } = await vite.ssrLoadModule('/src/notification.ts')
const SeverityBadge = (await vite.ssrLoadModule('/src/SeverityBadge.vue')).default

test('severityTier maps CVSS scores to unified 4 tiers and unscored', () => {
  assert.deepEqual(severityTier(0.1), { key: 'low', label: '輕', text: 'CVSS 0.1 · 輕' })
  assert.deepEqual(severityTier(3.9), { key: 'low', label: '輕', text: 'CVSS 3.9 · 輕' })
  assert.deepEqual(severityTier(4.0), { key: 'medium', label: '中', text: 'CVSS 4.0 · 中' })
  assert.deepEqual(severityTier(6.9), { key: 'medium', label: '中', text: 'CVSS 6.9 · 中' })
  assert.deepEqual(severityTier(7.0), { key: 'high', label: '重', text: 'CVSS 7.0 · 重' })
  assert.deepEqual(severityTier(8.9), { key: 'high', label: '重', text: 'CVSS 8.9 · 重' })
  assert.deepEqual(severityTier(9.0), { key: 'critical', label: '嚴重', text: 'CVSS 9.0 · 嚴重' })
  assert.deepEqual(severityTier(10.0), { key: 'critical', label: '嚴重', text: 'CVSS 10.0 · 嚴重' })
  assert.deepEqual(severityTier(null), { key: 'unscored', label: '未評分', text: 'CVSS 未評分' })
  assert.deepEqual(severityTier(0), { key: 'unscored', label: '未評分', text: 'CVSS 未評分' })
  assert.deepEqual(severityTier(Number.NaN), { key: 'unscored', label: '未評分', text: 'CVSS 未評分' })
})

test('isImmediate triggers on critical score or KEV including unscored', () => {
  assert.equal(isImmediate(9.0, false), true)
  assert.equal(isImmediate(8.9, false), false)
  assert.equal(isImmediate(null, true), true)
  assert.equal(isImmediate(null, false), false)
})

test('reading, notification, and unlisted_version labels use v2 terminology', () => {
  assert.deepEqual(severities, {
    critical: '嚴重（9.0 以上）',
    high: '重以上（7.0 起）',
    medium: '中以上（4.0 起）',
    low: '輕以上（有評分）',
  })
  assert.equal(severityOf(9.2), '嚴重')
  assert.equal(severityOf(7.0), '重')
  assert.equal(severityOf(4.5), '中')
  assert.equal(severityOf(2.1), '輕')
  assert.equal(severityOf(null), '未評分')

  assert.equal(reasonText('unlisted_version'), '公告未涵蓋此版本，版本範圍不明（未知）')
  assert.ok(blockerText({ code: 'unlisted_version', builds: ['b16'] }, 'production').includes('版本範圍不明（未知）'))
  assert.equal(versionVerdicts.unknown, '版本範圍不明（未知）')

  const baseNotice = {
    id: 1, kind: 'alert', urgency: 'immediate', hours: null, since: null, until: null,
    source: null, channel: null, watchlist: null, items: null, held: null, createdAt: '2026-12-28T00:00:00Z',
  }
  assert.equal(titleOf({ ...baseNotice, vulnerability: { id: 1, key: 'CVE-2026-94002' }, score: 9.0, kev: false }), 'CVE-2026-94002（CVSS 9.0 · 嚴重）')
  assert.equal(titleOf({ ...baseNotice, vulnerability: { id: 1, key: 'CVE-2026-94003' }, score: null, kev: true }), 'CVE-2026-94003（已遭利用，CVSS 未評分）')
  assert.equal(titleOf({ ...baseNotice, kind: 'reminder', vulnerability: { id: 1, key: 'CVE-2026-94004' }, score: null, kev: false }), '再次提醒 CVE-2026-94004')
})

test('SeverityBadge renders immediate, KEV, tier, and unscored tags cleanly', async () => {
  const render = props => renderToString(createSSRApp(SeverityBadge, props))
  const criticalHtml = await render({ score: 9.8, kev: false })
  assert.match(criticalHtml, /立即處理/)
  assert.match(criticalHtml, /CVSS 9\.8 · 嚴重/)
  assert.match(criticalHtml, /tier-critical/)

  const kevUnscoredHtml = await render({ score: null, kev: true })
  assert.match(kevUnscoredHtml, /立即處理/)
  assert.match(kevUnscoredHtml, /已遭利用/)
  assert.match(kevUnscoredHtml, /CVSS 未評分/)
  assert.match(kevUnscoredHtml, /tier-unscored/)

  const closedHtml = await render({ score: 9.1, kev: true, urgency: 'immediate', closed: true })
  assert.doesNotMatch(closedHtml, /立即處理/)
  assert.match(closedHtml, /已遭利用/)
  assert.match(closedHtml, /CVSS 9\.1 · 嚴重/)
})
