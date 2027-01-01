import assert from 'node:assert/strict'
import { test } from 'node:test'
import { load } from './vite.mjs'

const { messageOf, useTask } = await load('useTask.ts')
const { locale, setLocale } = await load('i18n/index.ts')
const { spanText } = await load('spans.ts')
const { refusalOf } = await load('bundle.ts')
const { conflictText, stateText, gapText: deployGapText, kindText } = await load('deployment.ts')
const { providerReason, dayName } = await load('digest.ts')
const { removedText } = await load('recovery.ts')
const { ticksFor } = await load('chart.ts')
const { kindNames } = await load('organization.ts')
const { gapText: inventoryGapText } = await load('inventory.ts')
const { actionText, blockerText } = await load('alert.ts')
const { reasonText } = await load('assessment.ts')
const { confirmAction, registerConfirmHost, settleConfirm, activeConfirm } = await load('confirm.ts')

test('confirmAction resolves via mounted dialog host and cleans up on unmount', async () => {
  registerConfirmHost(true)
  const p = confirmAction({ title: '測試', message: '確認執行？' })
  assert.equal(activeConfirm.value?.message, '確認執行？')
  settleConfirm(true)
  assert.equal(await p, true)
  assert.equal(activeConfirm.value, null)

  const p2 = confirmAction('第二次確認')
  registerConfirmHost(false)
  assert.equal(await p2, false)
})

test('useTask guards double submit, maps TypeError to network message, and clears previous error', async () => {
  assert.equal(messageOf(new TypeError('Failed to fetch')), '無法連線，請稍後再試。')
  assert.equal(messageOf(new Error('權限不足')), '權限不足')
  assert.equal(messageOf('unexpected'), '無法連線，請稍後再試。')

  const task = useTask()
  let calls = 0
  let release
  const p1 = task.run(() => new Promise(resolve => {
    calls++
    release = resolve
  }))
  const p2 = task.run(async () => { calls++ })
  assert.equal(task.busy.value, true)
  release()
  await Promise.all([p1, p2])
  assert.equal(calls, 1)
  assert.equal(task.busy.value, false)

  await task.run(async () => { throw new Error('操作失敗') })
  assert.equal(task.error.value, '操作失敗')
  await task.run(async () => {})
  assert.equal(task.error.value, '')
})

test('spanText formats exact, lower/upper bounds, zero-from, and fallback ranges', () => {
  assert.equal(spanText({ exact: '1.2.3', status: 'affected' }), '1.2.3 受影響')
  assert.equal(spanText({ from: '1.0.0', before: '1.5.0', status: 'affected' }), '1.0.0 起，早於 1.5.0 受影響')
  assert.equal(spanText({ after: '2.0.0', through: '2.4.0', status: 'unaffected' }), '晚於 2.0.0，至 2.4.0 止 不受影響')
  assert.equal(spanText({ from: '0', before: '3.0.0', status: 'affected' }), '早於 3.0.0 受影響')
  assert.equal(spanText({ status: 'affected' }), '所有版本 受影響')
})

test('bundle refusalOf returns actionable zh-TW messages for all error codes', () => {
  const base = { detail: { base: 2, present: 1, source: 'NVD', document: 'CVE-1', fingerprint: 'ABCD' } }
  assert.match(refusalOf({ ...base, errorCode: 'missing_base' }), /--base 1/)
  assert.match(refusalOf({ detail: {}, errorCode: 'missing_base' }), /完整包/)
  assert.match(refusalOf({ ...base, errorCode: 'untrusted_signer' }), /ABCD/)
  assert.match(refusalOf({ ...base, errorCode: 'bundle_format' }), /CVE-1/)
  assert.match(refusalOf({ detail: {}, errorCode: 'unknown_code' }), /伺服器日誌/)
})

test('artifact conflicts and verification blockers follow the selected language', async t => {
  const original = locale.value
  t.after(() => setLocale(original))
  const conflict = { code: 'image_mismatch', builds: ['b1', 'b2'] }
  const blocker = { code: 'digest_mismatch', builds: ['b1'] }
  await setLocale('zh-TW')
  assert.match(conflictText(conflict), /產物識別資訊：b1、b2/)
  assert.match(blockerText(blocker, 'production'), /運行中的產物與清冊登錄的不同：b1/)
  await setLocale('en')
  assert.match(conflictText(conflict), /different artifacts: b1, b2/)
  assert.match(blockerText(blocker, 'production'), /running artifact differs from the one recorded in the SBOM: b1/)
})

test('deployment helpers format state caveats, gaps, and report kinds', () => {
  assert.match(stateText({ state: 'unconfirmed', completeAt: null, versions: [] }), /互相矛盾/)
  assert.match(stateText({ state: 'partial', completeAt: null, versions: [] }), /部分回報/)
  assert.match(stateText({ state: 'confirmed', completeAt: '2026-12-01T00:00:00Z', versions: [{ observedAt: '2026-12-02T00:00:00Z' }] }), /快照之後另有變動/)
  assert.match(stateText({ state: 'confirmed', completeAt: '2026-12-01T00:00:00Z', versions: [] }), /沒有運行中的版本/)
  assert.match(deployGapText('no_inventory'), /不能視為安全/)
  assert.equal(kindText({ action: 'deploy', complete: false }), '部署事件')
  assert.equal(kindText({ action: null, complete: true }), '完整快照')
  assert.equal(kindText({ action: null, complete: false }), '部分清單')
})

test('digest, recovery, chart, organization, inventory, alert, and assessment helpers cover edge cases', () => {
  assert.equal(providerReason(null), '')
  assert.equal(providerReason('http_502'), '供應端回應 HTTP 502')
  assert.match(providerReason('blocked_destination'), /SOURCE_INTERNAL_HOSTS/)
  assert.match(dayName('2026-12-28'), /2026/)

  assert.equal(removedText({ inventories: 0, texts: 0, articles: 0, digests: 0, alerts: 0, notifications: 0, audit: 0, runs: 0, kept: {} }), '沒有需要清除的資料')
  assert.equal(removedText({ inventories: 2, texts: 0, articles: 3, digests: 0, alerts: 1, notifications: 0, audit: 0, runs: 0, kept: {} }), '清除 2 份清冊、3 則新聞、1 件告警')

  assert.deepEqual(ticksFor(0), [0, 1])
  assert.equal(ticksFor(100)[0], 0)
  assert.ok(ticksFor(100).at(-1) >= 100)

  assert.equal(kindNames.teams, '團隊')
  assert.equal(kindNames.projects, '專案')
  assert.equal(kindNames.services, '服務')
  assert.equal(inventoryGapText({ code: 'missing_version', count: 3 }), '缺少可比對版本 3 個')

  assert.equal(actionText({ id: 1, action: 'opened', from: null, to: null, actor: null, note: null, at: '', detail: {} }), '發現確認命中')
  assert.match(reasonText('unlisted_version'), /未涵蓋/)
})
