<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { day, reasonOf, runStates, sourceKinds, time } from './labels'
import SourceEditor from './SourceEditor.vue'
import TrustReviews from './TrustReviews.vue'

type Run = {
  id: number; state: string; startedAt: string; finishedAt: string | null
  added: number; revised: number; unchanged: number; rejected: number; rejectedIds: string[]; errorCode: string | null
}
export type Source = {
  id: number; name: string; kind: string; url: string; redirectHosts: string[]; trust: string; enabled: boolean
  intervalMinutes: number; version: number; overdue: boolean; nextRun: string | null; lastAttempt: string | null
  offline: boolean; importedAt: string | null; collectedAt: string | null; lastSuccess: string | null; coveredFrom: string | null; coveredTo: string | null; failures: number
  progress: { done: number; total: number } | null; gap: { from: string; to: string } | null; lastRun: Run | null; pendingReview: number | null
}
const session = useSession()
const { run, busy, error } = useTask()
const sources = shallowRef<Source[]>([])
const editing = shallowRef<{ source?: Source; trust?: boolean }>()
const history = shallowRef<{ id: number; runs: Run[] }>()
const notice = shallowRef('')
const reviews = shallowRef(0)

async function load() {
  sources.value = await session.list('sources')
}
onMounted(() => run(load))
function saved() {
  editing.value = undefined
  reviews.value++
  run(load)
}
function sync(source: Source) {
  run(async () => {
    notice.value = source.name + ' 更新中…'
    const { jobId } = await session.start('sources/' + source.id + '/sync', crypto.randomUUID())
    const job = await session.finished(jobId)
    notice.value = source.name + ' 更新' + runStates[job.state] + (job.errorCode ? '，' + reasonOf(job.errorCode) : '')
    await load()
  })
}
function showRuns(source: Source) {
  if (history.value?.id === source.id) history.value = undefined
  else run(async () => {
    history.value = { id: source.id, runs: (await session.api<{ items: Run[] }>('sources/' + source.id + '/runs?limit=10')).items }
  })
}
const counts = (r: Run) => `新增 ${r.added}、修訂 ${r.revised}、未變 ${r.unchanged}、拒收 ${r.rejected}`
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">情資來源</h1>
    <button v-if="session.admin" type="button" :class="{ primary: !editing }" @click="editing = {}">新增來源</button></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <p v-if="notice" role="status">{{ notice }}</p>
  <SourceEditor v-if="editing" :key="editing.source?.id" :source="editing.source" :trust="editing.trust" @saved="saved" @close="editing = undefined" />
  <TrustReviews v-if="session.admin || session.security" :key="reviews" @decided="run(load)" />
  <section class="ds-panel">
    <p v-if="!busy && !sources.length">尚未設定來源。</p>
    <article v-for="s in sources" :key="s.id" class="record">
      <div class="row spread">
        <div><strong>{{ s.name }}</strong> <span class="ds-status">{{ s.trust }} 級</span>
          <span v-if="s.offline" class="ds-status">離線匯入</span><span v-else-if="!s.enabled" class="ds-status">已停用</span><span v-if="s.overdue" class="ds-status" data-tone="danger">更新逾期</span>
          <span v-if="s.pendingReview" class="ds-status">等級待審</span>
          <div class="muted">{{ sourceKinds[s.kind] }} · <template v-if="!s.offline">每 {{ s.intervalMinutes }} 分鐘 · </template>{{ s.url }}</div></div>
        <div class="row">
          <button type="button" class="quiet" :disabled="busy" @click="showRuns(s)">更新紀錄</button>
          <button v-if="session.admin && s.enabled" type="button" class="quiet" :disabled="busy" @click="sync(s)">立即更新</button>
          <button v-if="session.admin" type="button" class="quiet" @click="editing = { source: s }">調整排程</button>
          <button v-if="(session.admin || session.security) && !s.pendingReview" type="button" class="quiet" @click="editing = { source: s, trust: true }">申請調整等級</button>
        </div>
      </div>
      <p v-if="s.gap">{{ time(s.gap.from) }} 至 {{ time(s.gap.to) }} 的變更可能漏收。
        補救步驟：停用來源 → 匯入涵蓋該期間的離線情資包 → 重新啟用。</p>
      <dl class="facts">
        <template v-if="s.offline">
          <div><dt>匯入時間</dt><dd>{{ time(s.importedAt) }}</dd></div>
          <div><dt>連網主機讀取時間</dt><dd>{{ time(s.collectedAt) }}</dd></div>
        </template>
        <template v-else>
        <div><dt>最後成功</dt><dd>{{ time(s.lastSuccess) }}</dd></div>
        <div><dt>最近嘗試</dt><dd>{{ time(s.lastAttempt) }}</dd></div>
        <div><dt>連續失敗</dt><dd>{{ s.failures }} 次</dd></div>
        </template>
        <div><dt>涵蓋範圍</dt><dd>{{ s.coveredTo ? day(s.coveredFrom) + ' 至 ' + time(s.coveredTo) : '尚無資料' }}</dd></div>
        <div v-if="s.progress"><dt>首次載入</dt><dd><progress :value="s.progress.done" :max="s.progress.total" aria-label="首次載入進度"></progress> {{ s.progress.done }} / {{ s.progress.total }}</dd></div>
        <div v-if="s.lastRun"><dt>最近結果</dt><dd>{{ runStates[s.lastRun.state] }}<template v-if="s.lastRun.errorCode">，{{ reasonOf(s.lastRun.errorCode) }}</template>。{{ counts(s.lastRun) }}</dd></div>
      </dl>
      <ol v-if="history?.id === s.id" class="runs">
        <li v-for="r in history.runs" :key="r.id">{{ time(r.startedAt) }} {{ runStates[r.state] }}，{{ counts(r) }}
          <template v-if="r.errorCode">，{{ reasonOf(r.errorCode) }}</template>
          <div v-if="r.rejectedIds.length" class="muted">拒收 {{ r.rejectedIds.join('、') }}</div></li>
        <li v-if="!history.runs.length">尚無更新紀錄。</li>
      </ol>
    </article>
  </section>
</template>

<style scoped>
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(14rem, 100%), 1fr)); gap: .5rem 1.5rem; margin: .8rem 0 0; }
.runs { margin: .8rem 0 0; padding-left: 1.4rem; font-size: 13px; }
</style>
