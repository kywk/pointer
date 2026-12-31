<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { day, reasonOf, runStates, sourceKinds, time } from './labels'
import SourceEditor from './SourceEditor.vue'
import TrustReviews from './TrustReviews.vue'
import { t } from './i18n'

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
    notice.value = t('intelligence.updating', { sourceName: source.name })
    const { jobId } = await session.start('sources/' + source.id + '/sync', crypto.randomUUID())
    const job = await session.finished(jobId)
    notice.value = t('intelligence.update', { sourceName: source.name, state: runStates[job.state], errorCode: job.errorCode ? t('intelligence.reasonof', { reasonOf: reasonOf(job.errorCode) }) : '' })
    await load()
  })
}
function showRuns(source: Source) {
  if (history.value?.id === source.id) history.value = undefined
  else run(async () => {
    history.value = { id: source.id, runs: (await session.api<{ items: Run[] }>('sources/' + source.id + '/runs?limit=10')).items }
  })
}
const counts = (r: Run) => t('intelligence.addedRevisedUnchangedRejected', { added: r.added, revised: r.revised, unchanged: r.unchanged, rejected: r.rejected })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('intelligence.intelSources') }}</h1>
    <button v-if="session.admin" type="button" :class="{ primary: !editing }" @click="editing = {}">{{ t('intelligence.addSource') }}</button></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <p v-if="notice" role="status">{{ notice }}</p>
  <SourceEditor v-if="editing" :key="editing.source?.id" :source="editing.source" :trust="editing.trust" @saved="saved" @close="editing = undefined" />
  <TrustReviews v-if="session.admin || session.security" :key="reviews" @decided="run(load)" />
  <section class="ds-panel">
    <p v-if="!busy && !sources.length">{{ t('intelligence.noSourcesYet') }}</p>
    <article v-for="s in sources" :key="s.id" class="record">
      <div class="row spread">
        <div><strong>{{ s.name }}</strong> <span class="ds-status">{{ t('intelligence.level5', { trust: s.trust }) }}</span>
          <span v-if="s.offline" class="ds-status">{{ t('intelligence.offlineImport') }}</span><span v-else-if="!s.enabled" class="ds-status">{{ t('intelligence.disabled') }}</span><span v-if="s.overdue" class="ds-status" data-tone="danger">{{ t('intelligence.updateOverdue') }}</span>
          <span v-if="s.pendingReview" class="ds-status">{{ t('intelligence.levelUnderReview') }}</span>
          <div class="muted">{{ sourceKinds[s.kind] }} · <template v-if="!s.offline">{{ t('intelligence.everyMinute', { intervalMinutes: s.intervalMinutes }) }}</template>{{ s.url }}</div></div>
        <div class="row">
          <button type="button" class="quiet" :disabled="busy" @click="showRuns(s)">{{ t('intelligence.updateHistory') }}</button>
          <button v-if="session.admin && s.enabled" type="button" class="quiet" :disabled="busy" @click="sync(s)">{{ t('intelligence.updateNow') }}</button>
          <button v-if="session.admin" type="button" class="quiet" @click="editing = { source: s }">{{ t('intelligence.changeSchedule2') }}</button>
          <button v-if="(session.admin || session.security) && !s.pendingReview" type="button" class="quiet" @click="editing = { source: s, trust: true }">{{ t('intelligence.requestLevelChange') }}</button>
        </div>
      </div>
      <p v-if="s.gap">{{ t('intelligence.changesFromToMayBe', { from: time(s.gap.from), to: time(s.gap.to) }) }}</p>
      <dl class="facts">
        <template v-if="s.offline">
          <div><dt>{{ t('intelligence.importedAt') }}</dt><dd>{{ time(s.importedAt) }}</dd></div>
          <div><dt>{{ t('intelligence.readByConnectedHostAt') }}</dt><dd>{{ time(s.collectedAt) }}</dd></div>
        </template>
        <template v-else>
        <div><dt>{{ t('intelligence.lastSuccess') }}</dt><dd>{{ time(s.lastSuccess) }}</dd></div>
        <div><dt>{{ t('intelligence.lastAttempt') }}</dt><dd>{{ time(s.lastAttempt) }}</dd></div>
        <div><dt>{{ t('intelligence.failuresInARow') }}</dt><dd>{{ t('intelligence.failures', { failures: s.failures }) }}</dd></div>
        </template>
        <div><dt>{{ t('intelligence.coverage') }}</dt><dd>{{ s.coveredTo ? t('intelligence.to', { coveredFrom: day(s.coveredFrom), coveredTo: time(s.coveredTo) }) : t('intelligence.noDataYet') }}</dd></div>
        <div v-if="s.progress"><dt>{{ t('intelligence.initialLoad') }}</dt><dd><progress :value="s.progress.done" :max="s.progress.total" :aria-label="t('intelligence.initialLoadProgress')"></progress> {{ s.progress.done }} / {{ s.progress.total }}</dd></div>
        <div v-if="s.lastRun"><dt>{{ t('intelligence.lastResult') }}</dt><dd>{{ runStates[s.lastRun.state] }}<template v-if="s.lastRun.errorCode">{{ t('intelligence.reasonof', { reasonOf: reasonOf(s.lastRun.errorCode) }) }}</template>{{ t('intelligence.counts', { counts: counts(s.lastRun) }) }}</dd></div>
      </dl>
      <ol v-if="history?.id === s.id" class="runs">
        <li v-for="r in history.runs" :key="r.id">{{ t('intelligence.startedatStateCounts', { startedAt: time(r.startedAt), state: runStates[r.state], counts: counts(r) }) }}
          <template v-if="r.errorCode">{{ t('intelligence.reasonof', { reasonOf: reasonOf(r.errorCode) }) }}</template>
          <div v-if="r.rejectedIds.length" class="muted">{{ t('intelligence.rejected', { list: r.rejectedIds.join(t('common.separator')) }) }}</div></li>
        <li v-if="!history.runs.length">{{ t('intelligence.noUpdatesYet') }}</li>
      </ol>
    </article>
  </section>
</template>

<style scoped>
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(14rem, 100%), 1fr)); gap: .5rem 1.5rem; margin: .8rem 0 0; }
.runs { margin: .8rem 0 0; padding-left: 1.4rem; font-size: 13px; }
</style>
