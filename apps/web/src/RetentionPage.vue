<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { onMounted, reactive, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { runStates, time } from './labels'
import { keptReasons, limits, removedText, type Limits, type Retention } from './recovery'
import HoldList from './HoldList.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const session = useSession()
const { run, busy, error } = useTask()
const current = shallowRef<Retention>()
const form = reactive<Limits>({ inventories: 0, articles: 0, digests: 0, alerts: 0, audit: 0, notifications: 0, runs: 0 })
const sources = shallowRef<Retention['sources']>([])
const notice = shallowRef('')
const progress = shallowRef('')
async function load() {
  const next = await session.api<Retention>('admin/retention')
  for (const { name } of limits) form[name] = next[name]
  sources.value = next.sources.map(s => ({ ...s }))
  current.value = next
}
onMounted(() => run(load))
function save() {
  run(async () => {
    notice.value = ''
    await session.api('admin/retention', 'PUT', { version: current.value?.version, ...form, sources: sources.value.map(s => ({ id: s.id, articles: s.articles || null })) })
    await load()
    notice.value = t('administration.savedTheNewPeriodsApply')
  })
}
async function clean() {
  if (!(await confirmAction({ title: t('administration.cleanUpExpiredDataNow'), message: t('administration.cleanUpNowUsingThe'), confirmText: t('administration.cleanUpNow') }))) return
  run(async () => {
    notice.value = ''
    progress.value = t('administration.cleaningUp')
    try {
      const { jobId } = await session.start('admin/retention/runs', crypto.randomUUID())
      const job = await session.finished(jobId)
      if (job.state !== 'succeeded') throw Error(t('administration.theCleanupDidNotFinish'))
      progress.value = ''
      notice.value = t('administration.cleanupComplete')
    } catch (e) {
      progress.value = ''
      notice.value = ''
      throw e
    } finally {
      await load()
    }
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.dataRetention') }}</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!current" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <p v-if="progress" role="status">{{ progress }}</p>
  <SuccessNotice v-model="notice" />
  <section v-if="current" class="ds-panel" aria-labelledby="limits">
    <form @submit.prevent="save">
      <h2 id="limits">{{ t('administration.retentionPeriodsInDays') }}</h2>
      <p class="muted">{{ t('administration.pointerRemovesDataPastIts') }}</p>
      <fieldset :disabled="!session.admin || busy" class="plain">
        <div class="grid"><label v-for="l in limits" :key="l.name">{{ l.label }}<input v-model.number="form[l.name]" type="number" :min="l.min" max="36500" required></label></div>
        <details v-if="sources.length"><summary>{{ t('administration.daysToKeepArticleText') }}</summary>
          <p class="muted">{{ t('administration.fillThisInWhenThe') }}</p>
          <div class="grid"><label v-for="s in sources" :key="s.id">{{ s.name }}<input v-model.number="s.articles" type="number" min="1" :max="form.digests"></label></div></details>
        <div v-if="session.admin" class="row"><button class="primary">{{ t('administration.save') }}</button><button type="button" class="quiet" @click="clean">{{ t('administration.cleanUpNow') }}</button></div>
      </fieldset>
    </form>
    <p>{{ t('administration.nextCleanup', { nextRun: time(current.nextRun) }) }}</p>
    <p v-if="current.last">{{ t('administration.lastCleanup', { state: runStates[current.last.state], finishedAt: time(current.last.finishedAt) }) }}<template v-if="current.last.result">{{ t('administration.removedtext', { removedText: removedText(current.last.result) }) }}</template>
      <template v-if="current.last.result && Object.keys(current.last.result.kept).length">{{ t('administration.expiredSBOMsThatWereKept') }}<span v-for="(n, why) in current.last.result.kept" :key="why" class="ds-status">{{ keptReasons[why] }} {{ n }}</span></template></p>
  </section>
  <HoldList v-if="session.security" />
</template>
