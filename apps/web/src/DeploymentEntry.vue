<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { computed, onMounted, ref, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Sbom } from './inventory'
import { t } from './i18n'

type Row = { key: number; buildId: string; count: number | '' }
const { serviceId, environments } = defineProps<{ serviceId: number; environments: string[] }>()
const emit = defineEmits<{ saved: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const notice = shallowRef('')
const environment = shallowRef('')
const observed = shallowRef('')
const complete = shallowRef(false)
const evidence = shallowRef('')
const rows = ref<Row[]>([])
const inventories = shallowRef<Sbom[]>([])
const builds = computed(() => [...new Map(inventories.value.map(s => [s.build.name, s.build])).values()])
let rowKey = 0
let key = crypto.randomUUID()

// The control works in local time without a zone.
const local = (date: Date) => new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
const latest = shallowRef('')
function addRow() {
  rows.value.push({ key: ++rowKey, buildId: '', count: '' })
}
function reset() {
  latest.value = observed.value = local(new Date())
  complete.value = false
  evidence.value = ''
  rows.value = []
  addRow()
}
function changed() {
  key = crypto.randomUUID()
  notice.value = ''
}
function send() {
  run(async () => {
    const members = rows.value.map(r => ({ buildId: r.buildId, count: Number(r.count) }))
    if (!members.length && !complete.value) throw Error(t('assets.listAtLeastOneVersion'))
    await session.api('services/' + serviceId + '/deployments/manual', 'POST', {
      environment: environment.value, observedAt: new Date(observed.value).toISOString(), complete: complete.value,
      evidence: evidence.value, members,
    }, undefined, key)
    key = crypto.randomUUID()
    reset()
    notice.value = t('assets.deploymentRecorded')
    emit('saved')
  })
}
reset()
onMounted(async () => {
  // Suggestions only. The form also works without them.
  inventories.value = await session.list<Sbom>('services/' + serviceId + '/sboms').catch(() => [])
})
</script>

<template>
  <section class="ds-panel">
    <h2 id="entry">{{ t('assets.recordADeployment') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />
    <form aria-labelledby="entry" @submit.prevent="send" @input="changed">
      <label>{{ t('assets.environment') }}<input v-model.trim="environment" list="environments" maxlength="160" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" required /></label>
      <datalist id="environments"><option v-for="name in environments" :key="name" :value="name" /></datalist>
      <label>{{ t('assets.observedAt') }}<input v-model="observed" type="datetime-local" :max="latest" required @focus="latest = local(new Date())" /></label>
      <fieldset>
        <legend>{{ t('assets.versionsRunningAtThatTime') }}</legend>
        <div v-for="(row, index) in rows" :key="row.key" class="row member">
          <label>{{ t('assets.buildId') }}<input v-model.trim="row.buildId" list="builds" maxlength="160" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" required /></label>
          <label>{{ t('assets.instances') }}<input v-model.number="row.count" type="number" min="0" max="1000000" inputmode="numeric" aria-describedby="count-help" required /></label>
          <button type="button" class="quiet" :aria-label="t('assets.removeRow', { index: index + 1 })" @click="rows.splice(index, 1); changed()">{{ t('common.remove') }}</button>
        </div>
        <datalist id="builds"><option v-for="b in builds" :key="b.id" :value="b.name">{{ t('assets.version5', { version: b.version }) }}</option></datalist>
        <small id="count-help">{{ t('assets.enter0IfThisVersion') }}</small>
        <div><button type="button" class="quiet" @click="addRow(); changed()">{{ t('assets.addVersion') }}</button></div>
      </fieldset>
      <label><input v-model="complete" type="checkbox" aria-describedby="complete-help" /> {{ t('assets.theseAreAllVersionsIn') }}</label>
      <small id="complete-help">{{ t('assets.whenSelectedVersionsNotListed') }}</small>
      <label>{{ t('assets.evidenceAndHowItWas') }}<textarea v-model.trim="evidence" rows="2" maxlength="1000" required></textarea></label>
      <div><button class="primary" :disabled="busy">{{ t('assets.recordDeployment') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
.member { align-items: end; }
.member label { flex: 1 1 10rem; }
</style>
