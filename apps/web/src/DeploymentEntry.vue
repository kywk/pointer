<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { computed, onMounted, ref, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Sbom } from './inventory'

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
    if (!members.length && !complete.value) throw Error('請至少列出一個版本，或勾選這是全部版本。')
    await session.api('services/' + serviceId + '/deployments/manual', 'POST', {
      environment: environment.value, observedAt: new Date(observed.value).toISOString(), complete: complete.value,
      evidence: evidence.value, members,
    }, undefined, key)
    key = crypto.randomUUID()
    reset()
    notice.value = '已登錄部署紀錄。'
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
  <section>
    <h2 id="entry">手動登錄部署</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />
    <form aria-labelledby="entry" @submit.prevent="send" @input="changed">
      <label>環境<input v-model.trim="environment" list="environments" maxlength="160" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" required /></label>
      <datalist id="environments"><option v-for="name in environments" :key="name" :value="name" /></datalist>
      <label>觀測時間<input v-model="observed" type="datetime-local" :max="latest" required @focus="latest = local(new Date())" /></label>
      <fieldset>
        <legend>當時運行的版本</legend>
        <div v-for="(row, index) in rows" :key="row.key" class="row member">
          <label>建置識別碼<input v-model.trim="row.buildId" list="builds" maxlength="160" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" required /></label>
          <label>執行個體數量<input v-model.number="row.count" type="number" min="0" max="1000000" inputmode="numeric" aria-describedby="count-help" required /></label>
          <button type="button" class="quiet" :aria-label="'移除第 ' + (index + 1) + ' 列'" @click="rows.splice(index, 1); changed()">移除</button>
        </div>
        <datalist id="builds"><option v-for="b in builds" :key="b.id" :value="b.name">版本 {{ b.version }}</option></datalist>
        <small id="count-help">數量填 0 表示這個版本已停止運行。</small>
        <div><button type="button" class="quiet" @click="addRow(); changed()">新增版本</button></div>
      </fieldset>
      <label><input v-model="complete" type="checkbox" aria-describedby="complete-help" /> 以上是此環境當時的全部版本</label>
      <small id="complete-help">勾選後，未列出的版本會視為已退出。與 CD 回報不一致時，會標為部署待確認。</small>
      <label>證據與查證方式<textarea v-model.trim="evidence" rows="2" maxlength="1000" required></textarea></label>
      <div><button :disabled="busy">登錄部署紀錄</button></div>
    </form>
  </section>
</template>

<style scoped>
fieldset { display: grid; gap: .8rem; margin: 0; padding: .9rem; border: 1px solid var(--rule); border-radius: .4rem; min-width: 0; }
legend { font-size: .94rem; font-weight: 550; }
.member { align-items: end; }
.member label { flex: 1 1 10rem; }
</style>
