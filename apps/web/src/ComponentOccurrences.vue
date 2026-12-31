<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { categories } from './inventory'
import { buildText, pathText, runningText, type Occurrence } from './exposure'

const { id, name, versions } = defineProps<{ id: number; name: string; versions: string[] }>()
const session = useSession()
const { run, busy, error } = useTask()
const page = shallowRef<Page<Occurrence>>()
const all = '*' // An empty version is a real choice here.
const version = shallowRef(all)
function load(more = false) {
  return run(async () => {
    const params = new URLSearchParams({ limit: '20' })
    if (version.value !== all) params.set('version', version.value)
    if (more) params.set('cursor', page.value!.nextCursor!)
    const next = await session.api<Page<Occurrence>>('components/' + id + '/occurrences?' + params)
    page.value = more ? { ...next, items: [...page.value!.items, ...next.items] } : next
  })
}
onMounted(() => load())
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>使用位置</h2>
      <label class="pick">版本<select v-model="version" :disabled="busy" @change="load()"><option :value="all">全部</option><option v-for="v in versions" :key="v" :value="v">{{ v || '缺少版本' }}</option></select></label></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <article v-for="o in page?.items" :key="o.id" class="record">
      <RouterLink :to="'/services/' + o.service.id"><strong>{{ o.service.name }}</strong></RouterLink>
      <div class="row tags"><span class="ds-status" :data-tone="o.risk.confirmed ? 'danger' : undefined">{{ o.version || '缺少版本' }}{{ o.risk.confirmed ? ' · ' + o.risk.confirmed + ' 個漏洞' : '' }}</span>
        <RouterLink :to="'/sboms/' + o.sbomId">{{ buildText(o.build) }}</RouterLink><span>{{ categories[o.category] }}</span><span>{{ o.running.map(runningText).join('、') || '沒有部署紀錄顯示正在運行' }}</span></div>
      <div class="path">{{ o.path ? pathText(o.path, { name, version: o.version }) : '相依資料不足，清冊未說明由哪個套件引入。' }}<small v-if="o.parents > 1">共由 {{ o.parents }} 個套件引入</small></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="load(true)">載入更多</button>
  </section>
</template>

<style scoped>
.pick { display: flex; align-items: center; gap: .6rem; }
.pick select { width: 180px; margin: 0; }
.path { margin-top: .3rem; overflow-wrap: anywhere; }
.path small { margin-left: .5rem; }
</style>
