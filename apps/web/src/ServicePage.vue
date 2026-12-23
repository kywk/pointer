<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named, type Page } from './session'
import { useTask } from './useTask'
import ServiceEditor from './ServiceEditor.vue'

export type Service = Named & { projectId: number; ownerId: number; version: number; canManage: boolean; canDeploy: boolean; canWork: boolean }
const session = useSession()
const { run, busy, error } = useTask()
const result = shallowRef<Page<Service>>()
const references = shallowRef<(Named & {url: string})[]>([])
const query = shallowRef('')
const applied = shallowRef('')
const editing = shallowRef<Service>()
const adding = shallowRef(false)
const services = computed(() => result.value?.items ?? [])

function load(more = false) {
  run(async () => {
    editing.value = undefined
    adding.value = false
    if (!more) applied.value = query.value
    const params = new URLSearchParams({ q: applied.value, limit: '20' })
    if (more && result.value?.nextCursor) params.set('cursor', result.value.nextCursor)
    const page = await session.api<Page<Service>>('services?' + params)
    if (more) page.items = [...services.value, ...page.items]
    result.value = page
    if (!references.value.length) references.value = await session.list('public/references')
  })
}
onMounted(() => load())
</script>

<template>
  <div class="row spread">
    <h1>專案與服務</h1>
    <button v-if="session.owners.length" @click="adding = true; editing = undefined">新增專案或服務</button>
  </div>
  <p v-if="error" role="alert">{{ error }}</p>
  <ServiceEditor v-if="editing || adding" :key="editing?.id" :service="editing"
    @saved="load()" @close="editing = undefined; adding = false" />
  <section>
    <form class="row" @submit.prevent="load()">
      <input v-model.trim="query" type="search" aria-label="搜尋服務" placeholder="輸入服務名稱" />
      <button :disabled="busy">搜尋</button>
      <span v-if="result" class="muted">共 {{ result.total }} 個服務</span>
    </form>
    <p v-if="result && !result.total">{{ applied ? '找不到符合的服務。' : '尚無獲授權的服務。' }}</p>
    <div v-for="service in services" :key="service.id" class="record row spread">
      <div>
        <strong>{{ service.name }}</strong> <small>#{{ service.id }}</small>
        <div class="muted">主要團隊 {{ service.ownerId ? '#' + service.ownerId : '未指定' }} · 專案 #{{ service.projectId }}</div>
      </div>
      <span>{{ service.canManage ? '主要負責' : service.canWork ? '可處理' : '唯讀' }}</span>
      <RouterLink :to="'/services/' + service.id + '/sboms'">軟體清冊</RouterLink>
      <RouterLink :to="'/services/' + service.id + '/deployments'">部署狀態</RouterLink>
      <RouterLink :to="{ path: '/alerts', query: { service: service.id } }">告警</RouterLink>
      <RouterLink :to="{ path: '/assessments', query: { service: service.id } }">風險判定</RouterLink>
      <button v-if="service.canManage" class="quiet" @click="editing = service; adding = false">協作授權</button>
    </div>
    <button v-if="result?.nextCursor" class="quiet" :disabled="busy" @click="load(true)">載入更多</button>
  </section>
  <aside class="row"><span class="muted">公開資料來源</span>
    <a v-for="link in references" :key="link.id" :href="link.url" target="_blank" rel="noreferrer">{{ link.name }} ↗</a>
  </aside>
</template>
