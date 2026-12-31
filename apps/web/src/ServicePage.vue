<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { usePaged } from './usePaged'
import { useTask } from './useTask'
import type { Project, Service } from './exposure'
import OrganizationList from './OrganizationList.vue'
import RiskSummary from './RiskSummary.vue'
import ServiceEditor from './ServiceEditor.vue'
import ServiceLines from './ServiceLines.vue'
import UiIcon from './UiIcon.vue'
import ListStatus from './ListStatus.vue'

const session = useSession()
const { page, items, busy, load, more, status } = usePaged<Service>('services')
const projects = usePaged<Project>('projects', 10)
const { run, error: referenceError } = useTask()
const references = shallowRef<(Named & { url: string })[]>([])
const query = shallowRef('')
const applied = shallowRef('')
const editing = shallowRef<Service>()
const adding = shallowRef(false)
const maintaining = shallowRef(false)

function search() {
  applied.value = query.value
  close()
  return load({ q: applied.value })
}
function close() {
  editing.value = undefined
  adding.value = false
}
function saved() {
  search()
  projects.load()
}
onMounted(() => {
  saved()
  run(async () => { references.value = await session.list('public/references') })
})
</script>

<template>
  <header class="ds-head">
    <h1 class="ds-title">專案與服務</h1>
    <button v-if="session.owners.length" :class="{ primary: !editing && !adding }" @click="adding = true; editing = undefined">新增專案或服務</button>
  </header>
  <p v-if="projects.error.value || referenceError" role="alert">{{ projects.error.value || referenceError }}</p>
  <ServiceEditor v-if="editing || adding" :key="editing?.id" :service="editing" @saved="saved" @close="close" />
  <section class="ds-panel">
    <h2>服務</h2>
    <form class="ds-toolbar search" @submit.prevent="search">
      <input v-model.trim="query" type="search" aria-label="搜尋服務" placeholder="輸入服務名稱" />
      <button :disabled="busy">搜尋</button>
    </form>
    <ListStatus v-bind="status" unit="個服務" />
    <p v-if="page && !page.total" class="ds-empty">{{ applied ? '找不到符合的服務。' : '尚無獲授權的服務。' }}</p>
    <ServiceLines :services="items">
      <template #actions="{ service }"><button v-if="service.canManage" class="quiet" :aria-label="service.name + ' 的協作授權'" @click="editing = service; adding = false">協作授權</button></template>
    </ServiceLines>
    <button v-if="page?.nextCursor" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
  <section v-if="projects.page.value?.total" class="ds-panel">
    <h2>專案</h2>
    <article v-for="p in projects.items.value" :key="p.id" class="record">
      <RouterLink :to="'/projects/' + p.id"><strong>{{ p.name }}</strong></RouterLink>
      <div class="row tags"><RiskSummary v-if="p.services" :alerts="p.alerts" :comparison="p.comparison" /><span>{{ p.services }} 個可查看的服務</span><span>{{ p.team.name }}</span></div>
    </article>
    <button v-if="projects.page.value.nextCursor" class="quiet" :disabled="projects.busy.value" @click="projects.more">載入更多專案</button>
  </section>
  <section v-if="session.owners.length || session.admin" class="ds-panel">
    <details @toggle="maintaining = ($event.target as HTMLDetailsElement).open">
      <summary>組織維護與停用項目</summary>
      <template v-if="maintaining">
        <h2>專案</h2><OrganizationList kind="projects" @changed="saved" />
        <h2>服務</h2><OrganizationList kind="services" @changed="saved" />
      </template>
    </details>
  </section>
  <aside class="row" aria-label="公開資料來源"><span class="muted">公開資料來源</span>
    <a v-for="link in references" :key="link.id" :href="link.url" target="_blank" rel="noreferrer">{{ link.name }}<UiIcon name="external" :size="14" class="external" /></a>
  </aside>
</template>

<style scoped>
.search { margin-top: 12px; }
aside { margin-top: 16px; }
summary { cursor: pointer; font-weight: 600; }
details h2 { margin-top: 1.4rem; }
</style>
