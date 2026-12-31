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
import { t } from './i18n'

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
    <h1 class="ds-title">{{ t('assets.projectsAndServices') }}</h1>
    <button v-if="session.owners.length" :class="{ primary: !editing && !adding }" @click="adding = true; editing = undefined">{{ t('assets.addProjectOrService') }}</button>
  </header>
  <p v-if="projects.error.value || referenceError" role="alert">{{ projects.error.value || referenceError }}</p>
  <ServiceEditor v-if="editing || adding" :key="editing?.id" :service="editing" @saved="saved" @close="close" />
  <section class="ds-panel">
    <h2>{{ t('assets.services') }}</h2>
    <form class="ds-toolbar search" @submit.prevent="search">
      <input v-model.trim="query" type="search" :aria-label="t('assets.searchServices')" :placeholder="t('assets.enterAServiceName')" />
      <button :disabled="busy">{{ t('assets.search2') }}</button>
    </form>
    <ListStatus v-bind="status" unit="services" />
    <p v-if="page && !page.total" class="ds-empty">{{ applied ? t('assets.noMatchingServices') : t('assets.youDoNotHaveAccess') }}</p>
    <ServiceLines :services="items">
      <template #actions="{ service }"><button v-if="service.canManage" class="quiet" :aria-label="t('assets.collaborationAccessOf', { serviceName: service.name })" @click="editing = service; adding = false">{{ t('assets.collaborationAccess') }}</button></template>
    </ServiceLines>
    <button v-if="page?.nextCursor" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
  <section v-if="projects.page.value?.total" class="ds-panel">
    <h2>{{ t('assets.projects') }}</h2>
    <article v-for="p in projects.items.value" :key="p.id" class="record">
      <RouterLink :to="'/projects/' + p.id"><strong>{{ p.name }}</strong></RouterLink>
      <div class="row tags"><RiskSummary v-if="p.services" :alerts="p.alerts" :comparison="p.comparison" /><span>{{ t('assets.serviceYouCanView2', { services: p.services }) }}</span><span>{{ p.team.name }}</span></div>
    </article>
    <button v-if="projects.page.value.nextCursor" class="quiet" :disabled="projects.busy.value" @click="projects.more">{{ t('assets.loadMoreProjects') }}</button>
  </section>
  <section v-if="session.owners.length || session.admin" class="ds-panel">
    <details @toggle="maintaining = ($event.target as HTMLDetailsElement).open">
      <summary>{{ t('assets.manageOrganizationAndDisabledItems') }}</summary>
      <template v-if="maintaining">
        <h2>{{ t('assets.projects') }}</h2><OrganizationList kind="projects" @changed="saved" />
        <h2>{{ t('assets.services') }}</h2><OrganizationList kind="services" @changed="saved" />
      </template>
    </details>
  </section>
  <aside class="row" :aria-label="t('assets.publicDataSources')"><span class="muted">{{ t('assets.publicDataSources') }}</span>
    <a v-for="link in references" :key="link.id" :href="link.url" target="_blank" rel="noreferrer">{{ link.name }}<UiIcon name="external" :size="14" class="external" /></a>
  </aside>
</template>

<style scoped>
.search { margin-top: 12px; }
aside { margin-top: 16px; }
summary { cursor: pointer; font-weight: 600; }
details h2 { margin-top: 1.4rem; }
</style>
