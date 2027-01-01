<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { usePaged } from './usePaged'
import { useTask } from './useTask'
import type { Project, Service } from './exposure'
import OrganizationEditor from './OrganizationEditor.vue'
import RiskSummary from './RiskSummary.vue'
import ServiceLines from './ServiceLines.vue'
import ServiceTrail from './ServiceTrail.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const id = Number(useRoute().params.id)
const router = useRouter()
const editing = shallowRef(false)
const session = useSession()
const { run, error } = useTask()
const project = shallowRef<Project>()
const { page, items, busy, error: listError, load, more } = usePaged<Service>('services')
const show = () => run(async () => {
  project.value = await session.api('projects/' + id)
  await load({ project: id })
})
onMounted(show)
// Afterwards the project may belong to others or be disabled.
function saved(renamed: boolean) {
  editing.value = false
  if (renamed) show()
  else router.push('/services')
}
</script>

<template>
  <p v-if="error || listError" role="alert">{{ error || listError }}</p>
  <section v-else-if="!project" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <template v-if="project">
    <ServiceTrail :project="project" />
    <header class="ds-head"><h1 class="ds-title">{{ project.name }}</h1>
      <button v-if="session.owners.includes(project.teamId)" type="button" class="quiet" @click="editing = !editing">{{ t('assets.manageProject') }}</button>
      <div class="row tags"><RiskSummary v-if="project.services" :alerts="project.alerts" :comparison="project.comparison" /><span>{{ t('assets.owningTeam', { teamName: project.team.name }) }}</span></div></header>
    <OrganizationEditor v-if="editing" kind="projects" :item="{ ...project, canManage: true, disabledAt: null }" @saved="saved" @close="editing = false" />
    <section class="ds-panel">
      <div class="ds-panel-head"><h2>{{ t('assets.services') }}</h2><span v-if="page" class="muted">{{ t('assets.serviceYouCanView', { count: page.total }) }}</span></div>
      <p v-if="page && !page.total" class="ds-empty">{{ t('assets.thisProjectHasNoServices') }}</p>
      <ServiceLines :services="items" in-project />
      <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
    </section>
  </template>
</template>
