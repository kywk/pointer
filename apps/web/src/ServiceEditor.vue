<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import type { Service } from './exposure'
import { t } from './i18n'

const { service } = defineProps<{ service?: Service }>()
const emit = defineEmits<{ saved: []; close: [] }>()
const session = useSession()
const { run, error, busy } = useTask()
const ready = shallowRef(false)
const teams = shallowRef<Named[]>([])
const projects = shallowRef<Named[]>([])
const project = shallowRef(false)
const parent = shallowRef<number>()
const name = shallowRef('')
const chosen = shallowRef<number[]>([])
const search = shallowRef('')
// Chosen teams stay in sight, so that a search never hides what is granted.
const shown = computed(() => teams.value.filter(t => chosen.value.includes(t.id) || t.name.toLowerCase().includes(search.value.toLowerCase())))
const options = computed(() => project.value ? teams.value : projects.value)
onMounted(() => run(async () => {
  if (service) {
    const [grants, all] = await Promise.all([session.list<{ teamId: number }>('services/' + service.id + '/grants'), session.list<Named>('teams/options')])
    chosen.value = grants.map(g => g.teamId)
    teams.value = all.filter(t => t.id !== service.ownerId)
  } else {
    const [allTeams, allProjects] = await Promise.all([
      session.list<Named>('teams'),
      session.list<Named & { teamId: number }>('projects'),
    ])
    teams.value = allTeams.filter(t => session.owners.includes(t.id))
    projects.value = allProjects.filter(p => session.owners.includes(p.teamId))
    project.value = !projects.value.length
  }
  ready.value = true
}))
function save() {
  run(async () => {
    if (service) {
      await session.api('services/' + service.id + '/grants', 'PUT', { version: service.version, teamIds: chosen.value })
    } else {
      await session.api(project.value ? 'projects' : 'services', 'POST', {
        name: name.value, [project.value ? 'teamId' : 'projectId']: parent.value,
      })
    }
    emit('saved')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2>{{ service ? t('assets.collaborationAccess2', { serviceName: service.name }) : t('assets.addProjectOrService') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form @submit.prevent="save">
      <template v-if="service">
        <label>{{ t('assets.searchTeams') }}<input v-model.trim="search" type="search" :placeholder="t('assets.enterATeamName')" @keydown.enter.prevent /></label>
        <fieldset class="teams">
          <legend>{{ t('assets.collaboratingTeams') }} <span class="muted" role="status">{{ t('assets.selectedShown', { chosen: chosen.length, shown: shown.length }) }}</span></legend>
          <label v-for="team in shown" :key="team.id"><input v-model="chosen" type="checkbox" :value="team.id" /> {{ team.name }}</label>
          <p v-if="ready && !shown.length">{{ t('assets.noMatchingTeams') }}</p>
        </fieldset>
        <small>{{ t('assets.accessAppliesToThisService') }}</small>
      </template>
      <template v-else>
        <label>{{ t('common.type') }}<select v-model="project" @change="parent = undefined">
          <option :value="true">{{ t('assets.project2') }}</option><option :value="false" :disabled="!projects.length">{{ t('common.service') }}</option>
        </select></label>
        <label>{{ project ? t('assets.team') : t('assets.project3') }}<select v-model="parent" required>
          <option v-for="item in options" :key="item.id" :value="item.id">{{ item.name }} #{{ item.id }}</option>
        </select></label>
        <label>{{ t('common.name') }}<input v-model.trim="name" required /></label>
      </template>
      <div class="row"><button class="primary" :disabled="busy || !ready">{{ t('assets.save') }}</button>
        <button type="button" class="quiet" @click="emit('close')">{{ t('common.cancel') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
.teams { display: grid; gap: .5rem; max-height: 18rem; overflow-y: auto; margin: 0; border: 1px solid light-dark(#a6b6c8, var(--ds-dark-field)); border-radius: .4rem; min-width: 0; }
.teams p { margin: 0; }
</style>
