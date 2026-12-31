<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import type { Service } from './exposure'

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
    <h2>{{ service ? service.name + ' · 協作授權' : '新增專案或服務' }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form @submit.prevent="save">
      <template v-if="service">
        <label>搜尋團隊<input v-model.trim="search" type="search" placeholder="輸入團隊名稱" @keydown.enter.prevent /></label>
        <fieldset class="teams">
          <legend>協作團隊 <span class="muted" role="status">已選 {{ chosen.length }} 個，列出 {{ shown.length }} 個</span></legend>
          <label v-for="team in shown" :key="team.id"><input v-model="chosen" type="checkbox" :value="team.id" /> {{ team.name }}</label>
          <p v-if="ready && !shown.length">找不到符合的團隊。</p>
        </fieldset>
        <small>僅授權這個服務。取消全部勾選並儲存，會移除所有協作團隊。</small>
      </template>
      <template v-else>
        <label>類型<select v-model="project" @change="parent = undefined">
          <option :value="true">專案</option><option :value="false" :disabled="!projects.length">服務</option>
        </select></label>
        <label>{{ project ? '所屬團隊' : '所屬專案' }}<select v-model="parent" required>
          <option v-for="item in options" :key="item.id" :value="item.id">{{ item.name }} #{{ item.id }}</option>
        </select></label>
        <label>名稱<input v-model.trim="name" required /></label>
      </template>
      <div class="row"><button class="primary" :disabled="busy || !ready">儲存</button>
        <button type="button" class="quiet" @click="emit('close')">取消</button></div>
    </form>
  </section>
</template>

<style scoped>
.teams { display: grid; gap: .5rem; max-height: 18rem; overflow-y: auto; margin: 0; border: 1px solid light-dark(#a6b6c8, var(--ds-dark-field)); border-radius: .4rem; min-width: 0; }
.teams p { margin: 0; }
</style>
