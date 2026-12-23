<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import type { Service } from './ServicePage.vue'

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
const ids = shallowRef('')
const options = computed(() => project.value ? teams.value : projects.value)
onMounted(() => run(async () => {
  if (service) {
    const grants = await session.list<{ teamId: number }>('services/' + service.id + '/grants')
    ids.value = grants.map(g => g.teamId).join(', ')
  } else {
    teams.value = (await session.list<Named>('teams')).filter(t => session.owners.includes(t.id))
    projects.value = (await session.list<Named & {teamId: number}>('projects')).filter(p => session.owners.includes(p.teamId))
    project.value = !projects.value.length
  }
  ready.value = true
}))
function save() {
  run(async () => {
    if (service) {
      const teamIds = ids.value ? ids.value.split(/[,，]/).map(Number) : []
      if (teamIds.some(id => !Number.isSafeInteger(id) || id < 1)) throw Error('請使用有效的團隊編號。')
      await session.api('services/' + service.id + '/grants', 'PUT', { version: service.version, teamIds })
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
  <section>
    <h2>{{ service ? service.name + ' · 協作授權' : '新增專案或服務' }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form @submit.prevent="save">
      <template v-if="service">
        <label>協作團隊編號<input v-model.trim="ids" placeholder="以逗號分隔，留空會移除全部協作團隊" /></label>
        <small>僅授權這個服務。請向系統管理者確認團隊編號。</small>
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
      <div class="row"><button :disabled="busy || !ready">儲存</button>
        <button type="button" class="quiet" @click="emit('close')">取消</button></div>
    </form>
  </section>
</template>
