<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { buttons, type AlertDetail } from './alert'

const { alert } = defineProps<{ alert: AlertDetail }>()
const emit = defineEmits<{ changed: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const note = shallowRef('')
const people = shallowRef<Named[]>([])
const chosen = shallowRef<number>()
const steps = computed(() => Object.keys(buttons).filter(name => alert.actions.includes(name)))
const can = (name: string) => alert.actions.includes(name)

watch(() => can('assign'), async allowed => {
  if (allowed && !people.value.length) people.value = await session.list<Named>('alerts/' + alert.id + '/assignees').catch(() => [])
}, { immediate: true })
watch(() => alert.assignee?.id, id => { chosen.value = id }, { immediate: true })

function send(action: string, extra: { note?: string; assigneeId?: number } = {}) {
  run(async () => {
    try {
      await session.api('alerts/' + alert.id + '/actions', 'POST', { version: alert.version, action, ...extra })
      if (extra.note) note.value = ''
    } finally {
      // After a conflict, the page must show what others changed.
      emit('changed')
    }
  })
}
</script>

<template>
  <section v-if="alert.actions.some(name => name !== 'request' && name !== 'decide')" class="ds-panel">
    <h2 id="work">處理</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form aria-labelledby="work" @submit.prevent="send('note', { note })">
      <label>備註（選填，會記入活動歷程）<textarea v-model.trim="note" rows="2" maxlength="2000"></textarea></label>
      <div class="row">
        <button v-for="(name, i) in steps" :key="name" type="button" :class="{ primary: !i }" :disabled="busy" @click="send(name, note ? { note } : {})">{{ buttons[name] }}</button>
        <button v-if="can('note')" class="quiet" :disabled="busy || !note">只留備註</button>
      </div>
    </form>
    <form v-if="can('assign')" class="assign" aria-label="指派負責人" @submit.prevent="send('assign', { assigneeId: chosen })">
      <label>負責人<select v-model="chosen" required><option v-for="p in people" :key="p.id" :value="p.id">{{ p.name }}</option></select></label>
      <button class="quiet" :disabled="busy || !chosen || chosen === alert.assignee?.id">指派</button>
    </form>
  </section>
</template>

<style scoped>
.assign { display: flex; align-items: end; margin-top: 1.1rem; }
.assign label { flex: 1; }
</style>
