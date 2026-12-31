<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { kindNames, type Kind, type OrganizationItem } from './organization'
import { t } from './i18n'

const { kind, item } = defineProps<{ kind: Kind; item: OrganizationItem }>()
// Tells whether the caller surely keeps access to the item.
const emit = defineEmits<{ saved: [stays: boolean]; close: [] }>()
const session = useSession()
const { run, error, busy } = useTask()
const name = shallowRef(item.name)
const target = shallowRef<number>()
const teams = shallowRef<Named[]>([])
const manages = computed(() => item.canManage || kind === 'teams')
onMounted(() => {
  if (kind !== 'teams') run(async () => {
    teams.value = (await session.list<Named>('teams/options')).filter(t => t.id !== item.team?.id && (session.admin || session.owners.includes(t.id)))
  })
})
function send(path: string, method: string, data: object, stays: boolean) {
  run(async () => {
    await session.api(kind + '/' + item.id + path, method, { version: item.version, ...data })
    emit('saved', stays)
  })
}
async function transfer() {
  const team = teams.value.find(t => t.id === target.value)
  if (team && (await confirmAction({ title: t('assets.transferOwnership'), message: t('assets.transferTo', { itemName: item.name, teamName: team.name }), confirmText: t('assets.transfer2') }))) send('/transfer', 'POST', { teamId: team.id }, false)
}
async function disable() {
  if (await confirmAction({ title: t('assets.disableItem'), message: t('assets.disable3', { itemName: item.name }), confirmText: t('assets.disable2') })) send('/state', 'PUT', { enabled: false }, false)
}
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('assets.manage', { kind: kindNames[kind], itemName: item.name }) }}</h2><button type="button" class="quiet" @click="emit('close')">{{ t('assets.close') }}</button></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <form v-if="manages" @submit.prevent="send('', 'PUT', { name }, true)">
      <label>{{ t('common.name') }}<input v-model.trim="name" required maxlength="160" /></label>
      <div class="row"><button class="primary" :disabled="busy || name === item.name">{{ t('assets.saveName') }}</button></div>
    </form>
    <form v-if="kind !== 'teams'" @submit.prevent="transfer">
      <h3>{{ kind === 'services' ? t('assets.transferOwningTeam') : t('assets.transferTeam') }}</h3>
      <p v-if="!busy && !teams.length">{{ t('assets.youDoNotLeadAny') }}</p>
      <template v-else>
        <label>{{ t('assets.newTeam') }}<select v-model="target" required><option v-for="team in teams" :key="team.id" :value="team.id">{{ team.name }}</option></select></label>
        <ul v-if="kind === 'services'">
          <li>{{ t('assets.permissionsFollowTheNewTeam') }}</li>
          <li>{{ t('assets.openAlertsAndHistoryAre') }}</li>
          <li>{{ t('assets.customNotificationPoliciesOfThe') }}</li>
        </ul>
        <p v-else>{{ t('assets.onlyTheProjectIsTransferred') }}</p>
        <div class="row"><button :disabled="busy || !target">{{ t('assets.transfer') }}</button></div>
      </template>
    </form>
    <form v-if="manages" @submit.prevent="disable">
      <h3>{{ t('assets.disable', { kind: kindNames[kind] }) }}</h3>
      <p v-if="kind === 'services'">{{ t('assets.aDisabledServiceNoLonger') }}</p>
      <p v-else-if="kind === 'projects'">{{ t('assets.allServicesInTheProject') }}</p>
      <p v-else>{{ t('assets.projectsAndServicesOfThe') }}</p>
      <div class="row"><button class="quiet" :disabled="busy">{{ t('assets.disable2') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
form { margin-top: 1rem; }
form + form { padding-top: 1rem; border-top: 1px solid var(--rule); }
h3, p, ul { margin: 0; }
h3 { font-size: 15px; }
</style>
