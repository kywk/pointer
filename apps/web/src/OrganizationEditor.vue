<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { kindNames, type Kind, type OrganizationItem } from './organization'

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
  if (team && (await confirmAction({ title: '移轉歸屬團隊', message: '確定要將「' + item.name + '」移轉給 ' + team.name + '？', confirmText: '確定移轉' }))) send('/transfer', 'POST', { teamId: team.id }, false)
}
async function disable() {
  if (await confirmAction({ title: '停用項目', message: '確定要停用「' + item.name + '」？', confirmText: '停用' })) send('/state', 'PUT', { enabled: false }, false)
}
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>維護{{ kindNames[kind] }} · {{ item.name }}</h2><button type="button" class="quiet" @click="emit('close')">關閉</button></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <form v-if="manages" @submit.prevent="send('', 'PUT', { name }, true)">
      <label>名稱<input v-model.trim="name" required maxlength="160" /></label>
      <div class="row"><button class="primary" :disabled="busy || name === item.name">儲存名稱</button></div>
    </form>
    <form v-if="kind !== 'teams'" @submit.prevent="transfer">
      <h3>移轉{{ kind === 'services' ? '主要團隊' : '所屬團隊' }}</h3>
      <p v-if="!busy && !teams.length">你沒有負責其他團隊。請由系統管理者移轉。</p>
      <template v-else>
        <label>新的團隊<select v-model="target" required><option v-for="team in teams" :key="team.id" :value="team.id">{{ team.name }}</option></select></label>
        <ul v-if="kind === 'services'">
          <li>權限立即依新團隊生效。原團隊不保留協作權，需要時請由新團隊另外加入協作團隊。</li>
          <li>未結告警與歷史都會保留。負責人若失去處理權限，告警會改為等待接手。接受風險與待驗證的告警維持原狀態。</li>
          <li>服務自訂的收件設定會清除，改為沿用新團隊的設定。</li>
        </ul>
        <p v-else>只移轉專案。專案內各服務的主要團隊不變，需要時請逐一移轉服務。</p>
        <div class="row"><button :disabled="busy || !target">移轉</button></div>
      </template>
    </form>
    <form v-if="manages" @submit.prevent="disable">
      <h3>停用{{ kindNames[kind] }}</h3>
      <p v-if="kind === 'services'">停用後不再接受清冊、部署紀錄與授權，也不再比對與告警。歷史與稽核都會保留，重新啟用時補做比對。仍有未結告警或正式環境仍有版本時無法停用。</p>
      <p v-else-if="kind === 'projects'">專案內的服務須先全部停用。歷史與稽核都會保留，之後可以重新啟用。</p>
      <p v-else>團隊的專案與服務須先移轉或停用。停用會移除團隊對其他服務的協作授權，重新啟用後須另外授權。</p>
      <div class="row"><button class="quiet" :disabled="busy">停用</button></div>
    </form>
  </section>
</template>

<style scoped>
form { margin-top: 1rem; }
form + form { padding-top: 1rem; border-top: 1px solid var(--rule); }
h3, p, ul { margin: 0; }
h3 { font-size: 15px; }
</style>
