<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import DataTable from 'primevue/datatable'
import Column from 'primevue/column'
import { useSession, type Account, type Named, roleNames } from './session'
import { useTask } from './useTask'
import AccountEditor from './AccountEditor.vue'

export type RecordAccount = Account & {
  version: number; email: string | null; enabled: boolean; locked: boolean; oidc: boolean; totpEnrolled: boolean
}
const session = useSession()
const { run, busy, error } = useTask()
const teams = shallowRef<Named[]>([])
const accounts = shallowRef<RecordAccount[]>([])
const team = shallowRef('')
const editing = shallowRef<RecordAccount | null>()
const notice = shallowRef('')

async function load() {
  editing.value = undefined
  teams.value = await session.list('teams')
  accounts.value = await session.list('admin/accounts')
}
onMounted(() => run(load))
function createTeam() {
  run(async () => {
    await session.api('teams', 'POST', { name: team.value })
    team.value = ''
    await load()
  })
}
function revoke(account: RecordAccount) {
  if (window.confirm('確定要讓 ' + account.name + ' 在所有裝置登出？')) run(async () => {
    await session.api('admin/accounts/' + account.id + '/sessions', 'DELETE')
    notice.value = account.name + ' 已在所有裝置登出。'
    if (session.user?.id === account.id) session.user = undefined
  })
}
function unlock(account: RecordAccount) {
  run(async () => {
    await session.api('admin/accounts/' + account.id + '/lock', 'DELETE')
    notice.value = account.name + ' 可以再次登入。'
    await load()
  })
}
function reset(account: RecordAccount) {
  notice.value = account.name + ' 的登入要素已重設，並已在所有裝置登出。'
  run(load)
}
</script>

<template>
  <h1>團隊與帳號</h1>
  <p v-if="error" role="alert">{{ error }}</p>
  <section>
    <form class="row" @submit.prevent="createTeam">
      <input v-model.trim="team" required aria-label="團隊名稱" placeholder="團隊名稱" />
      <button :disabled="busy">新增團隊</button>
    </form>
    <div class="row directory"><span v-for="item in teams" :key="item.id">{{ item.name }} <small>#{{ item.id }}</small></span></div>
  </section>
  <AccountEditor v-if="editing !== undefined" :key="editing?.id" :account="editing" :teams="teams"
    @close="editing = undefined" @saved="run(load)" @reset="editing && reset(editing)" />
  <section>
    <div class="row spread"><h2>帳號清單</h2><button @click="editing = null">新增帳號</button></div>
    <p v-if="notice">{{ notice }}</p>
    <DataTable :value="accounts" data-key="id">
      <Column header="帳號"><template #body="{data}">{{ data.name }} <small>#{{ data.id }}</small><div v-if="data.email" class="muted">{{ data.email }}</div></template></Column>
      <Column header="登入"><template #body="{data}">{{ !data.enabled ? '停用' : data.oidc ? 'OIDC' : data.totpEnrolled ? '本機 + TOTP' : '本機' }}<div v-if="data.locked">登入已鎖定</div></template></Column>
      <Column header="角色"><template #body="{data}">
        <div v-for="role in data.roles" :key="role">{{ roleNames[role] }}</div>
        <div v-for="m in data.memberships" :key="m.teamId">#{{ m.teamId }} {{ roleNames[m.role] }}</div>
      </template></Column>
      <Column header="操作"><template #body="{data}">
        <button class="quiet" @click="editing = data">編輯</button>
        <button class="quiet" :disabled="busy" @click="revoke(data)">強制登出</button>
        <button v-if="data.locked" class="quiet" :disabled="busy" @click="unlock(data)">解除鎖定</button>
      </template></Column>
    </DataTable>
  </section>
</template>

<style scoped>
.directory { margin-top: 1rem; }
</style>
