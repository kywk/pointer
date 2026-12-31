<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { onMounted, shallowRef } from 'vue'
import { useSession, type Account, type Named, roleNames } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import AccountEditor from './AccountEditor.vue'
import OrganizationList from './OrganizationList.vue'
import SkeletonBlock from './SkeletonBlock.vue'

export type RecordAccount = Account & {
  version: number; email: string | null; enabled: boolean; locked: boolean; oidc: boolean; totpEnrolled: boolean
}
const session = useSession()
const { run, busy, error } = useTask()
const teams = shallowRef<Named[]>([])
const accounts = shallowRef<RecordAccount[]>([])
const team = shallowRef('')
const created = shallowRef(0)
const editing = shallowRef<RecordAccount | null>()
const notice = shallowRef('')

async function load() {
  editing.value = undefined
  const [teamList, accountList] = await Promise.all([
    session.list<Named>('teams'),
    session.list<RecordAccount>('admin/accounts'),
  ])
  teams.value = teamList
  accounts.value = accountList
}
onMounted(() => run(load))
function createTeam() {
  run(async () => {
    await session.api('teams', 'POST', { name: team.value })
    team.value = ''
    created.value++
    await load()
  })
}
async function revoke(account: RecordAccount) {
  if (await confirmAction({ title: '強制登出帳號', message: '確定要讓 ' + account.name + ' 在所有裝置登出？', confirmText: '強制登出' })) {
    run(async () => {
      await session.api('admin/accounts/' + account.id + '/sessions', 'DELETE')
      notice.value = account.name + ' 已在所有裝置登出。'
      if (session.user?.id === account.id) session.user = undefined
    })
  }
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
  <header class="ds-head"><h1 class="ds-title">團隊與帳號</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section class="ds-panel">
    <form class="row" @submit.prevent="createTeam">
      <input v-model.trim="team" required aria-label="團隊名稱" placeholder="團隊名稱" />
      <button :disabled="busy">新增團隊</button>
    </form>
    <OrganizationList :key="created" kind="teams" @changed="run(load)" />
  </section>
  <AccountEditor v-if="editing !== undefined" :key="editing?.id" :account="editing" :teams="teams"
    @close="editing = undefined" @saved="run(load)" @reset="editing && reset(editing)" />
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>帳號清單</h2><button :class="{ primary: editing === undefined }" @click="editing = null">新增帳號</button></div>
    <SuccessNotice v-model="notice" />
    <SkeletonBlock v-if="busy && !accounts.length" :rows="6" />
    <div v-else class="scroll" tabindex="0" role="region" aria-label="帳號">
      <table>
        <thead>
          <tr><th>帳號</th><th>登入</th><th>角色</th><th>操作</th></tr>
        </thead>
        <tbody>
          <tr v-for="data in accounts" :key="data.id">
            <td>{{ data.name }} <small class="mono">#{{ data.id }}</small><div v-if="data.email" class="muted">{{ data.email }}</div></td>
            <td>{{ !data.enabled ? '停用' : data.oidc ? 'OIDC' : data.totpEnrolled ? '本機 + TOTP' : '本機' }}<div v-if="data.locked">登入已鎖定</div></td>
            <td>
              <div v-for="role in data.roles" :key="role">{{ roleNames[role] }}</div>
              <div v-for="m in data.memberships" :key="m.teamId">#{{ m.teamId }} {{ roleNames[m.role] }}</div>
            </td>
            <td class="row">
              <button class="quiet" @click="editing = data">編輯</button>
              <button class="quiet" :disabled="busy" @click="revoke(data)">強制登出</button>
              <button v-if="data.locked" class="quiet" :disabled="busy" @click="unlock(data)">解除鎖定</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
