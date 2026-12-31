<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { onMounted, shallowRef } from 'vue'
import { useSession, type Account, type Named, roleNames } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import AccountEditor from './AccountEditor.vue'
import OrganizationList from './OrganizationList.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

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
  if (await confirmAction({ title: t('administration.signOutAccount'), message: t('administration.signOutOnAllDevices', { accountName: account.name }), confirmText: t('administration.signOutEverywhere') })) {
    run(async () => {
      await session.api('admin/accounts/' + account.id + '/sessions', 'DELETE')
      notice.value = t('administration.wasSignedOutOnAll', { accountName: account.name })
      if (session.user?.id === account.id) session.user = undefined
    })
  }
}
function unlock(account: RecordAccount) {
  run(async () => {
    await session.api('admin/accounts/' + account.id + '/lock', 'DELETE')
    notice.value = t('administration.canSignInAgain', { accountName: account.name })
    await load()
  })
}
function reset(account: RecordAccount) {
  notice.value = t('administration.signInFactorsOfWere', { accountName: account.name })
  run(load)
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.teamsAndAccounts') }}</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section class="ds-panel">
    <form class="row" @submit.prevent="createTeam">
      <input v-model.trim="team" required :aria-label="t('administration.teamName')" :placeholder="t('administration.teamName')" />
      <button :disabled="busy">{{ t('administration.addTeam') }}</button>
    </form>
    <OrganizationList :key="created" kind="teams" @changed="run(load)" />
  </section>
  <AccountEditor v-if="editing !== undefined" :key="editing?.id" :account="editing" :teams="teams"
    @close="editing = undefined" @saved="run(load)" @reset="editing && reset(editing)" />
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('administration.accounts') }}</h2><button :class="{ primary: editing === undefined }" @click="editing = null">{{ t('administration.addAccount') }}</button></div>
    <SuccessNotice v-model="notice" />
    <SkeletonBlock v-if="busy && !accounts.length" :rows="6" />
    <div v-else class="scroll" tabindex="0" role="region" :aria-label="t('administration.account')">
      <table>
        <thead>
          <tr><th>{{ t('administration.account') }}</th><th>{{ t('administration.signIn') }}</th><th>{{ t('administration.role') }}</th><th>{{ t('administration.actions') }}</th></tr>
        </thead>
        <tbody>
          <tr v-for="data in accounts" :key="data.id">
            <td>{{ data.name }} <small class="mono">#{{ data.id }}</small><div v-if="data.email" class="muted">{{ data.email }}</div></td>
            <td>{{ !data.enabled ? t('administration.disabled') : data.oidc ? 'OIDC' : data.totpEnrolled ? t('administration.localTotp') : t('administration.local') }}<div v-if="data.locked">{{ t('administration.signInLocked') }}</div></td>
            <td>
              <div v-for="role in data.roles" :key="role">{{ roleNames[role] }}</div>
              <div v-for="m in data.memberships" :key="m.teamId">#{{ m.teamId }} {{ roleNames[m.role] }}</div>
            </td>
            <td class="row">
              <button class="quiet" @click="editing = data">{{ t('administration.edit2') }}</button>
              <button class="quiet" :disabled="busy" @click="revoke(data)">{{ t('administration.signOutEverywhere') }}</button>
              <button v-if="data.locked" class="quiet" :disabled="busy" @click="unlock(data)">{{ t('administration.unlock') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
