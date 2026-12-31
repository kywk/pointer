<script setup lang="ts">
import { reactive, shallowRef } from 'vue'
import { useSession, roleNames, type Named } from './session'
import type { RecordAccount } from './AccountPage.vue'
import { useTask } from './useTask'
import { t } from './i18n'

const { account, teams } = defineProps<{ account: RecordAccount | null; teams: Named[] }>()
const emit = defineEmits<{ close: []; saved: []; reset: [] }>()
const session = useSession()
const { busy, run, error } = useTask()
const roles = shallowRef(account?.roles ?? [])
const enabled = shallowRef(account?.enabled ?? true)
const memberships = reactive<Record<number, string>>(Object.fromEntries(
  account?.memberships.map(m => [m.teamId, m.role]) ?? [],
))
const name = shallowRef('')
const subject = shallowRef('')
const email = shallowRef(account?.email ?? '')
const password = shallowRef('')
const totp = shallowRef('')
const oidc = shallowRef(false)
const self = account?.id === session.user?.id

function save() {
  run(async () => {
    const access = {
      email: email.value,
      roles: roles.value,
      // Disabled teams are not on the form, and their members stay.
      memberships: Object.entries(memberships).filter(([, role]) => role).map(([id, role]) => ({ teamId: Number(id), role })),
    }
    try {
      if (account) {
        await session.api('admin/accounts/' + account.id, 'PUT', {
          ...access, enabled: enabled.value, version: account.version,
        })
        if (self) session.user = undefined
      } else {
        const login = oidc.value ? { subject: subject.value } : { password: password.value, totp: totp.value }
        await session.api('admin/accounts', 'POST', { ...access, ...login, name: name.value })
      }
      emit('saved')
    } finally {
      password.value = totp.value = ''
    }
  })
}
function reset() {
  run(async () => {
    try {
      await session.api('admin/accounts/' + account!.id + '/credentials', 'PUT', { password: password.value, totp: totp.value })
      emit('reset')
    } finally {
      password.value = totp.value = ''
    }
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2>{{ account ? t('administration.edit', { accountName: account.name }) : t('administration.addAccount') }}</h2>
    <form @submit.prevent="save">
      <template v-if="!account">
        <label>{{ t('administration.accountName') }}<input v-model.trim="name" required /></label>
        <label>{{ t('administration.signInMethod') }}<select v-model="oidc">
          <option :value="false">{{ t('administration.local') }}</option><option :value="true">{{ t('administration.enterpriseOidc') }}</option>
        </select></label>
        <label v-if="oidc">{{ t('administration.enterpriseSubjectSub') }}<input v-model.trim="subject" required /></label>
        <template v-else>
          <label>{{ t('administration.passwordAtLeast12Characters') }}<input v-model="password" type="password" minlength="12" autocomplete="new-password" required /></label>
          <label>{{ t('administration.totpSetupKeyBase32Required') }}<input v-model.trim="totp" type="password" autocomplete="off" :required="roles.length > 0" /></label>
        </template>
      </template>
      <label v-if="account"><input v-model="enabled" type="checkbox" :disabled="self" /> {{ t('administration.enableAccount') }}</label>
      <label>{{ t('administration.notificationEmailOptional') }}<input v-model.trim="email" type="email" maxlength="254" autocomplete="off" /></label>
      <div class="row">
        <label v-for="role in ['system_admin', 'security_admin']" :key="role">
          <input v-model="roles" type="checkbox" :value="role" :disabled="self" /> {{ roleNames[role] }}
        </label>
      </div>
      <div class="grid">
        <label v-for="team in teams" :key="team.id">{{ team.name }}
          <select v-model="memberships[team.id]">
            <option value="">{{ t('administration.notAMember') }}</option>
            <option v-for="role in ['team_owner', 'developer', 'viewer']" :key="role" :value="role">{{ roleNames[role] }}</option>
          </select>
        </label>
      </div>
      <small v-if="account">{{ t('administration.afterSavingThisAccountMust') }}</small>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="row"><button class="primary" :disabled="busy">{{ t('administration.saveAccount') }}</button>
        <button type="button" class="quiet" @click="emit('close')">{{ t('common.cancel') }}</button></div>
    </form>
    <form v-if="account && !account.oidc && !self" @submit.prevent="reset">
      <h3>{{ t('administration.resetSignInFactors') }}</h3>
      <label>{{ t('administration.newPasswordAtLeast12') }}<input v-model="password" type="password" minlength="12" autocomplete="new-password" /></label>
      <label>{{ t('administration.newTotpSetupKeyBase32') }}<input v-model.trim="totp" type="password" autocomplete="off" /></label>
      <small>{{ t('administration.aResetImmediatelyInvalidatesThe') }}</small>
      <div class="row"><button :disabled="busy || !password && !totp">{{ t('administration.reset') }}</button></div>
    </form>
    <p v-else-if="self" class="muted">{{ t('administration.changeYourOwnPasswordAnd') }}</p>
  </section>
</template>
