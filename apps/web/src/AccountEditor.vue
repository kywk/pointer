<script setup lang="ts">
import { reactive, shallowRef } from 'vue'
import { useSession, roleNames, type Named } from './session'
import type { RecordAccount } from './AccountPage.vue'
import { useTask } from './useTask'

const { account, teams } = defineProps<{ account: RecordAccount | null; teams: Named[] }>()
const emit = defineEmits<{ close: []; saved: [] }>()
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
</script>

<template>
  <section>
    <h2>{{ account ? '編輯 ' + account.name : '新增帳號' }}</h2>
    <form @submit.prevent="save">
      <template v-if="!account">
        <label>帳號名稱<input v-model.trim="name" required /></label>
        <label>登入方式<select v-model="oidc">
          <option :value="false">本機</option><option :value="true">企業 OIDC</option>
        </select></label>
        <label v-if="oidc">企業身分主體（sub）<input v-model.trim="subject" required /></label>
        <template v-else>
          <label>密碼（至少 12 字元）<input v-model="password" type="password" minlength="12" autocomplete="new-password" required /></label>
          <label>TOTP 設定金鑰（Base32，管理者必填）<input v-model.trim="totp" type="password" autocomplete="off" :required="roles.length > 0" /></label>
        </template>
      </template>
      <label v-if="account"><input v-model="enabled" type="checkbox" :disabled="self" /> 啟用帳號</label>
      <label>通知信箱（選填）<input v-model.trim="email" type="email" maxlength="254" autocomplete="off" /></label>
      <div class="row">
        <label v-for="role in ['system_admin', 'security_admin']" :key="role">
          <input v-model="roles" type="checkbox" :value="role" :disabled="self" /> {{ roleNames[role] }}
        </label>
      </div>
      <div class="grid">
        <label v-for="team in teams" :key="team.id">{{ team.name }}
          <select v-model="memberships[team.id]">
            <option value="">不加入</option>
            <option v-for="role in ['team_owner', 'developer', 'viewer']" :key="role" :value="role">{{ roleNames[role] }}</option>
          </select>
        </label>
      </div>
      <small v-if="account">儲存後，這個帳號必須重新登入。</small>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="row"><button :disabled="busy">儲存帳號</button>
        <button type="button" class="quiet" @click="emit('close')">取消</button></div>
    </form>
  </section>
</template>
