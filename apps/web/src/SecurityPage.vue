<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { newTotpKey, useSession } from './session'
import { useTask } from './useTask'

const session = useSession()
const { run, busy, error } = useTask()
const change = shallowRef<'password' | 'totp'>('password')
const password = shallowRef('')
const code = shallowRef('')
const newPassword = shallowRef('')
const key = shallowRef(newTotpKey())
const newCode = shallowRef('')
const link = computed(() => `otpauth://totp/Pointer:${encodeURIComponent(session.user?.name ?? '')}?secret=${key.value}&issuer=Pointer`)

function save() {
  run(async () => {
    try {
      const proof = { password: password.value, code: code.value }
      if (change.value === 'password') await session.api('me/password', 'PUT', { ...proof, newPassword: newPassword.value })
      else await session.api('me/totp', 'PUT', { ...proof, totp: key.value, newCode: newCode.value })
      session.notice = (change.value === 'password' ? '密碼' : '驗證器') + '已變更，請重新登入。'
      session.user = undefined
    } finally {
      password.value = code.value = newPassword.value = newCode.value = ''
    }
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">登入安全</h1></header>
  <section v-if="session.user?.oidc" class="ds-panel"><p>企業帳號的密碼與驗證器由公司的身分服務管理。</p></section>
  <section v-else class="ds-panel">
    <form @submit.prevent="save">
      <label>要變更的項目<select v-model="change">
        <option value="password">密碼</option><option value="totp">驗證器（TOTP）</option>
      </select></label>
      <label>目前的密碼<input v-model="password" type="password" autocomplete="current-password" required /></label>
      <label v-if="session.user?.totpEnrolled">目前驗證器的六位數代碼<input v-model="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required /></label>
      <label v-if="change === 'password'">新密碼（至少 12 字元）<input v-model="newPassword" type="password" minlength="12" autocomplete="new-password" required /></label>
      <template v-else>
        <p>將這組金鑰加入驗證器：<code class="key">{{ key }}</code> <a :href="link">在這部裝置的驗證器開啟</a></p>
        <label>新驗證器的六位數代碼<input v-model="newCode" autocomplete="off" inputmode="numeric" pattern="[0-9]{6}" required /></label>
      </template>
      <small>變更後，所有裝置都必須重新登入。</small>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="row"><button class="primary" :disabled="busy">變更</button></div>
    </form>
  </section>
</template>

<style scoped>
.key { overflow-wrap: anywhere; }
</style>
