<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { newTotpKey, useSession } from './session'
import { useTask } from './useTask'
import { t } from './i18n'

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
      session.notice = t('administration.changedSignInAgain', { change: change.value === 'password' ? t('administration.password') : t('administration.authenticator') })
      session.user = undefined
    } finally {
      password.value = code.value = newPassword.value = newCode.value = ''
    }
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.signInSecurity') }}</h1></header>
  <section v-if="session.user?.oidc" class="ds-panel"><p>{{ t('administration.theIdentityServiceOfYour') }}</p></section>
  <section v-else class="ds-panel">
    <form @submit.prevent="save">
      <label>{{ t('administration.whatToChange') }}<select v-model="change">
        <option value="password">{{ t('administration.password') }}</option><option value="totp">{{ t('administration.authenticatorTotp') }}</option>
      </select></label>
      <label>{{ t('administration.currentPassword') }}<input v-model="password" type="password" autocomplete="current-password" required /></label>
      <label v-if="session.user?.totpEnrolled">{{ t('administration.6DigitCodeFromThe') }}<input v-model="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required /></label>
      <label v-if="change === 'password'">{{ t('administration.newPasswordAtLeast12Characters') }}<input v-model="newPassword" type="password" minlength="12" autocomplete="new-password" required /></label>
      <template v-else>
        <p>{{ t('administration.addThisKeyToYour') }}<code class="key">{{ key }}</code> <a :href="link">{{ t('administration.openInTheAuthenticatorOn') }}</a></p>
        <label>{{ t('administration.6DigitCodeFromTheNewAuthenticator') }}<input v-model="newCode" autocomplete="off" inputmode="numeric" pattern="[0-9]{6}" required /></label>
      </template>
      <small>{{ t('administration.afterTheChangeYouMust') }}</small>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="row"><button class="primary" :disabled="busy">{{ t('administration.change') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
.key { overflow-wrap: anywhere; }
</style>
