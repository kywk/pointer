<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue'
import { Refusal, useSession } from './session'
import { useTask } from './useTask'

const session = useSession()
const { run, busy, error } = useTask()
const options = shallowRef<{ csrf: string; oidc: boolean }>()
const name = shallowRef('')
const password = shallowRef('')
const code = shallowRef('')
const challenge = shallowRef(false)
// The server forgets a verified password after three minutes.
const patience = 180000
let deadline = 0
let timer: ReturnType<typeof setTimeout> | undefined
async function prepare() {
  clearTimeout(timer)
  challenge.value = false
  code.value = ''
  options.value = await session.api('sessions/options')
}
function expire() {
  run(async () => {
    await prepare()
    throw Error('驗證已逾時，請重新輸入帳號與密碼。')
  })
}
onMounted(() => run(prepare))
onUnmounted(() => clearTimeout(timer))
function login() {
  run(async () => {
    try {
      const data = challenge.value ? { code: code.value } : { name: name.value, password: password.value }
      const result = await session.api<{ mfaRequired: boolean }>(
        challenge.value ? 'sessions/mfa' : 'sessions', 'POST', data, options.value?.csrf,
      )
      if (result.mfaRequired) {
        challenge.value = true
        deadline = Date.now() + patience
        timer = setTimeout(expire, patience)
      } else await session.refresh()
    } catch (e) {
      // The timer does nothing while a request is under way.
      if (!challenge.value || e instanceof Refusal && e.code === 'challenge_expired' || Date.now() >= deadline) await prepare()
      throw e
    } finally {
      code.value = password.value = ''
    }
  })
}
</script>

<template>
  <section class="login">
    <h1>{{ challenge ? '兩步驟驗證' : '登入情報站' }}</h1>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="session.notice" role="status">{{ session.notice }}</p>
    <form v-if="options" @submit.prevent="login">
      <template v-if="challenge">
        <label>驗證器的六位數代碼<input v-model="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required autofocus /></label>
      </template>
      <template v-else>
        <label>帳號<input v-model.trim="name" autocomplete="username" required /></label>
        <label>密碼<input v-model="password" type="password" autocomplete="current-password" required /></label>
      </template>
      <button :disabled="busy">{{ challenge ? '驗證' : '登入' }}</button>
      <button v-if="challenge" type="button" class="quiet" @click="run(prepare)">返回登入</button>
      <a v-else-if="options.oidc" class="quiet" href="/api/v1/oidc/start">使用企業帳號登入</a>
    </form>
    <button v-else-if="!busy" @click="run(prepare)">重新連線</button>
  </section>
</template>

<style scoped>
.login { max-width: 25rem; margin: 9vh auto 2rem; padding: clamp(1.25rem, 4vw, 2.6rem); }
.login h1 { margin-bottom: 1.6rem; }
.login .quiet { text-align: center; }
</style>
