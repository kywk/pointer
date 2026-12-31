<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, shallowRef, useTemplateRef, watch } from 'vue'
import UiIcon from './UiIcon.vue'
import DisplayPrefs from './DisplayPrefs.vue'
import { locale, t } from './i18n'
import { Refusal, useSession } from './session'
import { useTask } from './useTask'

const demoMode = import.meta.env.VITE_DEMO_MODE === '1'
const demoIdentities = [
  { id: 'system_admin', get label() { return t('ui.systemAdministrator') }, name: 'alex.admin', password: 'demo-password' },
  { id: 'security_admin', get label() { return t('ui.securityAdministrator') }, name: 'claire.sec', password: 'demo-password' },
  { id: 'team_owner', get label() { return t('ui.teamLead') }, name: 'mei.owner', password: 'demo-password' },
  { id: 'developer', get label() { return t('ui.developer') }, name: 'ken.dev', password: 'demo-password' },
  { id: 'viewer', get label() { return t('ui.viewer') }, name: 'pat.viewer', password: 'demo-password' },
] as const

const session = useSession()
const { run, busy, error } = useTask()
const options = shallowRef<{ csrf: string; oidc: boolean }>()
const selectedDemoIdentity = shallowRef<string>(demoMode ? demoIdentities[0].id : '')
const name = shallowRef(demoMode ? demoIdentities[0].name : '')
const password = shallowRef(demoMode ? demoIdentities[0].password : '')
const code = shallowRef('')
const verification = useTemplateRef('verification')
const challenge = shallowRef(false)
// The server forgets a verified password after three minutes.
const patience = 180000
let deadline = 0
let timer: ReturnType<typeof setTimeout> | undefined

function syncDemoIdentity(identityId: string) {
  if (!demoMode) return
  const matched = demoIdentities.find(item => item.id === identityId)
  if (!matched) return
  name.value = matched.name
  password.value = matched.password
}

if (demoMode) {
  watch(selectedDemoIdentity, syncDemoIdentity)
}

async function prepare() {
  clearTimeout(timer)
  challenge.value = false
  code.value = ''
  options.value = await session.api('sessions/options')
  if (demoMode) syncDemoIdentity(selectedDemoIdentity.value)
}
function expire() {
  run(async () => {
    await prepare()
    throw Error(t('ui.theVerificationTimedOutEnter'))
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
        await nextTick()
        verification.value?.focus()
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
  <div class="login">
    <button class="ds-prefs-button" type="button" popovertarget="display-prefs"><UiIcon name="administration" :size="16" />{{ t('theme.open') }}</button>
    <div id="display-prefs" class="ds-prefs" popover><DisplayPrefs /></div>
    <div class="poster ds-art">
      <img src="/brand/login-art.webp" alt="" width="670" height="430" fetchpriority="high" decoding="async" />
      <strong>{{ t('app.name') }}</strong>
      <span>{{ t('app.tagline') }}</span>
    </div>
    <div class="panel">
      <h1>{{ challenge ? t('login.mfaTitle') : t('login.title') }}</h1>
      <p v-if="error" role="alert">{{ error }}</p>
      <p v-else-if="session.notice" role="status">{{ session.notice }}</p>
      <form v-if="options || !error" @submit.prevent="login">
        <template v-if="challenge">
          <label>{{ t('login.totpCode') }}<input ref="verification" v-model="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required /></label>
        </template>
        <template v-else>
          <label v-if="demoMode" class="demo-picker">
            {{ t('ui.demoRoleIdentity') }}
            <select id="demo-identity" v-model="selectedDemoIdentity">
              <option v-for="item in demoIdentities" :key="item.id" :value="item.id">{{ item.label }}</option>
            </select>
          </label>
          <label>{{ t('login.username') }}<span class="field"><UiIcon name="user" /><input v-model.trim="name" autocomplete="username" required /></span></label>
          <label>{{ t('login.password') }}<span class="field"><UiIcon name="lock" /><input v-model="password" type="password" autocomplete="current-password" required /></span></label>
        </template>
        <button class="primary" :disabled="busy || !options">{{ challenge ? t('login.verify') : t('login.submit') }}</button>
        <button v-if="challenge" type="button" class="quiet" @click="run(prepare)">{{ t('login.backToLogin') }}</button>
        <a v-else-if="options?.oidc" class="quiet" href="/api/v1/oidc/start"><UiIcon name="office" />{{ t('login.oidc') }}</a>
      </form>
      <button v-else-if="!busy" @click="run(prepare)">{{ t('login.reconnect') }}</button>
    </div>
  </div>
</template>

<style scoped>
.login { display: grid; grid-template-columns: 55% 45%; min-height: calc(100svh - 56px); }
.poster {
  display: grid; align-content: center; justify-items: center; gap: 12px; padding: 24px;
  color: light-dark(var(--ink), #11161b); font-size: 18px;
}
.poster img { width: 100%; max-width: 670px; height: min(50svh, 430px); object-fit: contain; }
.poster strong { font: 700 54px/1.1 var(--font-sans); letter-spacing: -0.03em; }
.panel { width: min(400px, 100% - 48px); margin: auto; padding-block: 32px; }
h1 { margin: 0 0 24px; font-size: 28px; }
form { gap: 20px; }
.login input, .login select, .panel button, .login .quiet { min-height: 48px; font-size: 16px; }
.demo-picker select { width: 100%; }
.field { display: block; position: relative; }
.field svg { position: absolute; left: 14px; top: 14px; color: var(--color-text-secondary); }
.field input { padding-left: 44px; }
.quiet { display: flex; align-items: center; justify-content: center; gap: 8px; }
@media (max-width: 800px) {
  .login { grid-template-columns: 100%; grid-template-rows: auto 1fr; }
  .poster { gap: 4px; font-size: 15px; }
  .poster strong { font-size: 34px; }
  .poster img { height: min(24svh, 220px); }
}
@media (max-height: 720px) and (max-width: 800px), (max-height: 480px) {
  .login { display: block; }
  .poster { display: flex; justify-content: center; flex-wrap: wrap; align-items: center; gap: 10px; padding: 12px; }
  .poster img { display: none; }
  .poster strong { font-size: 24px; }
  .panel { padding-block: 16px; }
  form { gap: 12px; }
}
</style>
