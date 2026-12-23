<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import InboxLink from './InboxLink.vue'
import LoginPanel from './LoginPanel.vue'
import StaleNotice from './StaleNotice.vue'
import StatusPanel from './StatusPanel.vue'

const session = useSession()
const route = useRoute()
const router = useRouter()
const { run, error } = useTask()
const ready = shallowRef(false)
onMounted(async () => {
  try { await session.refresh() } catch { /* LoginPanel checks availability. */ }
  ready.value = true
})
function signOut() {
  run(async () => {
    await session.logout()
    await router.replace('/')
  })
}
</script>

<template>
  <header>
    <div class="brand"><strong>Pointer</strong> 資安前線情報站</div>
    <div v-if="session.user" class="row">{{ session.user.name }}
      <button class="quiet" @click="signOut">登出</button>
    </div>
  </header>
  <nav v-if="session.user">
    <RouterLink to="/">服務範圍</RouterLink>
    <RouterLink to="/alerts">告警與處理</RouterLink>
    <RouterLink to="/assessments">風險判定</RouterLink>
    <RouterLink to="/intelligence">威脅情報</RouterLink>
    <RouterLink to="/sources">情資來源</RouterLink>
    <InboxLink :key="'inbox' + session.user.id" />
    <template v-if="session.admin">
      <RouterLink to="/accounts">團隊與帳號</RouterLink>
      <RouterLink to="/integrations">整合憑證</RouterLink>
      <RouterLink to="/notification-settings">通知設定</RouterLink>
      <RouterLink to="/audit">稽核紀錄</RouterLink>
    </template>
  </nav>
  <main>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="ready">
      <StaleNotice v-if="session.user" :key="'stale' + session.user.id" />
      <LoginPanel v-if="!session.user" />
      <p v-else-if="route.meta.admin && !session.admin">無管理權限。<RouterLink to="/">查看服務範圍</RouterLink></p>
      <RouterView v-else :key="session.user.id" />
    </template>
    <footer><StatusPanel /></footer>
  </main>
</template>
