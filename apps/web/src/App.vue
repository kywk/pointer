<script setup lang="ts">
import { onMounted, shallowRef, useTemplateRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePageFocus } from './usePageFocus'
import LoginPanel from './LoginPanel.vue'
import SiteNavigation from './SiteNavigation.vue'
import StaleNotice from './StaleNotice.vue'
import StatusPanel from './StatusPanel.vue'

const session = useSession()
const route = useRoute()
const router = useRouter()
const { run, error } = useTask()
const ready = shallowRef(false)
const main = useTemplateRef('main')
const { announced } = usePageFocus(main)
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
  <a class="skip" href="#content" @click.prevent="main?.focus()">跳到主內容</a>
  <header>
    <div class="brand"><strong>Pointer</strong> 資安前線情報站</div>
    <div v-if="session.user" class="row">{{ session.user.name }}
      <RouterLink to="/security">登入安全</RouterLink>
      <button class="quiet" @click="signOut">登出</button>
    </div>
  </header>
  <SiteNavigation v-if="session.user" :key="'nav' + session.user.id" />
  <p class="announcer" aria-live="polite">{{ announced }}</p>
  <main id="content" ref="main" tabindex="-1">
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="ready">
      <StaleNotice v-if="session.user" :key="'stale' + session.user.id" />
      <LoginPanel v-if="!session.user" />
      <p v-else-if="!session.admits(route.meta.admin)">無管理權限。<RouterLink to="/">回到總覽</RouterLink></p>
      <RouterView v-else :key="session.user.id + route.path" />
    </template>
    <footer><StatusPanel /></footer>
  </main>
</template>

<style scoped>
.skip { position: absolute; top: -10rem; left: .5rem; z-index: 1; padding: .6rem .95rem; background: white; border-radius: .4rem; }
.skip:focus { top: .5rem; }
.announcer { position: absolute; width: 1px; height: 1px; margin: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
</style>
