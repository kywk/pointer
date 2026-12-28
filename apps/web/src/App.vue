<script setup lang="ts">
import { onMounted, shallowRef, useTemplateRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePageFocus } from './usePageFocus'
import { t } from './i18n'
import ConfirmDialog from './ConfirmDialog.vue'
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
const { announced, heading } = usePageFocus(main)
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
  <a class="skip" href="#content" @click.prevent="main?.focus()">{{ t('app.skipToContent') }}</a>
  <p class="announcer" aria-live="polite">{{ announced }}</p>
  <SiteNavigation v-if="session.user" :key="'nav' + session.user.id" :heading="heading" @sign-out="signOut">
    <main id="content" ref="main" tabindex="-1">
      <p v-if="error" role="alert">{{ error }}</p>
      <template v-if="ready">
        <StaleNotice :key="'stale' + session.user.id" />
        <p v-if="!session.admits(route.meta.admin)">{{ t('app.noAdminPermission') }}<RouterLink to="/">{{ t('app.backToOverview') }}</RouterLink></p>
        <RouterView v-else :key="session.user.id + route.path" />
      </template>
      <footer><StatusPanel /></footer>
    </main>
  </SiteNavigation>
  <main v-else class="guest" id="content" ref="main" tabindex="-1">
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="ready">
      <LoginPanel />
    </template>
    <footer><StatusPanel /></footer>
  </main>
  <ConfirmDialog />
</template>

<style scoped>
.skip { position: absolute; top: -10rem; left: .5rem; z-index: 10; padding: .6rem .95rem; background: white; border-radius: .4rem; }
.skip:focus { top: .5rem; }
.announcer { position: absolute; width: 1px; height: 1px; margin: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
</style>
