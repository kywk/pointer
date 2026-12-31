<script setup lang="ts">
import { useInbox } from './inbox'
import { useTask } from './useTask'

const inbox = useInbox()
const { run, busy } = useTask()
</script>

<template>
  <section class="ds-panel row spread">
    <p v-if="!inbox.supported">這個瀏覽器不支援彈窗。所有通知仍會保留在此頁。</p>
    <p v-else-if="inbox.permission === 'granted'">瀏覽器彈窗已開啟。Pointer 頁面開啟時，會顯示新的通知。</p>
    <p v-else-if="inbox.permission === 'denied'">瀏覽器已封鎖彈窗，請至瀏覽器的網站設定調整。所有通知仍會保留在此頁。</p>
    <template v-else>
      <p>開啟瀏覽器彈窗，可在使用其他分頁時得知新的通知。</p>
      <button type="button" class="quiet" :disabled="busy" @click="run(inbox.enable)">開啟彈窗</button>
    </template>
  </section>
</template>

<style scoped>
p { margin: 0; }
</style>
