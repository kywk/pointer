<script setup lang="ts">
import { useInbox } from './inbox'
import { useTask } from './useTask'
import { t } from './i18n'

const inbox = useInbox()
const { run, busy } = useTask()
</script>

<template>
  <section class="ds-panel row spread">
    <p v-if="!inbox.supported">{{ t('notifications.thisBrowserDoesNotSupport') }}</p>
    <p v-else-if="inbox.permission === 'granted'">{{ t('notifications.browserPopUpsAreOn') }}</p>
    <p v-else-if="inbox.permission === 'denied'">{{ t('notifications.theBrowserHasBlockedPop') }}</p>
    <template v-else>
      <p>{{ t('notifications.turnOnBrowserPopUps') }}</p>
      <button type="button" class="quiet" :disabled="busy" @click="run(inbox.enable)">{{ t('notifications.turnOnPopUps') }}</button>
    </template>
  </section>
</template>

<style scoped>
p { margin: 0; }
</style>
