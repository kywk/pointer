<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { channels, deliveryStates, problemOf, type Delivery } from './notification'
import { t } from './i18n'

const { mail, slack } = defineProps<{ mail: boolean; slack: boolean }>()
const session = useSession()
const { run, busy, error } = useTask()
const choice = shallowRef('')
const target = shallowRef('')
const outcome = shallowRef<Delivery>()
const open = computed(() => Object.keys(channels).filter(c => c === 'mail' ? mail : slack))
function send() {
  outcome.value = undefined
  run(async () => {
    const { id } = await session.api<{ id: number }>('notification-settings/tests', 'POST', { channel: choice.value, target: target.value })
    for (let i = 0; i < 40; i++) {
      const d = await session.api<Delivery>('deliveries/' + id)
      // A failed try stays pending until the next one.
      if (d.attempts && d.state !== 'sending') {
        outcome.value = d
        return
      }
      await new Promise(resolve => setTimeout(resolve, 750))
    }
    throw Error(t('notifications.noResultYetCheckThe'))
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2 id="test">{{ t('notifications.testChannel') }}</h2>
    <p v-if="!open.length">{{ t('notifications.saveAndEnableEmailOr') }}</p>
    <form v-else aria-labelledby="test" @submit.prevent="send">
      <p class="muted">{{ t('notifications.usesTheSavedSettingsOnly') }}</p>
      <div class="grid">
        <label>{{ t('notifications.channel') }}<select v-model="choice" required @change="target = ''"><option v-for="c in open" :key="c" :value="c">{{ channels[c] }}</option></select></label>
        <label>{{ choice === 'slack' ? t('notifications.channelId') : t('notifications.recipientAddress') }}<input v-model.trim="target" :type="choice === 'slack' ? 'text' : 'email'" required /></label>
      </div>
      <p v-if="error" role="alert">{{ error }}</p>
      <p v-if="outcome" role="status">{{ outcome.state === 'sent' ? t('notifications.testMessageSent') : t('notifications.testMessageNotDelivered', { problemOf: problemOf(outcome.error), state: deliveryStates[outcome.state] }) }}</p>
      <div><button :disabled="busy">{{ busy ? t('notifications.sending2') : t('notifications.sendTestMessage') }}</button></div>
    </form>
  </section>
</template>
