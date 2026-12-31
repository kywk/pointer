<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { channels, deliveryStates, problemOf, type Delivery } from './notification'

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
    throw Error('尚未取得結果，請到派送紀錄查看。')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2 id="test">測試管道</h2>
    <p v-if="!open.length">儲存並啟用電子郵件或 Slack 後，可在這裡寄送測試訊息。</p>
    <form v-else aria-labelledby="test" @submit.prevent="send">
      <p class="muted">使用已儲存的設定。請只寄給你有權測試的收件端。</p>
      <div class="grid">
        <label>管道<select v-model="choice" required @change="target = ''"><option v-for="c in open" :key="c" :value="c">{{ channels[c] }}</option></select></label>
        <label>{{ choice === 'slack' ? '頻道編號' : '收件地址' }}<input v-model.trim="target" :type="choice === 'slack' ? 'text' : 'email'" required /></label>
      </div>
      <p v-if="error" role="alert">{{ error }}</p>
      <p v-if="outcome" role="status">{{ outcome.state === 'sent' ? '測試訊息已送出。' : '測試訊息未送達：' + problemOf(outcome.error) + '（' + deliveryStates[outcome.state] + '）' }}</p>
      <div><button :disabled="busy">{{ busy ? '寄送中' : '寄送測試訊息' }}</button></div>
    </form>
  </section>
</template>
