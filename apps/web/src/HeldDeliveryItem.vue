<script setup lang="ts">
import { shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { channels, noticeKinds, problemOf } from './notification'
import type { HeldDelivery } from './recovery'

const { item } = defineProps<{ item: HeldDelivery }>()
const emit = defineEmits<{ decided: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const open = shallowRef(false)
const decision = shallowRef('skip')
const reason = shallowRef('')
const evidence = shallowRef('')
function send() {
  run(async () => {
    await session.api('recovery/deliveries/' + item.id + '/decisions', 'POST', { version: item.version, decision: decision.value, reason: reason.value, evidence: evidence.value })
    emit('decided')
  })
}
</script>

<template>
  <article class="record">
    <div class="row spread">
      <strong>{{ channels[item.channel] }} · {{ item.target }}</strong>
      <button v-if="item.state === 'held'" type="button" class="quiet" :aria-expanded="open" @click="open = !open">核對</button>
    </div>
    <div class="row tags">
      <span>{{ noticeKinds[item.kind] }}{{ item.vulnerability ? ' ' + item.vulnerability : '' }}</span>
      <span>{{ item.dueAt ? '原定 ' + time(item.dueAt) + ' 送出' : '備份時正在派送' }}</span>
      <span v-if="item.state === 'held' && item.obstacle" class="tag">目前已失效：{{ problemOf(item.obstacle) }}</span>
    </div>
    <p v-if="item.decision">{{ item.decision.decision === 'resend' ? '補送' : '略過' }}：{{ item.decision.reason }}（依據：{{ item.decision.evidence }}）
      <small>{{ item.decision.decidedBy }}，{{ time(item.decision.decidedAt) }}</small></p>
    <form v-if="open && item.state === 'held'" @submit.prevent="send">
      <p v-if="error" role="alert">{{ error }}</p>
      <label>處理方式<select v-model="decision"><option value="skip">略過，不再送出</option><option value="resend">補送一次</option></select></label>
      <label>理由<input v-model="reason" required maxlength="1000"></label>
      <label>查證依據<input v-model="evidence" required maxlength="1000" placeholder="例如郵件閘道紀錄或收件人回覆"></label>
      <div><button :disabled="busy">記錄決定</button></div>
    </form>
  </article>
</template>
