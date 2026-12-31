<script setup lang="ts">
import { shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { channels, noticeKinds, problemOf } from './notification'
import type { HeldDelivery } from './recovery'
import { t } from './i18n'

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
      <button v-if="item.state === 'held'" type="button" class="quiet" :aria-expanded="open" @click="open = !open">{{ t('notifications.review') }}</button>
    </div>
    <div class="row tags">
      <span>{{ noticeKinds[item.kind] }}{{ item.vulnerability ? ' ' + item.vulnerability : '' }}</span>
      <span>{{ item.dueAt ? t('notifications.wasDue', { dueAt: time(item.dueAt) }) : t('notifications.wasBeingSentDuringThe') }}</span>
      <span v-if="item.state === 'held' && item.obstacle" >{{ t('notifications.noLongerValid', { problemOf: problemOf(item.obstacle) }) }}</span>
    </div>
    <p v-if="item.decision">{{ t('notifications.evidence', { decision: item.decision.decision === 'resend' ? t('notifications.resend') : t('notifications.skip'), reason: item.decision.reason, evidence: item.decision.evidence }) }}
      <small>{{ t('notifications.decidedbyDecidedAt', { decidedBy: item.decision.decidedBy, decidedAt: time(item.decision.decidedAt) }) }}</small></p>
    <form v-if="open && item.state === 'held'" @submit.prevent="send">
      <p v-if="error" role="alert">{{ error }}</p>
      <label>{{ t('notifications.decision') }}<select v-model="decision"><option value="skip">{{ t('notifications.skipDoNotSend') }}</option><option value="resend">{{ t('notifications.resendOnce') }}</option></select></label>
      <label>{{ t('notifications.reason') }}<input v-model="reason" required maxlength="1000"></label>
      <label>{{ t('notifications.evidence2') }}<input v-model="evidence" required maxlength="1000" :placeholder="t('notifications.forExampleMailGatewayLogs')"></label>
      <div><button :disabled="busy">{{ t('notifications.recordDecision') }}</button></div>
    </form>
  </article>
</template>
