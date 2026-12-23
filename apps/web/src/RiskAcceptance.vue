<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import type { AlertDetail } from './alert'

const { alert } = defineProps<{ alert: AlertDetail }>()
const emit = defineEmits<{ changed: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const scope = shallowRef<number[]>([])
const rationale = shallowRef('')
const until = shallowRef('')
const reason = shallowRef('')
const affected = computed(() => alert.versions.filter(v => v.state === 'affected'))
const pending = computed(() => alert.requests.find(r => !r.decision))
const decisions: Record<string, string> = { approved: '已核准', rejected: '已拒絕', withdrawn: '已失效' }
const day = (offset: number) => {
  const date = new Date()
  date.setDate(date.getDate() + offset)
  return [date.getFullYear(), String(date.getMonth() + 1).padStart(2, '0'), String(date.getDate()).padStart(2, '0')].join('-')
}

function submit(path: string, data: object) {
  run(async () => {
    try {
      await session.api(path, 'POST', { version: alert.version, ...data })
      rationale.value = reason.value = ''
    } finally {
      emit('changed')
    }
  })
}
function request() {
  // The chosen day counts in full, in the reader's time zone.
  submit('alerts/' + alert.id + '/risk-requests', { builds: scope.value, rationale: rationale.value, expiresAt: new Date(until.value + 'T23:59:59').toISOString() })
}
function decide(approve: boolean) {
  submit('risk-requests/' + pending.value!.id + '/decisions', { approve, reason: reason.value })
}
</script>

<template>
  <section v-if="alert.requests.length || alert.actions.includes('request')">
    <h2 id="risk">接受風險</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <article v-for="r in alert.requests" :key="r.id" class="record">
      <strong>{{ r.decision ? decisions[r.decision] : '等待核准' }}</strong> · 至 {{ time(r.expiresAt) }}
      <p class="text">{{ r.rationale }}</p>
      <small>範圍 {{ r.builds.join('、') }} · {{ r.requestedBy.name }} 於 {{ time(r.requestedAt) }} 申請</small>
      <template v-if="r.decidedBy"><p class="text">{{ r.reason }}</p><small>{{ r.decidedBy.name }} 於 {{ time(r.decidedAt) }} 決定</small></template>
    </article>
    <form v-if="pending && alert.actions.includes('decide')" aria-label="核准接受風險" @submit.prevent="decide(true)">
      <label>核准或拒絕的依據<textarea v-model.trim="reason" rows="2" maxlength="2000" required></textarea></label>
      <div class="row"><button :disabled="busy">核准</button>
        <button type="button" class="quiet" :disabled="busy || !reason" @click="decide(false)">拒絕</button></div>
    </form>
    <p v-else-if="pending" class="muted">由申請人以外的資安管理者核准。</p>
    <form v-if="alert.actions.includes('request')" aria-labelledby="risk" @submit.prevent="request">
      <p class="muted">漏洞仍然存在。期限內若新列入已知遭利用漏洞或升為重大，會立即要求重新審查。</p>
      <fieldset>
        <legend>適用範圍（需涵蓋所有受影響版本）</legend>
        <label v-for="v in affected" :key="v.id"><input v-model="scope" type="checkbox" :value="v.id" /> 版本 {{ v.version }} · 建置 {{ v.name }}</label>
      </fieldset>
      <label>到期日（最長一年）<input v-model="until" type="date" :min="day(0)" :max="day(364)" required /></label>
      <label>理由<textarea v-model.trim="rationale" rows="2" maxlength="2000" required></textarea></label>
      <div><button :disabled="busy || !scope.length">申請接受風險</button></div>
    </form>
  </section>
</template>

<style scoped>
fieldset { margin: 0; padding: .9rem; border: 1px solid var(--rule); border-radius: .4rem; min-width: 0; }
legend { font-size: .94rem; font-weight: 550; }
.text { margin: .3rem 0; white-space: pre-line; overflow-wrap: anywhere; }
form { margin-top: 1rem; }
</style>
