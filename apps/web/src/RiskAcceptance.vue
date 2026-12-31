<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import type { AlertDetail } from './alert'
import { labelMap, t } from './i18n'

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
const decisions: Record<string, string> = labelMap({ approved: 'alerts.approved', rejected: 'alerts.rejected', withdrawn: 'alerts.noLongerValid' })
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
  <section v-if="alert.requests.length || alert.actions.includes('request')" class="ds-panel">
    <h2 id="risk">{{ t('alerts.riskAcceptance') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <article v-for="r in alert.requests" :key="r.id" class="record">
      <strong>{{ r.decision ? decisions[r.decision] : t('alerts.waitingForApproval') }}</strong> {{ t('alerts.until', { expiresAt: time(r.expiresAt) }) }}
      <p class="text">{{ r.rationale }}</p>
      <small>{{ t('alerts.scopeRequestedByOn', { list: r.builds.join(t('common.separator')), requestedByName: r.requestedBy.name, requestedAt: time(r.requestedAt) }) }}</small>
      <template v-if="r.decidedBy"><p class="text">{{ r.reason }}</p><small>{{ t('alerts.decidedByOn', { decidedByName: r.decidedBy.name, decidedAt: time(r.decidedAt) }) }}</small></template>
    </article>
    <form v-if="pending && alert.actions.includes('decide')" :aria-label="t('alerts.approveRiskAcceptance')" @submit.prevent="decide(true)">
      <label>{{ t('alerts.rationaleForApprovingOrRejecting') }}<textarea v-model.trim="reason" rows="2" maxlength="2000" required></textarea></label>
      <div class="row"><button :disabled="busy">{{ t('alerts.approve') }}</button>
        <button type="button" class="quiet" :disabled="busy || !reason" @click="decide(false)">{{ t('alerts.reject') }}</button></div>
    </form>
    <p v-else-if="pending" class="muted">{{ t('alerts.aSecurityAdministratorOtherThan') }}</p>
    <form v-if="alert.actions.includes('request')" aria-labelledby="risk" @submit.prevent="request">
      <p class="muted">{{ t('alerts.theVulnerabilityIsStillPresent') }}</p>
      <fieldset>
        <legend>{{ t('alerts.scopeMustCoverAllAffected') }}</legend>
        <label v-for="v in affected" :key="v.id"><input v-model="scope" type="checkbox" :value="v.id" /> {{ t('alerts.versionBuild2', { version: v.version, build: v.name }) }}</label>
      </fieldset>
      <label>{{ t('alerts.expiresOnOneYearAt') }}<input v-model="until" type="date" :min="day(0)" :max="day(364)" required /></label>
      <label>{{ t('alerts.rationale2') }}<textarea v-model.trim="rationale" rows="2" maxlength="2000" required></textarea></label>
      <div><button :disabled="busy || !scope.length">{{ t('alerts.requestRiskAcceptance') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
.text { margin: .3rem 0; white-space: pre-line; overflow-wrap: anywhere; }
form { margin-top: 1rem; }
</style>
