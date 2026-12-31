<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { rematchFailed, verdicts, type AssessmentDetail } from './assessment'
import { t } from './i18n'

const { assessment, allowed } = defineProps<{ assessment: AssessmentDetail; allowed: boolean }>()
const emit = defineEmits<{ saved: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const conclusion = shallowRef('')
const rationale = shallowRef('')
// A repeated click after a lost answer must not record a second review.
// Another answer is another request.
let key = crypto.randomUUID()
watch([conclusion, rationale], () => { key = crypto.randomUUID() })
function save() {
  run(async () => {
    const { jobId } = await session.start('assessments/' + assessment.id + '/reviews', key, { conclusion: conclusion.value, rationale: rationale.value })
    if ((await session.finished(jobId)).state === 'failed') throw Error(rematchFailed())
    emit('saved')
  })
}
</script>

<template>
  <section v-if="allowed || assessment.reviews.length" class="ds-panel">
    <h2>{{ t('alerts.securityReview') }}</h2>
    <div v-for="r in assessment.reviews" :key="r.id" class="record">
      <strong>{{ verdicts[r.conclusion] }}</strong> <span v-if="!r.applies" class="ds-status">{{ t('alerts.theAdvisoryRangeHasChanged') }}</span>
      <p class="rationale">{{ r.rationale }}</p>
      <small>{{ t('alerts.reviewedByAccountOn', { reviewedBy: r.reviewedBy, reviewedAt: time(r.reviewedAt) }) }}</small>
    </div>
    <form v-if="allowed" @submit.prevent="save">
      <p v-if="error" role="alert">{{ error }}</p>
      <p class="muted">{{ t('alerts.theConclusionAppliesToEvery') }}</p>
      <label>{{ t('alerts.conclusion') }}<select v-model="conclusion" required><option value="" disabled>{{ t('common.select') }}</option>
        <option value="confirmed">{{ t('alerts.confirmedMatch') }}</option><option value="not_affected">{{ t('alerts.notAffected') }}</option></select></label>
      <label>{{ t('alerts.rationale') }}<textarea v-model.trim="rationale" required maxlength="2000" rows="3" /></label>
      <button class="primary" :disabled="busy">{{ busy ? t('alerts.processing') : t('alerts.submitReview') }}</button>
    </form>
  </section>
</template>

<style scoped>
.rationale { white-space: pre-line; overflow-wrap: anywhere; }
</style>
