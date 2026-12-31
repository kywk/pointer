<script setup lang="ts">
import { shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import type { Sbom } from './inventory'
import { t } from './i18n'

const { build, allowed } = defineProps<{ build: Sbom['build']; allowed: boolean }>()
const emit = defineEmits<{ saved: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const evidence = shallowRef('')
function save(retired: boolean) {
  run(async () => {
    await session.api('builds/' + build.id + '/retirement', 'PUT', {
      version: build.rowVersion, retired, evidence: retired ? evidence.value : '',
    })
    emit('saved')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('alerts.evidenceOfRetirement') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="build.retiredAt">
      <p>{{ build.retirementEvidence }}</p>
      <p class="muted">{{ t('alerts.recordedByAccountOn', { retiredBy: build.retiredBy, retiredAt: time(build.retiredAt) }) }}</p>
      <button v-if="allowed" type="button" class="quiet" :disabled="busy" @click="save(false)">{{ t('alerts.withdrawEvidence') }}</button>
    </template>
    <template v-else>
      <p>{{ t('alerts.noEvidenceYetSoThe', { historical: build.historical ? t('alerts.warningsStillFollowTheNormal') : '' }) }}</p>
      <form v-if="allowed" @submit.prevent="save(true)">
        <label>{{ t('alerts.evidenceAndHowItWas') }}<textarea v-model.trim="evidence" rows="2" maxlength="300" required></textarea></label>
        <small>{{ t('alerts.onlyBuildsMarkedAsHistorical') }}</small>
        <div><button :disabled="busy">{{ t('alerts.recordRetirement') }}</button></div>
      </form>
    </template>
  </section>
</template>
