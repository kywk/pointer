<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { shallowRef, useTemplateRef } from 'vue'
import { useSbomImport } from './useSbomImport'
import { useTask } from './useTask'
import { reasonOf } from './labels'
import { artifactTypes, sourceProviders } from './inventory'
import { t } from './i18n'

const { serviceId } = defineProps<{ serviceId: number }>()
const emit = defineEmits<{ imported: [] }>()
const { pendingJob, submit, reset } = useSbomImport(serviceId)
const { run, busy, error } = useTask()
const form = useTemplateRef('form')
const notice = shallowRef('')
const progress = shallowRef('')
const artifactType = shallowRef('image')
const historical = shallowRef(false)

function send() {
  run(async () => {
    notice.value = ''
    progress.value = t('assets.uploadingAndChecking')
    try {
      const job = await submit(() => {
        const data = new FormData(form.value!)
        data.set('historical', String(historical.value))
        for (const name of ['imageDigest', 'artifactDigest', 'retirementEvidence', 'repoUrl', 'commitSha', 'branch', 'sourceProvider']) {
          const value = data.get(name)
          const text = typeof value === 'string' ? value.trim() : ''
          if (!text) data.delete(name)
          else data.set(name, text)
        }
        if (data.has('artifactDigest')) data.set('artifactType', artifactType.value)
        return data
      }, id => { progress.value = t('assets.checkingImport', { id }) })
      notice.value = job.state === 'succeeded' ? t('assets.importComplete') : ''
      if (job.state !== 'succeeded') throw Error(t('assets.importFailedTheExistingSbom', { reasonOf: reasonOf(job.errorCode) }))
      form.value?.reset()
      historical.value = false
      artifactType.value = 'image'
    } finally {
      progress.value = ''
      emit('imported')
    }
  })
}
function changed() {
  reset()
  notice.value = ''
}
</script>

<template>
  <section class="ds-panel">
    <h2 id="upload">{{ t('assets.importCycloneDXSbom') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="progress" role="status">{{ progress }}</p>
    <SuccessNotice v-model="notice" />
    <form ref="form" :inert="busy" aria-labelledby="upload" @submit.prevent="send" @input="changed">
      <label>{{ t('assets.sbomFileJson16') }}<input name="file" type="file" accept=".json,application/json" required /></label>
      <label>{{ t('assets.buildId') }}<input name="buildId" maxlength="160" autocorrect="off" spellcheck="false" required /></label>
      <label>{{ t('assets.version2') }}<input name="version" maxlength="160" autocorrect="off" spellcheck="false" required /></label>
      <label>{{ t('assets.artifact') }}
        <select v-model="artifactType">
          <option v-for="kind in artifactTypes" :key="kind" :value="kind">{{ kind }}</option>
        </select>
      </label>
      <label>{{ artifactType === 'image' ? t('assets.imageDigestOptional') : t('assets.artifactDigest') }}<input :name="artifactType === 'image' ? 'imageDigest' : 'artifactDigest'" :required="artifactType !== 'image'" pattern="sha256:[0-9a-f]{64}" placeholder="sha256:" autocorrect="off" spellcheck="false" /></label>
      <label><input v-model="historical" type="checkbox" aria-describedby="historical-help" /> {{ t('assets.thisIsAHistoricalVersion') }}</label>
      <small id="historical-help">{{ t('assets.markingAVersionAsHistorical') }}</small>
      <label v-if="historical">{{ t('assets.evidenceOfRetirementOptionalCan') }}<textarea name="retirementEvidence" rows="2" maxlength="300"></textarea></label>
      <details class="coords">
        <summary>{{ t('assets.sourceCoordinatesOptional') }}</summary>
        <div class="grid coords-grid">
          <label>{{ t('assets.repositoryUrl') }}<input name="repoUrl" maxlength="500" placeholder="https://github.com/org/repo" autocorrect="off" spellcheck="false" /></label>
          <label>Commit SHA<input name="commitSha" pattern="[0-9a-fA-F]{40}([0-9a-fA-F]{24})?" maxlength="64" :placeholder="t('assets.40Or64HexadecimalCharacters')" autocorrect="off" spellcheck="false" /></label>
          <label>{{ t('assets.branch2') }}<input name="branch" maxlength="255" placeholder="main" autocorrect="off" spellcheck="false" /></label>
          <label>{{ t('assets.sourcePlatform') }}<select name="sourceProvider">
            <option value="">{{ t('assets.detectAutomaticallyNotSpecified') }}</option>
            <option v-for="(label, key) in sourceProviders" :key="key" :value="key">{{ label }}</option>
          </select></label>
        </div>
      </details>
      <div><button class="primary" :disabled="busy">{{ pendingJob ? t('assets.resumeImport', { id: pendingJob }) : t('assets.importSbom') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
.coords { border: 1px solid var(--rule); border-radius: var(--radius-sm); padding: 10px 12px; }
.coords summary { cursor: pointer; font-weight: 600; }
.coords-grid { margin-top: .75rem; }
</style>
