<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { computed, onMounted, reactive, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { providerReason, providers, type AiSettings, type Credential, type Provider } from './digest'
import AiTest from './AiTest.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import RichText from './RichText'
import { t } from './i18n'

const session = useSession()
const { run, busy, error } = useTask()
const saved = shallowRef<AiSettings>()
const credentials = shallowRef<Credential[]>([])
const notice = shallowRef('')
const form = reactive<Provider>({ mode: 'off', endpoint: '', model: '', project: '', agent: '', credentialId: null, dailyLimit: 200 })
const usable = computed(() => credentials.value.filter(c => c.kind === 'ai' && !c.revokedAt))

async function load() {
  const [settings, items] = await Promise.all([session.api<AiSettings>('admin/ai'), session.list<Credential>('admin/credentials')])
  saved.value = settings
  credentials.value = items
  const { mode, endpoint, model, project, agent, credentialId, dailyLimit } = settings
  Object.assign(form, { mode, endpoint, model, project, agent, credentialId, dailyLimit })
}
onMounted(() => run(load))
function save() {
  notice.value = ''
  run(async () => {
    await session.api('admin/ai', 'PUT', { version: saved.value!.version, ...form })
    await load()
    notice.value = form.mode === 'off' ? t('administration.aiIsDisabledExistingSummaries') : t('administration.savedRunATestTo')
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.aiAssistant') }}</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!saved" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <SuccessNotice v-model="notice" />
  <section v-if="saved" class="ds-panel">
    <form :aria-label="t('administration.aiProvider')" @submit.prevent="save">
      <p class="muted">{{ t('administration.aiOnlyReceivesTheText') }}</p>
      <p class="muted"><RichText :text="t('administration.codeUsageAnalysisHasIts')"><template #link><RouterLink to="/code-analysis">{{ t('administration.codeAnalysisAgent') }}</RouterLink></template></RichText></p>
      <label>{{ t('administration.provider') }}<select v-model="form.mode"><option v-for="(name, value) in providers" :key="value" :value="value">{{ name }}</option></select></label>
      <template v-if="form.mode !== 'off'">
        <label>{{ form.mode === 'corgi' ? t('administration.corgiUrlWithoutV1') : t('administration.apiBaseUrl') }}<input v-model.trim="form.endpoint" type="url" required maxlength="500"
          :placeholder="form.mode === 'corgi' ? 'https://gateway.example/gw' : 'https://api.example/v1'" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        <label v-if="form.mode === 'openai'">{{ t('administration.model') }}<input v-model.trim="form.model" required maxlength="200" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        <div v-else class="grid">
          <label>{{ t('administration.projectIdOrAlias') }}<input v-model.trim="form.project" required maxlength="128" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label>{{ t('administration.agentAlias') }}<input v-model.trim="form.agent" required maxlength="128" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        </div>
        <label>{{ t('administration.credential') }}<select v-model="form.credentialId" :required="form.mode === 'corgi'"><option :value="null">{{ form.mode === 'corgi' ? t('common.select') : t('administration.noCredentialNeeded') }}</option><option v-for="c in usable" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
        <small><RichText :text="t('administration.firstAddACredentialOf')"><template #link><RouterLink to="/integrations">{{ t('administration.credentials') }}</RouterLink></template></RichText></small>
        <label>{{ t('administration.maximumItemsPer24Hours') }}<input v-model.number="form.dailyLimit" type="number" min="1" max="5000" required /></label>
        <small>{{ t('administration.pointerPicksFromPublicNews') }}</small>
      </template>
      <div><button class="primary" :disabled="busy">{{ t('administration.saveSettings') }}</button></div>
    </form>
  </section>
  <section v-if="saved && saved.mode !== 'off'" class="ds-panel">
    <h2>{{ t('administration.processingStatus') }}</h2>
    <dl class="grid">
      <div><dt>{{ t('administration.completedInThePast24') }}</dt><dd>{{ t('administration.itemStartedLimit', { count: saved.usage.done, started: saved.usage.started, dailyLimit: saved.dailyLimit }) }}</dd></div>
      <div><dt>{{ t('administration.waiting') }}</dt><dd>{{ saved.usage.waiting }}</dd></div>
      <div><dt>{{ t('administration.failedInThePast24') }}</dt><dd>{{ saved.usage.failed }}</dd></div>
      <div><dt>{{ t('administration.lastCompleted') }}</dt><dd>{{ time(saved.usage.lastDone) }}</dd></div>
    </dl>
    <p v-if="saved.usage.lastError" role="status" class="warning">{{ t('administration.latestProblemSourceIntelAnd', { providerReason: providerReason(saved.usage.lastError) }) }}</p>
  </section>
  <AiTest v-if="saved && saved.mode !== 'off'" :key="saved.version" :last="saved.test" />
</template>
