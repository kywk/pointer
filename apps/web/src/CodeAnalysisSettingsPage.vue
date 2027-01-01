<script setup lang="ts">
import { computed, onMounted, reactive, shallowRef } from 'vue'
import SuccessNotice from './SuccessNotice.vue'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Credential } from './digest'
import type { ReachabilitySettings } from './codeUsage'
import SkeletonBlock from './SkeletonBlock.vue'
import RichText from './RichText'
import { labelMap, t } from './i18n'

const session = useSession()
const { run, busy, error } = useTask()
const saved = shallowRef<ReachabilitySettings>()
const credentials = shallowRef<Credential[]>([])
const notice = shallowRef('')

const form = reactive({
  mode: 'off' as ReachabilitySettings['mode'],
  endpoint: '',
  project: '',
  agent: '',
  credentialId: null as number | null,
  callbackCredentialId: null as number | null,
  timeoutSeconds: 900,
})

const modes: Record<ReachabilitySettings['mode'], string> = labelMap({
  off: 'administration.disabled',
  webhook: 'administration.managedWebhookEndpoint',
  corgi: 'administration.corgiManagedAgent',
})

const usable = computed(() => credentials.value.filter(c => c.kind === 'agent' && !c.revokedAt))

async function load() {
  const [settings, items] = await Promise.all([
    session.api<ReachabilitySettings>('admin/code-analysis'),
    session.list<Credential>('admin/credentials'),
  ])
  saved.value = settings
  credentials.value = items
  const { mode, endpoint, project, agent, credentialId, callbackCredentialId, timeoutSeconds } = settings
  Object.assign(form, { mode, endpoint, project, agent, credentialId, callbackCredentialId, timeoutSeconds })
}

onMounted(() => run(load))

function save() {
  notice.value = ''
  run(async () => {
    await session.api('admin/code-analysis', 'PUT', {
      version: saved.value!.version,
      mode: form.mode,
      endpoint: form.mode === 'off' ? '' : form.endpoint,
      project: form.mode === 'corgi' ? form.project : '',
      agent: form.mode === 'corgi' ? form.agent : '',
      credentialId: form.mode === 'off' ? null : form.credentialId,
      callbackCredentialId: form.mode === 'off' ? null : form.callbackCredentialId,
      timeoutSeconds: form.timeoutSeconds,
    })
    await load()
    notice.value = form.mode === 'off'
      ? t('administration.theCodeAnalysisAgentIs')
      : t('administration.codeAnalysisAgentSettingsSaved')
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.codeAnalysisAgent') }}</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!saved" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <SuccessNotice v-model="notice" />
  <section v-if="saved" class="ds-panel">
    <form :aria-label="t('administration.managedAnalysisAgentSettings')" @submit.prevent="save">
      <p class="muted">
        <RichText :text="t('administration.theManagedAnalysisAgentOnly')"><template #link><RouterLink to="/ai">{{ t('administration.publicIntelAiAssistant') }}</RouterLink></template></RichText>
      </p>
      <label>{{ t('administration.analysisMode') }}<select v-model="form.mode">
        <option v-for="(label, value) in modes" :key="value" :value="value">{{ label }}</option>
      </select></label>
      <template v-if="form.mode !== 'off'">
        <label>
          {{ form.mode === 'corgi' ? t('administration.corgiUrlWithoutV1') : t('administration.analysisEndpointUrlHttps') }}
          <input v-model.trim="form.endpoint" type="url" required maxlength="500"
            :placeholder="form.mode === 'corgi' ? 'https://gateway.example/gw' : 'https://agent.internal/analyze'"
            autocapitalize="none" autocorrect="off" spellcheck="false" />
        </label>
        <div v-if="form.mode === 'corgi'" class="grid">
          <label>{{ t('administration.projectIdOrAlias') }}<input v-model.trim="form.project" required maxlength="128" pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,127}"
            autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label>{{ t('administration.agentAlias') }}<input v-model.trim="form.agent" required maxlength="128" pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,127}"
            autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        </div>
        <div class="grid">
          <label>{{ t('administration.dispatchCredential') }}<select v-model="form.credentialId" :required="form.mode === 'corgi'">
            <option :value="null">{{ form.mode === 'corgi' ? t('common.select') : t('administration.noOutgoingCredential') }}</option>
            <option v-for="c in usable" :key="c.id" :value="c.id">{{ c.name }}</option>
          </select></label>
          <label>{{ t('administration.callbackCredential') }}<select v-model="form.callbackCredentialId" required>
            <option :value="null">{{ t('common.select') }}</option>
            <option v-for="c in usable" :key="c.id" :value="c.id">{{ c.name }}</option>
          </select></label>
        </div>
        <small><RichText :text="t('administration.firstAddACredentialOfTypeAgent')"><template #link><RouterLink to="/integrations">{{ t('administration.credentials') }}</RouterLink></template></RichText></small>
        <label>{{ t('administration.analysisTimeLimitSeconds') }}<input v-model.number="form.timeoutSeconds" type="number" min="30" max="7200" required /></label>
        <small>{{ t('administration.between30And7200Seconds') }}</small>
      </template>
      <div><button class="primary" :disabled="busy">{{ t('administration.saveSettings') }}</button></div>
    </form>
  </section>
</template>
