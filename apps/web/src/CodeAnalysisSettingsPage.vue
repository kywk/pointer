<script setup lang="ts">
import { computed, onMounted, reactive, shallowRef } from 'vue'
import SuccessNotice from './SuccessNotice.vue'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Credential } from './digest'
import type { ReachabilitySettings } from './codeUsage'
import SkeletonBlock from './SkeletonBlock.vue'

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

const modes: Record<ReachabilitySettings['mode'], string> = {
  off: '停用',
  webhook: 'Webhook 受控分析端點',
  corgi: 'Corgi 受控代理',
}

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
      ? '已停用受控程式碼分析代理。第一階段版本比對與既有人工作業不受影響。'
      : '已儲存受控程式碼分析代理設定。'
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">程式碼分析代理</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!saved" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <SuccessNotice v-model="notice" />
  <section v-if="saved" class="ds-panel">
    <form aria-label="受控分析代理設定" @submit.prevent="save">
      <p class="muted">
        受控分析代理只在第二階段程式碼使用分析時存取授權服務的原始碼座標與執行點資訊，與<RouterLink to="/ai">公開情資 AI 助理</RouterLink>完全隔離。
      </p>
      <label>分析模式<select v-model="form.mode">
        <option v-for="(label, value) in modes" :key="value" :value="value">{{ label }}</option>
      </select></label>
      <template v-if="form.mode !== 'off'">
        <label>
          {{ form.mode === 'corgi' ? 'Corgi 網址（不含 /v1）' : '分析端點網址（HTTPS）' }}
          <input v-model.trim="form.endpoint" type="url" required maxlength="500"
            :placeholder="form.mode === 'corgi' ? 'https://gateway.example/gw' : 'https://agent.internal/analyze'"
            autocapitalize="none" autocorrect="off" spellcheck="false" />
        </label>
        <div v-if="form.mode === 'corgi'" class="grid">
          <label>專案 ID 或代稱<input v-model.trim="form.project" required maxlength="128" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
            autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label>代理別名<input v-model.trim="form.agent" required maxlength="128" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
            autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        </div>
        <div class="grid">
          <label>派送驗證憑證<select v-model="form.credentialId" :required="form.mode === 'corgi'">
            <option :value="null">{{ form.mode === 'corgi' ? '請選擇' : '不使用外送憑證' }}</option>
            <option v-for="c in usable" :key="c.id" :value="c.id">{{ c.name }}</option>
          </select></label>
          <label>回呼驗證憑證<select v-model="form.callbackCredentialId" required>
            <option :value="null">請選擇</option>
            <option v-for="c in usable" :key="c.id" :value="c.id">{{ c.name }}</option>
          </select></label>
        </div>
        <small>請先在<RouterLink to="/integrations">整合憑證</RouterLink>登錄類型為 AGENT 的密鑰。</small>
        <label>分析逾時上限（秒）<input v-model.number="form.timeoutSeconds" type="number" min="30" max="7200" required /></label>
        <small>介於 30 至 7200 秒之間。逾時將自動標記為「無法判定」，不會冒充未受影響。</small>
      </template>
      <div><button class="primary" :disabled="busy">儲存設定</button></div>
    </form>
  </section>
</template>
