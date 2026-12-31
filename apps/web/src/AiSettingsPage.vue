<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { computed, onMounted, reactive, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { providerReason, providers, type AiSettings, type Credential, type Provider } from './digest'
import AiTest from './AiTest.vue'
import SkeletonBlock from './SkeletonBlock.vue'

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
    notice.value = form.mode === 'off' ? '已停用 AI。已整理的內容仍可閱讀。' : '已儲存。請寄送測試，確認供應端能正常回覆。'
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">AI 助理</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!saved" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <SuccessNotice v-model="notice" />
  <section v-if="saved" class="ds-panel">
    <form aria-label="AI 供應端" @submit.prevent="save">
      <p class="muted">AI 只收到公開公告與新聞的文字，用於翻譯、摘要與分類。公司的清冊、服務、版本及告警不會送出。比對、告警與通知不使用 AI，停用或中斷都不受影響。</p>
      <p class="muted">第二階段程式碼使用分析採用獨立的受控環境與設定，請前往<RouterLink to="/code-analysis">程式碼分析代理</RouterLink>管理。</p>
      <label>供應端<select v-model="form.mode"><option v-for="(name, value) in providers" :key="value" :value="value">{{ name }}</option></select></label>
      <template v-if="form.mode !== 'off'">
        <label>{{ form.mode === 'corgi' ? 'Corgi 網址（不含 /v1）' : 'API 基底網址' }}<input v-model.trim="form.endpoint" type="url" required maxlength="500"
          :placeholder="form.mode === 'corgi' ? 'https://gateway.example/gw' : 'https://api.example/v1'" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        <label v-if="form.mode === 'openai'">模型<input v-model.trim="form.model" required maxlength="200" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        <div v-else class="grid">
          <label>專案 ID 或代稱<input v-model.trim="form.project" required maxlength="128" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label>代理別名<input v-model.trim="form.agent" required maxlength="128" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
        </div>
        <label>憑證<select v-model="form.credentialId" :required="form.mode === 'corgi'"><option :value="null">{{ form.mode === 'corgi' ? '請選擇' : '不需要憑證' }}</option><option v-for="c in usable" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
        <small>請先在<RouterLink to="/integrations">整合憑證</RouterLink>登錄類型為 AI 的密鑰。</small>
        <label>24 小時內最多整理篇數<input v-model.number="form.dailyLimit" type="number" min="1" max="5000" required /></label>
        <small>系統從近 7 天的公開新聞、嚴重及已遭利用的漏洞挑選，最新的優先。</small>
      </template>
      <div><button class="primary" :disabled="busy">儲存設定</button></div>
    </form>
  </section>
  <section v-if="saved && saved.mode !== 'off'" class="ds-panel">
    <h2>處理狀況</h2>
    <dl class="grid">
      <div><dt>近 24 小時完成</dt><dd>{{ saved.usage.done }} 篇（開始 {{ saved.usage.started }}，上限 {{ saved.dailyLimit }}）</dd></div>
      <div><dt>等待中</dt><dd>{{ saved.usage.waiting }}</dd></div>
      <div><dt>近 24 小時失敗</dt><dd>{{ saved.usage.failed }}</dd></div>
      <div><dt>最近完成</dt><dd>{{ time(saved.usage.lastDone) }}</dd></div>
    </dl>
    <p v-if="saved.usage.lastError" role="status" class="warning">最近的問題：{{ providerReason(saved.usage.lastError) }}。原始情資與告警照常運作，系統稍後會再試。</p>
  </section>
  <AiTest v-if="saved && saved.mode !== 'off'" :key="saved.version" :last="saved.test" />
</template>
