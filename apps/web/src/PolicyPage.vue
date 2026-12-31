<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { scopes, type Policy } from './notification'
import type { Service } from './exposure'
import PolicyEditor from './PolicyEditor.vue'

const session = useSession()
const { run, error } = useTask()
const items = shallowRef<Policy[]>()
const services = shallowRef<Service[]>([])
const editing = shallowRef<{ scope: string; id: number }>()
const chosen = shallowRef<number>()
async function load() {
  editing.value = undefined
  const [policyList, serviceList] = await Promise.all([
    session.list<Policy>('notification-policies'),
    session.list<Service>('services'),
  ])
  items.value = policyList
  const own = new Set(policyList.filter(p => p.scope === 'service').map(p => p.id))
  services.value = serviceList.filter(s => (s.canManage || !s.ownerId && s.canDeploy) && !own.has(s.id))
  chosen.value = undefined
}
onMounted(() => run(load))
const title = (p: Policy) => scopes[p.scope] + (p.name ? ' ' + p.name : '')
const summary = (p: Policy) => [
  p.people.length ? '站內 ' + p.people.length + ' 人' : '沒有站內收件人',
  p.mail && p.channels.mail ? '電子郵件' + (p.mailboxes.length ? '（另寄 ' + p.mailboxes.join('、') + '）' : '') : '',
  p.slackChannel && p.channels.slack ? 'Slack ' + p.slackChannel : '', p.popups ? '瀏覽器彈窗' : '',
].filter(Boolean).join(' · ')
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">收件設定</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <p class="muted">服務預設沿用主要負責團隊的設定。立即通報另外送給資安團隊。站外訊息只含漏洞編號、嚴重程度與連結。</p>
  <PolicyEditor v-if="editing" :key="editing.scope + editing.id" :scope="editing.scope" :id="editing.id" @saved="run(load)" @close="editing = undefined" />
  <section class="ds-panel">
    <p v-if="items && !items.length">你沒有可管理的收件設定。團隊負責人可以調整所屬團隊與服務。</p>
    <article v-for="p in items" :key="p.scope + p.id" class="record row spread">
      <div><strong>{{ title(p) }}</strong><div class="muted">{{ summary(p) }}</div></div>
      <button type="button" class="quiet" :aria-label="'編輯 ' + title(p)" @click="editing = { scope: p.scope, id: p.id }">編輯</button>
    </article>
  </section>
  <section v-if="services.length" class="ds-panel">
    <h2 id="override">為個別服務另設收件人</h2>
    <form class="pick" aria-labelledby="override" @submit.prevent="editing = { scope: 'service', id: chosen! }">
      <label>服務<select v-model="chosen" required><option v-for="s in services" :key="s.id" :value="s.id">{{ s.name }} #{{ s.id }}</option></select></label>
      <button class="quiet" :disabled="!chosen">設定收件人</button>
    </form>
  </section>
</template>

<style scoped>
.pick { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-top: 12px; }
.pick label { flex: 1 1 240px; }
</style>
