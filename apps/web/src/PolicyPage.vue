<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { scopes, type Policy } from './notification'
import type { Service } from './exposure'
import PolicyEditor from './PolicyEditor.vue'
import { t } from './i18n'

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
  p.people.length ? t('notifications.inAppRecipient', { people: p.people.length }) : t('notifications.noInAppRecipients'),
  p.mail && p.channels.mail ? t('notifications.email', { list: p.mailboxes.length ? t('notifications.alsoTo', { list: p.mailboxes.join(t('common.separator')) }) : '' }) : '',
  p.slackChannel && p.channels.slack ? 'Slack ' + p.slackChannel : '', p.popups ? t('notifications.browserPopUps') : '',
].filter(Boolean).join(' · ')
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('notifications.notificationPolicies') }}</h1></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <p class="muted">{{ t('notifications.servicesFollowTheSettingsOf') }}</p>
  <PolicyEditor v-if="editing" :key="editing.scope + editing.id" :scope="editing.scope" :id="editing.id" @saved="run(load)" @close="editing = undefined" />
  <section class="ds-panel">
    <p v-if="items && !items.length">{{ t('notifications.youHaveNoNotificationPolicies') }}</p>
    <article v-for="p in items" :key="p.scope + p.id" class="record row spread">
      <div><strong>{{ title(p) }}</strong><div class="muted">{{ summary(p) }}</div></div>
      <button type="button" class="quiet" :aria-label="t('notifications.edit', { title: title(p) })" @click="editing = { scope: p.scope, id: p.id }">{{ t('notifications.edit2') }}</button>
    </article>
  </section>
  <section v-if="services.length" class="ds-panel">
    <h2 id="override">{{ t('notifications.setRecipientsForOneService') }}</h2>
    <form class="pick" aria-labelledby="override" @submit.prevent="editing = { scope: 'service', id: chosen! }">
      <label>{{ t('common.service') }}<select v-model="chosen" required><option v-for="s in services" :key="s.id" :value="s.id">{{ s.name }} #{{ s.id }}</option></select></label>
      <button class="quiet" :disabled="!chosen">{{ t('notifications.setRecipients') }}</button>
    </form>
  </section>
</template>

<style scoped>
.pick { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-top: 12px; }
.pick label { flex: 1 1 240px; }
</style>
