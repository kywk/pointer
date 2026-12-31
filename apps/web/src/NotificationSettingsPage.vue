<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { computed, onMounted, reactive, ref, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { audiences, type Settings } from './notification'
import DeliveryTest from './DeliveryTest.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import RichText from './RichText'
import { t } from './i18n'

type Credential = Named & { kind: string; revokedAt: string | null }
const session = useSession()
const { run, busy, error } = useTask()
const saved = shallowRef<Settings>()
const credentials = shallowRef<Credential[]>([])
const notice = shallowRef('')
const mailOn = shallowRef(false)
const mail = reactive({ host: '', port: 587, security: 'starttls', username: '', sender: '', credentialId: null as number | null })
const slack = shallowRef<number | null>(null)
const plan = reactive({ timeZone: '', dailyAt: '', weeklyAt: '', weeklyDay: 1 })
const reminders = ref<{ hours: number; to: string }[]>([])
const days = computed(() => [t('administration.sunday'), t('administration.monday'), t('administration.tuesday'), t('administration.wednesday'), t('administration.thursday'), t('administration.friday'), t('administration.saturday')])
const zones = Intl.supportedValuesOf('timeZone')
const usable = (kind: string) => credentials.value.filter(c => c.kind === kind && !c.revokedAt)
const ordered = computed(() => reminders.value.every((r, i) => !i || r.hours > reminders.value[i - 1]!.hours))

async function load() {
  const [settings, items] = await Promise.all([session.api<Settings>('notification-settings'), session.list<Credential>('admin/credentials')])
  saved.value = settings
  credentials.value = items
  mailOn.value = !!settings.mail
  if (settings.mail) Object.assign(mail, settings.mail)
  slack.value = settings.slackCredentialId
  Object.assign(plan, { timeZone: settings.timeZone, dailyAt: settings.dailyAt, weeklyAt: settings.weeklyAt, weeklyDay: settings.weeklyDay })
  reminders.value = settings.reminders.map(r => ({ ...r }))
}
onMounted(() => run(load))
function save() {
  notice.value = ''
  run(async () => {
    if (!ordered.value) throw Error(t('administration.listReminderHoursFromLowest'))
    const signIn = mail.username ? { username: mail.username, credentialId: mail.credentialId } : { username: '', credentialId: null }
    await session.api('notification-settings', 'PUT', {
      version: saved.value!.version, mail: mailOn.value ? { ...mail, ...signIn } : null, slackCredentialId: slack.value, ...plan, reminders: reminders.value,
    })
    await load()
    notice.value = t('administration.notificationSettingsSaved')
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.notificationSettings') }}</h1><RouterLink to="/deliveries">{{ t('administration.deliveryLog') }}</RouterLink></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!saved" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <SuccessNotice v-model="notice" />
  <section v-if="saved" class="ds-panel">
    <form :aria-label="t('administration.notificationSettings')" @submit.prevent="save">
      <h2>{{ t('administration.email') }}</h2>
      <label><input v-model="mailOn" type="checkbox" /> {{ t('administration.enableEmail') }}</label>
      <template v-if="mailOn">
        <div class="grid">
          <label>{{ t('administration.mailServer') }}<input v-model.trim="mail.host" required autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label>{{ t('administration.port') }}<input v-model.number="mail.port" type="number" min="1" max="65535" required /></label>
          <label>{{ t('administration.encryption') }}<select v-model="mail.security"><option value="starttls">STARTTLS</option><option value="tls">TLS</option><option value="none">{{ t('administration.noEncryptionInternalNetworkOnly') }}</option></select></label>
          <label>{{ t('administration.senderAddress') }}<input v-model.trim="mail.sender" type="email" required /></label>
        </div>
        <div v-if="mail.security !== 'none'" class="grid">
          <label>{{ t('administration.usernameOptional') }}<input v-model.trim="mail.username" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label v-if="mail.username">{{ t('administration.smtpCredential') }}<select v-model="mail.credentialId" required><option v-for="c in usable('smtp')" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
        </div>
      </template>
      <h2>Slack</h2>
      <label>{{ t('administration.botToken') }}<select v-model="slack"><option :value="null">{{ t('administration.doNotUseSlack') }}</option><option v-for="c in usable('slack')" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
      <small><RichText :text="t('administration.firstAddTheSmtpAnd')"><template #link><RouterLink to="/integrations">{{ t('administration.credentials') }}</RouterLink></template></RichText></small>
      <h2>{{ t('administration.digestSchedule') }}</h2>
      <div class="grid">
        <label>{{ t('administration.timeZone') }}<input v-model.trim="plan.timeZone" list="zones" required /></label>
        <label>{{ t('administration.dailyDigest') }}<input v-model="plan.dailyAt" type="time" required /></label>
        <label>{{ t('administration.weeklyDigest') }}<select v-model="plan.weeklyDay"><option v-for="(name, value) in days" :key="name" :value="value">{{ name }}</option></select></label>
        <label>{{ t('administration.weeklyTime') }}<input v-model="plan.weeklyAt" type="time" required /></label>
      </div>
      <datalist id="zones"><option v-for="z in zones" :key="z" :value="z" /></datalist>
      <small>{{ t('administration.nextDailyDigestNextWeekly', { nextDaily: time(saved.nextDaily), nextWeekly: time(saved.nextWeekly) }) }}</small>
      <fieldset>
        <legend>{{ t('administration.remindersForUnacknowledgedCriticalAlerts') }}</legend>
        <div v-for="(r, i) in reminders" :key="i" class="row step">
          <label>{{ t('administration.unacknowledgedForHours') }}<input v-model.number="r.hours" type="number" min="1" max="720" required /></label>
          <label>{{ t('administration.remind') }}<select v-model="r.to"><option v-for="(name, value) in audiences" :key="value" :value="value">{{ name }}</option></select></label>
          <button type="button" class="quiet" :aria-label="t('administration.removeReminder', { number: i + 1 })" @click="reminders.splice(i, 1)">{{ t('common.remove') }}</button>
        </div>
        <p v-if="!reminders.length" class="muted">{{ t('administration.noRemindersAreSentFor') }}</p>
        <div v-if="reminders.length < 6"><button type="button" class="quiet" @click="reminders.push({ hours: (reminders.at(-1)?.hours ?? 0) + 24, to: 'security' })">{{ t('administration.addReminder') }}</button></div>
      </fieldset>
      <div><button class="primary" :disabled="busy">{{ t('administration.saveSettings') }}</button></div>
    </form>
  </section>
  <DeliveryTest v-if="saved" :mail="!!saved.mail" :slack="!!saved.slackCredentialId" />
</template>

<style scoped>
h2:not(:first-child) { margin-top: .8rem; }
.step { align-items: end; }
.step label { flex: 1 1 10rem; }
</style>
