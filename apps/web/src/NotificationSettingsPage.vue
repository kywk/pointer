<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { computed, onMounted, reactive, ref, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { audiences, type Settings } from './notification'
import DeliveryTest from './DeliveryTest.vue'
import SkeletonBlock from './SkeletonBlock.vue'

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
const days = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六']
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
    if (!ordered.value) throw Error('提醒時數需由小到大排列，且不能重複。')
    const signIn = mail.username ? { username: mail.username, credentialId: mail.credentialId } : { username: '', credentialId: null }
    await session.api('notification-settings', 'PUT', {
      version: saved.value!.version, mail: mailOn.value ? { ...mail, ...signIn } : null, slackCredentialId: slack.value, ...plan, reminders: reminders.value,
    })
    await load()
    notice.value = '已儲存通知設定。'
  })
}
</script>

<template>
  <div class="row spread"><h1>通知設定</h1><RouterLink to="/deliveries">派送紀錄</RouterLink></div>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!saved"><SkeletonBlock :rows="6" /></section>
  <SuccessNotice v-model="notice" />
  <section v-if="saved">
    <form aria-label="通知設定" @submit.prevent="save">
      <h2>電子郵件</h2>
      <label><input v-model="mailOn" type="checkbox" /> 啟用電子郵件</label>
      <template v-if="mailOn">
        <div class="grid">
          <label>郵件伺服器<input v-model.trim="mail.host" required autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label>連接埠<input v-model.number="mail.port" type="number" min="1" max="65535" required /></label>
          <label>加密方式<select v-model="mail.security"><option value="starttls">STARTTLS</option><option value="tls">TLS</option><option value="none">不加密（僅限內網，不可登入）</option></select></label>
          <label>寄件地址<input v-model.trim="mail.sender" type="email" required /></label>
        </div>
        <div v-if="mail.security !== 'none'" class="grid">
          <label>登入帳號（選填）<input v-model.trim="mail.username" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" /></label>
          <label v-if="mail.username">SMTP 憑證<select v-model="mail.credentialId" required><option v-for="c in usable('smtp')" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
        </div>
      </template>
      <h2>Slack</h2>
      <label>機器人權杖<select v-model="slack"><option :value="null">不使用 Slack</option><option v-for="c in usable('slack')" :key="c.id" :value="c.id">{{ c.name }}</option></select></label>
      <small>SMTP 與 Slack 密鑰請先在<RouterLink to="/integrations">整合憑證</RouterLink>登錄。Slack 應用程式需有 chat:write 權限，並加入要通知的頻道。</small>
      <h2>摘要排程</h2>
      <div class="grid">
        <label>時區<input v-model.trim="plan.timeZone" list="zones" required /></label>
        <label>每日摘要<input v-model="plan.dailyAt" type="time" required /></label>
        <label>每週摘要<select v-model="plan.weeklyDay"><option v-for="(name, value) in days" :key="name" :value="value">{{ name }}</option></select></label>
        <label>每週時間<input v-model="plan.weeklyAt" type="time" required /></label>
      </div>
      <datalist id="zones"><option v-for="z in zones" :key="z" :value="z" /></datalist>
      <small>下次每日摘要 {{ time(saved.nextDaily) }}，下次每週摘要 {{ time(saved.nextWeekly) }}（以你的時區顯示）。</small>
      <fieldset>
        <legend>嚴重告警未接手提醒</legend>
        <div v-for="(r, i) in reminders" :key="i" class="row step">
          <label>未接手滿（小時）<input v-model.number="r.hours" type="number" min="1" max="720" required /></label>
          <label>提醒對象<select v-model="r.to"><option v-for="(name, value) in audiences" :key="value" :value="value">{{ name }}</option></select></label>
          <button type="button" class="quiet" :aria-label="'移除第 ' + (i + 1) + ' 項提醒'" @click="reminders.splice(i, 1)">移除</button>
        </div>
        <p v-if="!reminders.length" class="muted">不發送未接手提醒。</p>
        <div v-if="reminders.length < 6"><button type="button" class="quiet" @click="reminders.push({ hours: (reminders.at(-1)?.hours ?? 0) + 24, to: 'security' })">新增提醒</button></div>
      </fieldset>
      <div><button :disabled="busy">儲存設定</button></div>
    </form>
  </section>
  <DeliveryTest v-if="saved" :mail="!!saved.mail" :slack="!!saved.slackCredentialId" />
</template>

<style scoped>
h2:not(:first-child) { margin-top: .8rem; }
fieldset { display: grid; gap: .8rem; margin: 0; padding: .9rem; border: 1px solid var(--rule); border-radius: .4rem; min-width: 0; }
legend { font-weight: 650; }
.step { align-items: end; }
.step label { flex: 1 1 10rem; }
</style>
