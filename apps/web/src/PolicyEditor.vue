<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { scopes, type PolicyDetail } from './notification'

const { scope, id } = defineProps<{ scope: string; id: number }>()
const emit = defineEmits<{ saved: []; close: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const policy = shallowRef<PolicyDetail>()
const people = shallowRef<number[]>([])
const mail = shallowRef(true)
const mailboxes = shallowRef('')
const slack = shallowRef('')
const popups = shallowRef(true)
const path = 'notification-policies/' + scope + '/' + id
const choosing = computed(() => scope === 'service' || scope === 'management')
const automatic: Record<string, string> = {
  team: '團隊所有成員都會收到站內通知。', security: '所有資安管理者都會收到站內通知。', system: '所有系統管理者都會收到站內通知。',
}
onMounted(() => run(async () => {
  const p = await session.api<PolicyDetail>(path)
  policy.value = p
  mail.value = p.mail
  mailboxes.value = p.mailboxes.join('\n')
  slack.value = p.slackChannel ?? ''
  popups.value = p.popups
  const known = new Set(p.candidates.map(c => c.id))
  people.value = p.people.map(c => c.id).filter(c => known.has(c))
}))
function save() {
  run(async () => {
    await session.api(path, 'PUT', {
      version: policy.value!.version, accounts: choosing.value ? people.value : [], mail: mail.value,
      mailboxes: mailboxes.value.split(/[\s,;，；]+/).filter(Boolean), slackChannel: slack.value || null, popups: popups.value,
    })
    emit('saved')
  })
}
function inherit() {
  run(async () => {
    await session.api(path, 'DELETE', { version: policy.value!.version })
    emit('saved')
  })
}
</script>

<template>
  <section>
    <h2 id="policy">{{ scopes[scope] }} {{ policy?.name }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form v-if="policy" aria-labelledby="policy" @submit.prevent="save">
      <p v-if="policy.inherited" class="muted">目前沿用團隊設定。儲存後，這個服務改用以下收件人，資安團隊仍會收到立即通報。</p>
      <fieldset v-if="choosing">
        <legend>站內收件人</legend>
        <p v-if="!policy.candidates.length">沒有可選擇的帳號。</p>
        <label v-for="p in policy.candidates" :key="p.id"><input v-model="people" type="checkbox" :value="p.id" /> {{ p.name }}</label>
      </fieldset>
      <p v-else class="muted">{{ automatic[scope] }}</p>
      <label><input v-model="popups" type="checkbox" /> 允許瀏覽器彈窗（收件人仍需自行開啟）</label>
      <label><input v-model="mail" type="checkbox" /> 寄送電子郵件給已登錄信箱的收件人</label>
      <small v-if="!policy.channels.mail">系統管理者尚未啟用電子郵件，設定會先保留。</small>
      <label v-if="mail">共用信箱（選填，每行一個）<textarea v-model="mailboxes" rows="2" autocapitalize="none" autocorrect="off" spellcheck="false"></textarea></label>
      <label>Slack 頻道編號（選填，例如 C0123456789）<input v-model.trim="slack" pattern="[CGDU][A-Z0-9]{2,30}" aria-describedby="slack-help" autocapitalize="characters" autocorrect="off" spellcheck="false" /></label>
      <small id="slack-help">可在 Slack 頻道的詳細資料中找到編號。{{ policy.channels.slack ? '' : '系統管理者尚未啟用 Slack，設定會先保留。' }}</small>
      <div class="row"><button :disabled="busy">儲存設定</button>
        <button v-if="scope === 'service' && !policy.inherited" type="button" class="quiet" :disabled="busy" @click="inherit">恢復沿用團隊設定</button>
        <button type="button" class="quiet" @click="emit('close')">取消</button></div>
    </form>
  </section>
</template>

<style scoped>
fieldset { display: grid; gap: .5rem; margin: 0; padding: .9rem; border: 1px solid var(--rule); border-radius: .4rem; min-width: 0; max-height: 18rem; overflow: auto; }
legend { font-size: .94rem; font-weight: 550; }
</style>
