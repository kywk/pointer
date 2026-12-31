<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { scopes, type PolicyDetail } from './notification'
import { labelMap, t } from './i18n'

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
const automatic: Record<string, string> = labelMap({
  team: 'notifications.allTeamMembersGetIn', security: 'notifications.allSecurityAdministratorsGetIn', system: 'notifications.allSystemAdministratorsGetIn',
})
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
  <section class="ds-panel">
    <h2 id="policy">{{ scopes[scope] }} {{ policy?.name }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form v-if="policy" aria-labelledby="policy" @submit.prevent="save">
      <p v-if="policy.inherited" class="muted">{{ t('notifications.thisServiceFollowsTheTeam') }}</p>
      <fieldset v-if="choosing">
        <legend>{{ t('notifications.inAppRecipients') }}</legend>
        <p v-if="!policy.candidates.length">{{ t('notifications.noAccountsToChooseFrom') }}</p>
        <label v-for="p in policy.candidates" :key="p.id"><input v-model="people" type="checkbox" :value="p.id" /> {{ p.name }}</label>
      </fieldset>
      <p v-else class="muted">{{ automatic[scope] }}</p>
      <label><input v-model="popups" type="checkbox" /> {{ t('notifications.allowBrowserPopUpsEach') }}</label>
      <label><input v-model="mail" type="checkbox" /> {{ t('notifications.sendEmailToRecipientsWith') }}</label>
      <small v-if="!policy.channels.mail">{{ t('notifications.aSystemAdministratorHasNot') }}</small>
      <label v-if="mail">{{ t('notifications.sharedMailboxesOptionalOnePer') }}<textarea v-model="mailboxes" rows="2" autocapitalize="none" autocorrect="off" spellcheck="false"></textarea></label>
      <label>{{ t('notifications.slackChannelIdOptionalFor') }}<input v-model.trim="slack" pattern="[CGDU][A-Z0-9]{2,30}" aria-describedby="slack-help" autocapitalize="characters" autocorrect="off" spellcheck="false" /></label>
      <small id="slack-help">{{ t('notifications.youCanFindTheId', { slack: policy.channels.slack ? '' : t('notifications.aSystemAdministratorHasNotEnabledSlack') }) }}</small>
      <div class="row"><button class="primary" :disabled="busy">{{ t('notifications.saveSettings') }}</button>
        <button v-if="scope === 'service' && !policy.inherited" type="button" class="quiet" :disabled="busy" @click="inherit">{{ t('notifications.useTeamSettings') }}</button>
        <button type="button" class="quiet" @click="emit('close')">{{ t('common.cancel') }}</button></div>
    </form>
  </section>
</template>
