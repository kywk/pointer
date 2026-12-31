<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { severities, techCategories, termKinds, termText, type Term, type Watchlist } from './reading'
import { labelMap, t } from './i18n'

const { list } = defineProps<{ list?: Watchlist }>()
const emit = defineEmits<{ saved: [id: number]; close: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const name = shallowRef(list?.name ?? '')
const owner = shallowRef<number | ''>('')
const severity = shallowRef(list?.severity ?? '')
const notify = shallowRef(list?.notify ?? true)
const terms = shallowRef<Term[]>(list?.terms ?? [])
const kind = shallowRef('product')
const value = shallowRef('')
const teams = shallowRef<Named[]>([])
const own = computed(() => teams.value.filter(t => session.owners.includes(t.id)))
const hints: Record<string, string> = labelMap({
  product: 'intelligence.forExampleSpringBoot', package: 'intelligence.forExampleOrgSpringframeworkBoot', vendor: 'intelligence.forExampleVMware',
  keyword: 'intelligence.forExampleDeserialization', vulnerability: 'intelligence.forExampleCve202612345',
})
onMounted(() => {
  if (!list && session.owners.length) run(async () => { teams.value = await session.list('teams') })
})
function add() {
  const text = value.value.trim()
  if (!text) return
  if (!terms.value.some(t => t.kind === kind.value && t.value === text)) terms.value = [...terms.value, { kind: kind.value, value: text }]
  value.value = ''
}
function save() {
  add() // What is typed but not added yet belongs to the list too.
  run(async () => {
    const body = { name: name.value, severity: severity.value || null, notify: notify.value, terms: terms.value }
    const { id } = list
      ? await session.api<{ id: number }>('watchlists/' + list.id, 'PUT', { ...body, version: list.version })
      : await session.api<{ id: number }>('watchlists', 'POST', owner.value ? { ...body, teamId: owner.value } : body)
    emit('saved', id)
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2 id="editor">{{ list ? t('intelligence.editWatchlist') : t('intelligence.addWatchlist') }}</h2>
    <form aria-labelledby="editor" @submit.prevent="save">
      <label>{{ t('common.name') }}<input v-model.trim="name" required maxlength="160" autocomplete="off" /></label>
      <label v-if="own.length">{{ t('intelligence.appliesTo2') }}<select v-model="owner"><option value="">{{ t('intelligence.onlyMe') }}</option>
        <option v-for="team in own" :key="team.id" :value="team.id">{{ t('intelligence.allMembersOf', { teamName: team.name }) }}</option></select></label>
      <fieldset>
        <legend>{{ t('intelligence.topicsListedWhenAnyOf') }}</legend>
        <ul v-if="terms.length">
          <li v-for="term in terms" :key="term.kind + term.value">{{ termText(term) }}
            <button type="button" class="quiet" :aria-label="t('intelligence.remove', { termText: termText(term) })" @click="terms = terms.filter(x => x !== term)">{{ t('common.remove') }}</button></li>
        </ul>
        <div class="ds-toolbar filters">
          <label>{{ t('common.type') }}<select v-model="kind" @change="value = ''"><option v-for="(text, code) in termKinds" :key="code" :value="code">{{ text }}</option></select></label>
          <label v-if="kind === 'category'">{{ t('intelligence.category') }}<select v-model="value"><option value="">{{ t('common.select') }}</option>
            <option v-for="(text, code) in techCategories" :key="code" :value="code">{{ text }}</option></select></label>
          <label v-else>{{ t('intelligence.value') }}<input v-model="value" maxlength="200" :placeholder="hints[kind]" autocapitalize="none" autocorrect="off" spellcheck="false" @keydown.enter.prevent="add" /></label>
          <button type="button" class="quiet" :disabled="terms.length >= 30" @click="add">{{ t('intelligence.add') }}</button>
        </div>
      </fieldset>
      <label>{{ t('intelligence.minimumSeverity') }}<select v-model="severity" aria-describedby="severity-help"><option value="">{{ t('intelligence.any') }}</option>
        <option v-for="(text, code) in severities" :key="code" :value="code">{{ text }}</option></select></label>
      <small id="severity-help">{{ t('intelligence.whenSetOnlyIntelThat') }}</small>
      <label><input v-model="notify" type="checkbox" /> {{ t('intelligence.notifyAboutNewIntelIn', { team: owner || list?.team ? t('intelligence.teamMembers') : t('intelligence.me') }) }}</label>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="row"><button class="primary" :disabled="busy">{{ t('intelligence.saveWatchlist') }}</button><button type="button" class="quiet" @click="emit('close')">{{ t('common.cancel') }}</button></div>
    </form>
  </section>
</template>

<style scoped>
ul { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: .5rem; }
li { display: flex; align-items: center; gap: .5rem; padding: .25rem .3rem .25rem .8rem; border: 1px solid var(--rule); border-radius: .4rem; overflow-wrap: anywhere; }
li button { padding: .2rem .6rem; font-size: 12px; }
</style>
