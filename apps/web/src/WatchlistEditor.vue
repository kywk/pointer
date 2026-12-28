<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { severities, techCategories, termKinds, termText, type Term, type Watchlist } from './reading'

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
const hints: Record<string, string> = {
  product: '例如 Spring Boot', package: '例如 org.springframework.boot:spring-boot、@vue/core 或套件名稱', vendor: '例如 VMware',
  keyword: '例如 反序列化', vulnerability: '例如 CVE-2026-12345',
}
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
  <section>
    <h2 id="editor">{{ list ? '修改關注清單' : '新增關注清單' }}</h2>
    <form aria-labelledby="editor" @submit.prevent="save">
      <label>名稱<input v-model.trim="name" required maxlength="160" autocomplete="off" /></label>
      <label v-if="own.length">適用對象<select v-model="owner"><option value="">只有我</option>
        <option v-for="t in own" :key="t.id" :value="t.id">{{ t.name }}全體成員</option></select></label>
      <fieldset>
        <legend>關注內容（符合任一項即列入）</legend>
        <ul v-if="terms.length">
          <li v-for="t in terms" :key="t.kind + t.value">{{ termText(t) }}
            <button type="button" class="quiet" :aria-label="'移除 ' + termText(t)" @click="terms = terms.filter(x => x !== t)">移除</button></li>
        </ul>
        <div class="row filters">
          <label>類型<select v-model="kind" @change="value = ''"><option v-for="(text, code) in termKinds" :key="code" :value="code">{{ text }}</option></select></label>
          <label v-if="kind === 'category'">分類<select v-model="value"><option value="">請選擇</option>
            <option v-for="(text, code) in techCategories" :key="code" :value="code">{{ text }}</option></select></label>
          <label v-else>內容<input v-model="value" maxlength="200" :placeholder="hints[kind]" autocapitalize="none" autocorrect="off" spellcheck="false" @keydown.enter.prevent="add" /></label>
          <button type="button" class="quiet" :disabled="terms.length >= 30" @click="add">加入</button>
        </div>
      </fieldset>
      <label>最低嚴重度<select v-model="severity" aria-describedby="severity-help"><option value="">不限</option>
        <option v-for="(text, code) in severities" :key="code" :value="code">{{ text }}</option></select></label>
      <small id="severity-help">設定後只列出達到此等級或已遭利用的情資，CVSS 未評分的不列入。只設定嚴重度也可以。</small>
      <label><input v-model="notify" type="checkbox" /> 有新情資時通知{{ owner || list?.team ? '團隊成員' : '我' }}（站內通知，最多每小時一則）</label>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="row"><button :disabled="busy">儲存清單</button><button type="button" class="quiet" @click="emit('close')">取消</button></div>
    </form>
  </section>
</template>

<style scoped>
fieldset { display: grid; gap: .8rem; margin: 0; padding: .9rem; border: 1px solid var(--rule); border-radius: .4rem; min-width: 0; }
legend { font-size: .94rem; font-weight: 550; }
ul { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: .5rem; }
li { display: flex; align-items: center; gap: .5rem; padding: .25rem .3rem .25rem .8rem; border: 1px solid var(--rule); border-radius: .4rem; overflow-wrap: anywhere; }
li button { padding: .2rem .6rem; font-size: .88rem; }
</style>
