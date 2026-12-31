<script setup lang="ts">
import { shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { sourceKinds } from './labels'
import type { Source } from './SourcePage.vue'

const { source, trust } = defineProps<{ source?: Source; trust?: boolean }>()
const emit = defineEmits<{ saved: []; close: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const name = shallowRef('')
const kind = shallowRef('feed')
const url = shallowRef('')
const hosts = shallowRef('')
const minutes = shallowRef(source?.intervalMinutes ?? 60)
const enabled = shallowRef(source?.enabled ?? true)
const level = shallowRef('')
const reason = shallowRef('')
function save() {
  run(async () => {
    if (source && trust) {
      await session.api('sources/' + source.id + '/trust-reviews', 'POST', { level: level.value, reason: reason.value })
    } else if (source) {
      await session.api('sources/' + source.id, 'PUT', { version: source.version, enabled: enabled.value, intervalMinutes: minutes.value })
    } else {
      await session.api('sources', 'POST', {
        name: name.value, kind: kind.value, url: url.value, intervalMinutes: minutes.value,
        redirectHosts: hosts.value.split(/[,，\s]+/).filter(Boolean),
      })
    }
    emit('saved')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2 id="source-form">{{ !source ? '新增來源' : source.name + (trust ? ' · 申請調整信任等級' : ' · 調整排程') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <form aria-labelledby="source-form" @submit.prevent="save">
      <template v-if="source && trust">
        <label>目標等級<select v-model="level" required>
          <option v-for="l in ['A', 'B', 'C'].filter(l => l !== source!.trust)" :key="l" :value="l">{{ l }} 級</option>
        </select></label>
        <label>理由與依據<textarea v-model.trim="reason" rows="3" maxlength="300" required></textarea></label>
        <small>由資安管理者核准後才會生效。A、B 級可作為正式判定依據，C 級僅供閱讀與預警。</small>
      </template>
      <template v-else>
        <template v-if="!source">
          <label>來源名稱<input v-model.trim="name" maxlength="160" required /></label>
          <label>資料格式<select v-model="kind"><option v-for="(text, value) in sourceKinds" :key="value" :value="value">{{ text }}</option></select></label>
          <label>網址<input v-model.trim="url" type="url" pattern="https://.*" placeholder="https://" spellcheck="false" required /></label>
          <label>核准的重新導向網站（選填）<input v-model.trim="hosts" spellcheck="false" placeholder="以逗號分隔主機名稱" /></label>
          <small>新來源一律從 C 級開始。儲存後網址無法變更。</small>
        </template>
        <label>檢查間隔（分鐘）<input v-model.number="minutes" type="number" min="5" max="10080" required /></label>
        <label v-if="source"><input v-model="enabled" type="checkbox" /> 啟用排程</label>
      </template>
      <div class="row"><button class="primary" :disabled="busy">{{ source && trust ? '送出申請' : '儲存來源' }}</button>
        <button type="button" class="quiet" @click="emit('close')">取消</button></div>
    </form>
  </section>
</template>
