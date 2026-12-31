<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

type Event = { id: number; actor: string; action: string; target: string; result: string; at: string }
const session = useSession()
const page = shallowRef<Page<Event>>()
const { run, busy, error } = useTask()
function load(cursor?: string | null) {
  run(async () => {
    page.value = await session.api('admin/audit' + (cursor ? '?cursor=' + cursor : ''))
  })
}
onMounted(() => load())
// Repeated denials share one row, stored as denied×count.
function outcome(result: string) {
  const [state, more] = result.split('×')
  return state === 'success' ? t('administration.success') : t('administration.denied', { more: more ? t('administration.more', { more }) : '' })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.auditLog') }}</h1><button :disabled="busy" @click="load()">{{ t('administration.loadLatestEntries') }}</button></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-if="busy && !page" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <section v-else-if="page" class="ds-panel">
    <div class="scroll" tabindex="0" role="region" :aria-label="t('administration.auditLog')">
      <table>
        <thead>
          <tr><th>{{ t('administration.time') }}</th><th>{{ t('administration.actor') }}</th><th>{{ t('administration.action') }}</th><th>{{ t('administration.targetId') }}</th><th>{{ t('administration.result') }}</th></tr>
        </thead>
        <tbody>
          <tr v-for="data in page.items" :key="data.id">
            <td class="mono">{{ time(data.at) }}</td>
            <td>{{ data.actor }}</td>
            <td class="mono">{{ data.action }}</td>
            <td class="mono">{{ data.target }}</td>
            <td>{{ outcome(data.result) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <button v-if="page.nextCursor" class="quiet" :disabled="busy" @click="load(page.nextCursor)">{{ t('administration.nextPage') }}</button>
  </section>
</template>
