<script setup lang="ts">
import { onMounted } from 'vue'
import { usePaged } from './usePaged'
import { time } from './labels'
import { actionText, activityFacts, states, type Activity } from './alert'

const { alertId } = defineProps<{ alertId: number }>()
const { page, items, busy, error, load, more } = usePaged<Activity>('alerts/' + alertId + '/activities')
onMounted(() => load())
defineExpose({ load: () => load() })
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>活動歷程</h2><span v-if="page" class="muted">共 {{ page.total }} 筆</span></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <article v-for="a in items" :key="a.id" class="record">
      <strong>{{ actionText(a) }}</strong><span v-if="a.from && a.to" class="muted">{{ ' · ' + states[a.from] + ' → ' + states[a.to] }}</span>
      <div v-if="activityFacts(a)">{{ activityFacts(a) }}</div>
      <p v-if="a.note" class="note">{{ a.note }}</p>
      <small>{{ a.actor?.name ?? '系統' }} · {{ time(a.at) }}</small>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
small { display: block; }
.note { margin: .3rem 0; white-space: pre-line; overflow-wrap: anywhere; }
</style>
