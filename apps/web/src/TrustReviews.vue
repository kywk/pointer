<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { time } from './labels'

type Review = { id: number; sourceName: string; url: string; currentLevel: string; level: string; reason: string; requestedBy: number; requestedAt: string }
const emit = defineEmits<{ decided: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const pending = shallowRef<Review[]>([])
async function load() {
  pending.value = (await session.api<Page<Review>>('trust-reviews?state=pending')).items
}
onMounted(() => run(load))
function decide(review: Review, approve: boolean) {
  run(async () => {
    await session.api('trust-reviews/' + review.id, 'PUT', { approve })
    await load()
    emit('decided')
  })
}
</script>

<template>
  <section v-if="pending.length || error" class="ds-panel">
    <h2>待審的信任等級</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <div v-for="r in pending" :key="r.id" class="record row spread">
      <div><strong>{{ r.sourceName }}</strong> {{ r.currentLevel }} 級 → {{ r.level }} 級
        <div>{{ r.reason }}</div>
        <small>{{ r.url }} · 帳號 #{{ r.requestedBy }} 於 {{ time(r.requestedAt) }} 提出</small></div>
      <div v-if="session.security" class="row">
        <button type="button" :disabled="busy" @click="decide(r, true)">核准</button>
        <button type="button" class="quiet" :disabled="busy" @click="decide(r, false)">駁回</button>
      </div>
      <span v-else class="muted">等待資安管理者審核</span>
    </div>
  </section>
</template>
