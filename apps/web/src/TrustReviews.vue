<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { t } from './i18n'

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
    <h2>{{ t('intelligence.trustLevelsUnderReview') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <div v-for="r in pending" :key="r.id" class="record row spread">
      <div><strong>{{ r.sourceName }}</strong> {{ t('intelligence.levelLevel', { currentLevel: r.currentLevel, level: r.level }) }}
        <div>{{ r.reason }}</div>
        <small>{{ t('intelligence.requestedByAccountOn', { url: r.url, requestedBy: r.requestedBy, requestedAt: time(r.requestedAt) }) }}</small></div>
      <div v-if="session.security" class="row">
        <button type="button" :disabled="busy" @click="decide(r, true)">{{ t('intelligence.approve') }}</button>
        <button type="button" class="quiet" :disabled="busy" @click="decide(r, false)">{{ t('intelligence.reject') }}</button>
      </div>
      <span v-else class="muted">{{ t('intelligence.waitingForASecurityAdministrator') }}</span>
    </div>
  </section>
</template>
