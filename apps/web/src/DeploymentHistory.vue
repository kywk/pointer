<script setup lang="ts">
import { onMounted } from 'vue'
import { usePaged } from './usePaged'
import { time } from './labels'
import { kindText, type Report } from './deployment'

const { serviceId } = defineProps<{ serviceId: number }>()
const { page, items, busy, error, load, more } = usePaged<Report>('services/' + serviceId + '/deployments/reports', 10)
onMounted(() => load())
defineExpose({ load: () => load() })
const memberText = (m: Report['members'][number]) => m.buildId + (m.count === null ? '' : ' × ' + m.count)
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>回報歷程</h2><span v-if="page" class="muted">共 {{ page.total }} 筆</span></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="page && !page.total" class="muted">尚無回報。</p>
    <article v-for="r in items" :key="r.id" class="record">
      <strong>{{ r.environment }} · {{ kindText(r) }}</strong>
      <div>{{ r.members.length ? r.members.map(memberText).join('、') : '沒有運行中的版本' }}</div>
      <p v-if="r.evidence" class="evidence">{{ r.evidence }}</p>
      <div class="row tags">
        <span class="ds-status">{{ r.source === 'cd' ? 'CD 回報' : '手動登錄' }}</span>
        <span>{{ time(r.observedAt) }} 觀測</span><span>{{ time(r.receivedAt) }} 收到</span>
        <span>{{ r.source === 'cd' ? '憑證 #' + r.credentialId + ' · ' + r.externalId : '帳號 #' + r.accountId }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.evidence { margin: .3rem 0; white-space: pre-line; }
</style>
