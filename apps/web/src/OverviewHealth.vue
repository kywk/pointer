<script setup lang="ts">
import { computed } from 'vue'
import { time } from './labels'
import type { Overview } from './reading'

const { health, inventory, sources } = defineProps<{
  health: Overview['health']
  inventory: Overview['inventory']
  sources: Overview['sources']
}>()

const agentLabels: Record<Overview['health']['agentMode'], string> = {
  off: '未啟用',
  webhook: 'Webhook',
  corgi: 'Corgi',
}

const abnormal = computed(
  () => health.status !== 'healthy' || health.issues.length > 0 || inventory.comparison !== 'done' || sources.overdue.length > 0 || sources.failing > 0,
)

const sourceSummary = computed(() => {
  if (sources.offline && !sources.enabled) {
    return `情資來源正常（${sources.offline} 個來源由離線情資包更新，最近匯入 ${time(sources.imported)}）`
  }
  if (sources.offline && sources.enabled) {
    return `情資來源正常（${sources.enabled} 個啟用、${sources.offline} 個來源由離線情資包更新，最近更新 ${time(sources.latest)}）`
  }
  return `情資來源正常（${sources.enabled} 個啟用，最近更新 ${time(sources.latest)}）`
})
</script>

<template>
  <div v-if="!abnormal" role="status" class="health-bar healthy">
    <div class="row spread">
      <p class="health-summary">
        <span class="status-pill ok">系統健康</span>
        <span>{{ sourceSummary }}</span>
        <span>·</span>
        <span>軟體清冊完成比對（{{ inventory.services }} 個服務）</span>
        <span>·</span>
        <span>分析代理：{{ agentLabels[health.agentMode] }}</span>
      </p>
      <div class="row health-links">
        <RouterLink to="/sources">情資來源</RouterLink>
        <RouterLink to="/services">軟體清冊</RouterLink>
      </div>
    </div>
  </div>

  <div v-else role="status" class="warning health-banner" :class="{ critical: health.status === 'critical' }">
    <p v-if="inventory.comparison === 'missing'">
      <strong>公司風險尚未評估。</strong>你可查看的服務還沒有軟體清冊，沒有告警不代表安全。公開情報與關注清單仍可使用。
      <RouterLink v-if="inventory.services" to="/services">匯入清冊</RouterLink>
    </p>
    <p v-else-if="inventory.comparison === 'failed'">
      <strong>風險比對失敗。</strong>目前的判定可能不完整，沒有告警不代表安全。系統會自動重試。
    </p>
    <p v-else-if="inventory.comparison === 'pending'">
      <strong>清冊比對中。</strong>部分服務的風險尚未評估完成，沒有告警不代表安全。
    </p>
    <p v-else>
      <strong>系統健康狀態需要留意。</strong>以下項目可能影響風險評估完整度：
    </p>

    <ul v-if="health.issues.length" class="issue-list">
      <li v-for="(issue, idx) in health.issues" :key="issue.kind + '-' + idx">
        <span class="status-pill" :class="issue.severity === 'critical' ? 'danger' : 'warn'">
          {{ issue.severity === 'critical' ? '嚴重' : '注意' }}
        </span>
        <span>{{ issue.message }}</span>
        <RouterLink :to="issue.target">前往檢視</RouterLink>
      </li>
    </ul>

    <ul v-if="sources.overdue.length" class="overdue-list">
      <li v-for="s in sources.overdue" :key="s.id">
        {{ s.name }} 上次成功 {{ time(s.lastSuccess) }}<template v-if="s.failures">，連續失敗 {{ s.failures }} 次</template>
      </li>
    </ul>

    <p v-if="sources.offline" class="offline-note">
      {{ sources.offline }} 個來源由離線情資包更新，最近匯入 {{ time(sources.imported) }}。
    </p>
  </div>
</template>

<style scoped>
.health-bar {
  margin: 16px 0;
  padding: 10px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid #83c4ab;
  background: #e8faf2;
  color: #115640;
}

.health-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 8px;
  margin: 0;
}

.health-links {
  gap: 12px;
  flex-shrink: 0;
}

.health-banner {
  margin: 16px 0;
}

.health-banner.critical {
  color: #7d2014;
  background: #fce8e6;
  border-color: #e3a8a0;
}

.health-banner p {
  margin: 0;
}

.health-banner .offline-note {
  margin-top: 8px;
}

.issue-list,
.overdue-list {
  margin: 8px 0 0;
  padding-left: 18px;
  display: grid;
  gap: 6px;
}

.issue-list li {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.status-pill {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 1rem;
  font-size: 12px;
  font-weight: 600;
}

.status-pill.ok {
  background: #166d42;
  color: #fff;
}

.status-pill.warn {
  background: #965800;
  color: #fff;
}

.status-pill.danger {
  background: #962c1d;
  color: #fff;
}
</style>
