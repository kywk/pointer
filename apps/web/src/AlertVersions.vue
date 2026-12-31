<script setup lang="ts">
import { reasonText, verdicts } from './assessment'
import { conflictText } from './deployment'
import { blockerText, versionStates, type AlertDetail } from './alert'
import { time } from './labels'

const { alert } = defineProps<{ alert: AlertDetail }>()
</script>

<template>
  <section class="ds-panel" aria-labelledby="alert-versions-title">
    <div class="ds-panel-head">
      <h3 id="alert-versions-title">受影響版本與部署快照</h3>
      <div class="row">
        <RouterLink v-if="alert.environment" :to="'/services/' + alert.service.id + '/deployments'">部署狀態</RouterLink>
        <RouterLink :to="'/vulnerabilities/' + alert.vulnerability.key">漏洞情報</RouterLink>
      </div>
    </div>
    <article v-for="v in alert.versions" :key="v.id" class="record">
      <div class="row spread">
        <strong>版本 {{ v.version }} · 建置 {{ v.name }}</strong>
        <strong v-if="alert.environment && v.status">{{ v.count === null ? '數量未回報' : v.count + ' 個執行個體' }}</strong>
      </div>
      <div class="row tags">
        <span class="ds-status" :data-tone="v.state === 'affected' && !alert.closedAt ? 'danger' : undefined">{{ versionStates[v.state] }}</span>
        <span v-if="v.assessment?.reason === 'unlisted_version'" class="ds-status" data-tone="warning">版本範圍不明（未知）</span>
        <span v-if="v.status === 'removal_reported'" class="ds-status">已回報移除，待快照確認</span>
        <span>{{ time(v.changedAt) }} 起</span>
        <RouterLink v-if="v.sbomId" :to="'/sboms/' + v.sbomId" :aria-label="'建置 ' + v.name + ' 的清冊'">清冊</RouterLink>
      </div>
      <p v-if="v.assessment">
        <RouterLink :to="'/assessments/' + v.assessment.id">{{ v.assessment.component }}</RouterLink>
        <span class="muted">{{ ' · ' + verdicts[v.assessment.verdict] + '，' + reasonText(v.assessment.reason) }}</span>
      </p>
      <p v-else class="muted">此建置版本目前無對應比對判定紀錄。</p>
    </article>
    <p v-if="!alert.environment && !alert.closedAt" class="muted">這個建置沒有正式環境的部署紀錄。部署狀態未知時仍需確認。</p>
    <template v-if="!alert.closedAt">
      <h4>以修復結案的條件</h4>
      <ul v-if="alert.blockers.length">
        <li v-for="b in alert.blockers" :key="b.code">{{ blockerText(b, alert.kind) }}</li>
        <li v-for="c in alert.conflicts" :key="c.code">{{ conflictText(c) }}</li>
      </ul>
      <p v-else-if="alert.versions.some(v => v.state === 'exited')">證據已齊全。提交修復後即可驗證結案。</p>
      <p v-else>所有版本均已排除，可用「以不受影響結案」。</p>
    </template>
  </section>
</template>

<style scoped>
h3 { font-size: 15px; margin: 0; }
h4 { font-size: 14px; margin: 1.2rem 0 .3rem; }
ul { margin: 0; padding-left: 1.3rem; }
.record p { margin: .4rem 0 0; }
</style>
