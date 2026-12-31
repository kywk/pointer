<script setup lang="ts">
import { computed } from 'vue'
import { states } from './alert'
import { reasonText, verdicts } from './assessment'
import { stateNames } from './deployment'
import { time } from './labels'
import { categories } from './inventory'
import { buildText, deployedText, pathText, runningText, versionVerdicts, type Impact } from './exposure'

const { impact } = defineProps<{ impact: Impact }>()
const production = computed(() => impact.environments.filter(e => e.production))
const others = computed(() => impact.environments.filter(e => !e.production))
const version = (v: Impact['environments'][number]['versions'][number]) => v.version ? buildText({ name: v.build, version: v.version }) : '建置 ' + v.build
const versionVerdictText = (v: Impact['environments'][number]['versions'][number]) =>
  v.verdict === 'unknown' && v.reason === 'not_compared'
    ? '尚未完成比對（風險未知）'
    : versionVerdicts[v.verdict]
</script>

<template>
  <article class="record">
    <h4><RouterLink :to="'/services/' + impact.service.id">{{ impact.service.name }}</RouterLink></h4>
    <div class="row tags"><span>專案 {{ impact.project.name }}</span><span>{{ impact.team ? '主要團隊 ' + impact.team.name : '尚未指定主要團隊' }}</span></div>
    <ul v-if="impact.alerts.length">
      <li v-for="a in impact.alerts" :key="a.id"><RouterLink :to="'/alerts/' + a.id">告警 {{ states[a.state] }}</RouterLink>
        <span class="muted fact">{{ a.environment ?? '建置版本預警' }} · {{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}{{ a.closedAt ? ' · ' + time(a.closedAt) + ' 結案' : '' }}</span></li>
    </ul>
    <p v-if="!production.length" class="muted">尚無正式環境部署紀錄，不能確認受影響版本是否在運行。</p>
    <div v-for="e in [...production, ...others]" :key="e.id" class="place">
      <strong>{{ e.name }}</strong> <span class="muted">{{ stateNames[e.state] }}{{ e.completeAt ? ' ' + time(e.completeAt) : '' }}</span>
      <ul>
        <li v-for="v in e.versions" :key="v.build">
          {{ version(v) }}
          <span class="ds-status" :data-tone="v.verdict === 'unknown' ? 'warning' : v.verdict === 'confirmed' ? 'danger' : undefined">{{ versionVerdictText(v) }}</span>
          <span v-if="v.reason === 'unlisted_version'" class="muted">（不在公告涵蓋範圍內，不能視為不受影響）</span>
          <span class="muted">{{ deployedText(v) }}</span>
        </li>
      </ul>
      <p v-if="!e.versions.length" class="muted">沒有運行中的版本。</p>
    </div>
    <details v-if="impact.hits.length" :open="impact.hits.length <= 3">
      <summary>受影響元件與引入路徑（{{ impact.total }}）</summary>
      <ul><li v-for="h in impact.hits" :key="h.assessmentId">
        <RouterLink :to="'/assessments/' + h.assessmentId">{{ h.component.name }} {{ h.component.version || '缺少版本' }}</RouterLink>
        <div class="row tags">
          <span class="ds-status" :data-tone="h.reason === 'unlisted_version' ? 'warning' : h.verdict === 'confirmed' ? 'danger' : undefined">{{ verdicts[h.verdict] }}</span>
          <span v-if="h.reason === 'unlisted_version'" class="ds-status" data-tone="warning">版本範圍不明（未知）</span>
          <span>{{ categories[h.component.category] }}</span>
          <RouterLink :to="'/sboms/' + h.sbomId">{{ buildText(h.build) }}</RouterLink>
          <span>{{ h.exempt ? '歷史建置，已確認停用' : h.running.map(runningText).join('、') || '沒有部署紀錄顯示正在運行' }}</span>
          <RouterLink :to="'/components/' + h.component.softwareId">其他使用位置</RouterLink>
        </div>
        <div>{{ h.path ? pathText(h.path, h.component) : '相依資料不足，清冊未說明由哪個套件引入。' }}<small v-if="h.parents > 1">共由 {{ h.parents }} 個套件引入</small></div>
        <div class="muted">{{ reasonText(h.reason) }}</div>
      </li></ul>
      <p v-if="impact.total > impact.hits.length" class="muted">只列出 {{ impact.hits.length }} 筆，共 {{ impact.total }} 筆。</p>
    </details>
  </article>
</template>

<style scoped>
h4 { font-size: 15px; margin: 0; }
ul { margin: .4rem 0; padding-left: 1.2rem; }
li { margin: .4rem 0; overflow-wrap: anywhere; }
.place, details { margin-top: .6rem; }
summary { cursor: pointer; color: var(--accent); }
small, .fact { margin-left: .5rem; }
.record > p, .place p { margin: .5rem 0 0; }
</style>
