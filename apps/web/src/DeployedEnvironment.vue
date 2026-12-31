<script setup lang="ts">
import { computed } from 'vue'
import { time } from './labels'
import { conflictText, gapText, stateNames, stateText, type Environment } from './deployment'

const { environment } = defineProps<{ environment: Environment }>()
const note = computed(() => stateText(environment))
</script>

<template>
  <section class="ds-panel" :aria-labelledby="'environment-' + environment.id">
    <div class="ds-panel-head">
      <h2 :id="'environment-' + environment.id">{{ environment.name }}</h2>
      <div class="row tags">
        <span v-if="environment.production" class="ds-status">正式環境</span>
        <span class="ds-status" :data-tone="environment.state === 'unconfirmed' ? 'danger' : undefined">{{ stateNames[environment.state] }}</span>
        <span v-if="environment.completeAt">{{ time(environment.completeAt) }}</span>
      </div>
    </div>
    <div v-if="environment.conflicts.length" role="status" class="warning">
      <p v-for="c in environment.conflicts" :key="c.code">{{ conflictText(c) }}</p>
      <p>{{ note }}</p>
    </div>
    <p v-else-if="note" class="muted">{{ note }}</p>
    <article v-for="v in environment.versions" :key="v.buildId" class="record">
      <div class="row spread">
        <strong>{{ v.version ? '版本 ' + v.version + ' · ' : '' }}建置 {{ v.buildId }}</strong>
        <strong>{{ v.count === null ? '數量未回報' : v.count + ' 個執行個體' }}</strong>
      </div>
      <div class="row tags">
        <span v-if="v.status === 'removal_reported'" class="ds-status">已回報移除，待快照確認</span>
        <span v-if="v.historical" class="ds-status">歷史補登</span>
        <template v-if="v.risks">
          <span v-if="v.risks.immediate" class="ds-status" data-tone="danger">立即處理 {{ v.risks.immediate }}</span>
          <span v-if="v.risks.daily" class="ds-status">每日摘要 {{ v.risks.daily }}</span>
          <span v-if="v.risks.watch">持續觀察 {{ v.risks.watch }}</span>
          <span v-if="v.risks.suspected" class="ds-status">疑似 {{ v.risks.suspected }}</span>
        </template>
        <span>{{ time(v.observedAt) }} 觀測</span>
        <RouterLink v-if="v.sbomId" :to="'/sboms/' + v.sbomId" :aria-label="'建置 ' + v.buildId + ' 的清冊'">清冊</RouterLink>
        <RouterLink v-if="v.sbomId" :to="{ path: '/assessments', query: { sbom: v.sbomId } }" :aria-label="'建置 ' + v.buildId + ' 的風險判定'">風險判定</RouterLink>
      </div>
      <p v-if="v.gap" :class="v.gap === 'digest_unverified' ? 'muted' : 'gap'">{{ gapText(v.gap) }}</p>
    </article>
  </section>
</template>

<style scoped>
.warning p { margin: 0; }
.record p { margin: .4rem 0 0; }
.gap { color: light-dark(#7a4d00, var(--ds-warning)); }
</style>
