<script setup lang="ts">
import { computed } from 'vue'
import DeploymentArtifact from './DeploymentArtifact.vue'
import { time } from './labels'
import { conflictText, gapText, stateNames, stateText, type Environment } from './deployment'
import { t } from './i18n'

const { environment } = defineProps<{ environment: Environment }>()
const note = computed(() => stateText(environment))
</script>

<template>
  <section class="ds-panel" :aria-labelledby="'environment-' + environment.id">
    <div class="ds-panel-head">
      <h2 :id="'environment-' + environment.id">{{ environment.name }}</h2>
      <div class="row tags">
        <span v-if="environment.production" class="ds-status">{{ t('assets.production') }}</span>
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
        <strong>{{ t('assets.build2', { version: v.version ? t('assets.version4', { version: v.version }) : '', buildId: v.buildId }) }}</strong>
        <strong>{{ v.count === null ? t('assets.countNotReported') : t('assets.instance', { count: v.count }) }}</strong>
      </div>
      <div class="row tags">
        <span v-if="v.status === 'removal_reported'" class="ds-status">{{ t('assets.reportedAsRemovedWaitingFor') }}</span>
        <span v-if="v.historical" class="ds-status">{{ t('assets.historical') }}</span>
        <template v-if="v.risks">
          <span v-if="v.risks.immediate" class="ds-status" data-tone="danger">{{ t('assets.immediate', { immediate: v.risks.immediate }) }}</span>
          <span v-if="v.risks.daily" class="ds-status">{{ t('assets.dailyDigest', { daily: v.risks.daily }) }}</span>
          <span v-if="v.risks.watch">{{ t('assets.watch', { watch: v.risks.watch }) }}</span>
          <span v-if="v.risks.suspected" class="ds-status">{{ t('assets.suspected4', { suspected: v.risks.suspected }) }}</span>
        </template>
        <span>{{ t('assets.observed', { observedAt: time(v.observedAt) }) }}</span>
        <RouterLink v-if="v.sbomId" :to="'/sboms/' + v.sbomId" :aria-label="t('assets.sbomOfBuild', { buildId: v.buildId })">{{ t('assets.sbom') }}</RouterLink>
        <RouterLink v-if="v.sbomId" :to="{ path: '/assessments', query: { sbom: v.sbomId } }" :aria-label="t('assets.assessmentsOfBuild', { buildId: v.buildId })">{{ t('assets.assessments') }}</RouterLink>
      </div>
      <DeploymentArtifact :member="v" />
      <div>Commit SHA <code class="mono">{{ v.commitSha ?? t('assets.unknown') }}</code></div>
      <p v-if="v.gap" :class="v.gap === 'digest_unverified' ? 'muted' : 'gap'">{{ gapText(v.gap) }}</p>
    </article>
  </section>
</template>

<style scoped>
.warning p { margin: 0; }
.record p { margin: .4rem 0 0; }
.gap { color: light-dark(#7a4d00, var(--ds-warning)); }
</style>
