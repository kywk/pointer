<script setup lang="ts">
import { onMounted } from 'vue'
import { usePaged } from './usePaged'
import { time } from './labels'
import { blockerText, type Remediation } from './alert'
import { reasonText } from './assessment'
import { t } from './i18n'

const { alertId, serviceId } = defineProps<{ alertId: number; serviceId: number }>()
const { page, items, busy, error, load, more, retry } = usePaged<Remediation>(`alerts/${alertId}/remediations`, 10)
onMounted(() => load())
</script>

<template>
  <section class="ds-panel" :aria-busy="busy">
    <div class="ds-panel-head">
      <h2>{{ t('alerts.remediations') }}</h2>
      <span v-if="page && !error" class="muted">{{ t('alerts.entry', { total: page.total }) }}</span>
    </div>
    <p v-if="error" role="alert">{{ error }} <button type="button" class="quiet" @click="retry">{{ t('ui.retry') }}</button></p>
    <p v-else-if="page?.total === 0" class="muted">{{ t('alerts.noRemediations') }}</p>
    <article v-for="r in error ? [] : items" :key="r.id" class="record">
      <h3>{{ t('alerts.effectiveAt', { at: time(r.effectiveAt) }) }} · {{ r.source === 'automatic' ? t('alerts.automatic') : r.source }}</h3>
      <p v-if="r.invalidatedAt" class="warning">
        {{ t('alerts.invalidatedAt', { at: time(r.invalidatedAt) }) }} ·
        {{ r.invalidReason ? blockerText({ code: r.invalidReason, builds: [] }, 'production') : t('assets.unknown') }}
      </p>
      <div class="row tags">
        <RouterLink :to="{ path: '/services/' + serviceId + '/deployments', query: { report: r.reportId } }">{{ t('alerts.reportId', { id: r.reportId }) }}</RouterLink>
        <span>{{ t('assets.observed', { observedAt: time(r.observedAt) }) }}</span>
        <span>{{ t('assets.received', { receivedAt: time(r.receivedAt) }) }}</span>
        <span>{{ t('alerts.recordedAt', { at: time(r.recordedAt) }) }}</span>
      </div>
      <section v-for="side in ['before', 'after']" :key="side">
        <h4>{{ side === 'before' ? t('alerts.beforeFix') : t('alerts.afterFix') }}</h4>
        <div v-for="(d, index) in r.details.filter(detail => detail.side === side)" :key="index">
          <strong>{{ t('alerts.buildVersion', d) }}</strong> ·
          <RouterLink :to="'/sboms/' + d.revisionId">{{ t('alerts.sbom') }} #{{ d.revisionId }}</RouterLink>
          · <RouterLink :to="'/assessments/' + d.assessmentId">{{ t('alerts.assessment', { assessmentId: d.assessmentId }) }}</RouterLink>
          <div>{{ t('assets.artifact') }} · <code>{{ d.artifactType }} {{ d.artifactDigest || t('assets.unknown') }}</code></div>
          <div>Git SHA · <code>{{ d.commitSha || t('assets.unknown') }}</code></div>
          <p><code>{{ d.purl }}</code> · {{ d.componentVersion }} · {{ reasonText(d.reason) }}</p>
        </div>
      </section>
    </article>
    <button v-if="!error && page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.record { overflow-wrap: anywhere; }
h3, h4 { font-size: 1rem; margin: .6rem 0; }
.record p { margin: .25rem 0 .75rem; }
</style>
