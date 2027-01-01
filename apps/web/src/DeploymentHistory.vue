<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import { usePaged } from './usePaged'
import DeploymentArtifact from './DeploymentArtifact.vue'
import { time } from './labels'
import { kindText, type Report } from './deployment'
import { t } from './i18n'

const { serviceId } = defineProps<{ serviceId: number }>()
const { page, items, busy, error, load, more } = usePaged<Report>('services/' + serviceId + '/deployments/reports', 10)
const route = useRoute()
watch(() => route.query.report, report => load({ report: typeof report === 'string' ? report : undefined }), { immediate: true })
defineExpose({ load: () => load() })
const memberText = (m: Report['members'][number]) => m.buildId + (m.count === null ? '' : ' × ' + m.count)
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('assets.reportHistory') }}</h2><span v-if="page" class="muted">{{ t('assets.entry', { count: page.total }) }}</span></div>
    <RouterLink v-if="route.query.report" :to="route.path">{{ t('alerts.allDeploymentReports') }}</RouterLink>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="page && !page.total" class="muted">{{ t('assets.noReportsYet') }}</p>
    <article v-for="r in items" :key="r.id" class="record">
      <strong>#{{ r.id }} · {{ r.environment }} · {{ kindText(r) }}</strong>
      <div v-if="!r.members.length">{{ t('assets.noRunningVersions') }}</div>
      <div v-for="m in r.members" :key="m.buildId">
        {{ memberText(m) }}
        <DeploymentArtifact :member="m" />
      </div>
      <p v-if="r.evidence" class="evidence">{{ r.evidence }}</p>
      <div class="row tags">
        <span class="ds-status">{{ r.source === 'cd' ? t('assets.cdReport') : t('assets.manualRecord') }}</span>
        <span>{{ t('assets.observed', { observedAt: time(r.observedAt) }) }}</span><span>{{ t('assets.received', { receivedAt: time(r.receivedAt) }) }}</span>
        <span>{{ r.source === 'cd' ? t('assets.credential', { credentialId: r.credentialId, externalId: r.externalId }) : t('assets.account', { accountId: r.accountId }) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.evidence { margin: .3rem 0; white-space: pre-line; }
</style>
