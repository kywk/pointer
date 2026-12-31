<script setup lang="ts">
import { time } from './labels'
import type { Overview } from './reading'
import { t } from './i18n'

const { sources } = defineProps<{ sources: Overview['sources'] }>()
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('overview.intelSourceStatus') }}</h2><RouterLink to="/sources">{{ t('overview.viewSources') }}</RouterLink></div>
    <p v-if="sources.offline">{{ t('overview.sourceUsesOfflineBundlesLast', { offline: sources.offline, imported: time(sources.imported), collected: time(sources.collected) }) }}<RouterLink to="/imports">{{ t('overview.viewOfflineImports') }}</RouterLink></p>
    <p v-if="!sources.enabled && !sources.offline">{{ t('overview.noSourcesAreEnabledSo') }}</p>
    <p v-if="sources.enabled">{{ t('overview.enabledOverdueFailedInThe', { enabled: sources.enabled, overdue: sources.overdue.length, failing: sources.failing, latest: time(sources.latest) }) }}</p>
  </section>
</template>
