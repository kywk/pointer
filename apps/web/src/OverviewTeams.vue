<script setup lang="ts">
import { day } from './labels'
import type { Overview } from './reading'
import { t } from './i18n'

const { teams } = defineProps<{ teams: NonNullable<Overview['teams']> }>()
const change = (now: number, before: number) => now === before ? t('overview.noChange') : now > before ? t('overview.up', { before: now - before }) : t('overview.down', { now: before - now })
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('overview.unfixedAlertsByTeam') }}</h2>
    <p v-if="!teams.length">{{ t('overview.thereAreNoUnfixedAlerts') }}</p>
    <div v-else class="scroll" tabindex="0" role="region" :aria-label="t('overview.unfixedAlertsByTeam')"><table>
      <thead><tr><th>{{ t('overview.team') }}</th><th>{{ t('overview.unfixed') }}</th><th>{{ t('overview.comparedWith7DaysAgo') }}</th><th>{{ t('overview.teamImmediate') }}</th><th>{{ t('overview.unacknowledged') }}</th><th>{{ t('overview.riskAccepted') }}</th><th>{{ t('overview.oldestFound') }}</th></tr></thead>
      <tbody><tr v-for="row in teams" :key="row.team?.id ?? 0"><td>{{ row.team?.name ?? t('overview.noTeam') }}</td><td>{{ row.unfinished }}</td><td>{{ change(row.unfinished, row.before) }}</td>
        <td>{{ row.immediate }}</td><td>{{ row.waiting }}</td><td>{{ row.accepted }}</td><td>{{ day(row.oldest) }}</td></tr></tbody>
    </table></div>
  </section>
</template>

<style scoped>
/* English is wider. The first four columns fit the card before it scrolls. */
:lang(en) :is(th, td) { padding-inline: 11px; overflow-wrap: break-word; }
</style>
