<script setup lang="ts">
import type { Overview } from './reading'
import SeverityBadge from './SeverityBadge.vue'
import { t } from './i18n'

const { upgrades } = defineProps<{ upgrades: NonNullable<Overview['upgrades']> }>()
type Item = NonNullable<Overview['upgrades']>['items'][number]
const target = (u: Item) => !u.target ? t('overview.fixedVersionUnknown') : t('overview.upgradeTo', { target: u.target, unfixed: u.unfixed ? t('overview.moreVulnerabilityHasNoKnown', { unfixed: u.unfixed }) : t('overview.orLater') })
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('overview.componentsToUpgrade') }}</h2>
    <p v-if="!upgrades.total">{{ t('overview.noComponentsInOpenAlerts') }}</p>
    <article v-for="u in upgrades.items" :key="u.package + u.name + u.version" class="record">
      <strong>{{ u.name }} {{ u.version || t('common.noVersion') }}</strong>
      <div>{{ target(u) }}</div>
      <div class="row tags"><SeverityBadge :score="u.score" :kev="u.kev" />
        <span>{{ t('overview.vulnerability', { vulnerabilities: u.vulnerabilities }) }}</span><span>{{ u.services.slice(0, 5).map(s => s.name).join(t('common.separator')) }}{{ u.services.length > 5 ? t('overview.andMoreServices', { services: u.services.length }) : '' }}</span></div>
    </article>
    <p v-if="upgrades.total > upgrades.items.length" class="muted">{{ t('overview.showingTheMostSevereOf', { items: upgrades.items.length, total: upgrades.total }) }}</p>
  </section>
</template>
