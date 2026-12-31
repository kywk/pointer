<script setup lang="ts">
import { day } from './labels'
import { categories } from './inventory'
import type { Overview } from './reading'
import { t } from './i18n'

const { inventory } = defineProps<{ inventory: Overview['inventory'] }>()
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('overview.sbomCompleteness') }}</h2><RouterLink to="/services">{{ t('overview.allServices') }}</RouterLink></div>
    <p>{{ t('overview.serviceWithoutAnSbomWith', { services: inventory.services, missing: inventory.missing, incomplete: inventory.incomplete }) }}</p>
    <article v-for="i in inventory.items" :key="i.service.id" class="record">
      <RouterLink :to="i.sbomId ? '/sboms/' + i.sbomId : '/services/' + i.service.id + '/sboms'"><strong>{{ i.service.name }}</strong></RouterLink>
      <div class="row tags"><span v-if="!i.sbomId" class="ds-status" data-tone="danger">{{ t('overview.noSbom') }}</span>
        <template v-else><span>{{ t('overview.buildVersion', { build: i.build, version: i.version }) }}</span><span>{{ t('common.updated', { updatedAt: day(i.updatedAt) }) }}</span>
          <span v-if="i.gaps.length">{{ t('overview.missing', { list: i.gaps.map(g => categories[g]).join(t('common.separator')) }) }}</span><span v-else class="ds-status">{{ t('overview.complete') }}</span></template></div>
    </article>
  </section>
</template>
