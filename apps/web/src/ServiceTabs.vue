<script setup lang="ts">
import { computed, useTemplateRef } from 'vue'
import { useRoute } from 'vue-router'
import UiIcon from './UiIcon.vue'
import { t } from './i18n'
import { useTabInView } from './useTabInView'

// The pages of one service. Its tokens share the first page and its data.
const { serviceId, tokens = false } = defineProps<{ serviceId: number; tokens?: boolean }>()
const route = useRoute()
const tabs = computed(() => {
  const base = '/services/' + serviceId
  const list = [
    { to: base, name: t('assets.overview'), icon: 'overview' },
    { to: base + '/sboms', name: t('assets.sboms'), icon: 'inventory' },
    { to: base + '/comparison', name: t('assets.compareSBOMs'), icon: 'compare' },
    { to: base + '/deployments', name: t('assets.deployments'), icon: 'server' },
  ]
  if (tokens) list.push({ to: base + '?view=tokens', name: t('assets.deliverySettings'), icon: 'key' })
  return list
})
const here = computed(() => route.path + (tokens && route.query.view === 'tokens' ? '?view=tokens' : ''))
useTabInView(useTemplateRef<HTMLElement>('list'), here)
</script>

<template>
  <nav ref="list" class="ds-tabs" :aria-label="t('assets.serviceSections')">
    <RouterLink v-for="tab in tabs" :key="tab.to" :to="tab.to" custom v-slot="{ href, navigate }">
      <a class="ds-tab" :href="href" :aria-current="tab.to === here ? 'page' : undefined" @click="navigate"><UiIcon :name="tab.icon" :size="16" />{{ tab.name }}</a>
    </RouterLink>
  </nav>
</template>
