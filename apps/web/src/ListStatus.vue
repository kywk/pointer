<script setup lang="ts">
import type { Page } from './session'
import { t } from './i18n'
import SkeletonBlock from './SkeletonBlock.vue'

type Unit = 'alerts' | 'assessments' | 'components' | 'deliveries' | 'documents' | 'articles' | 'notifications' | 'services' | 'vulnerabilities' | 'watchlists'
defineProps<{ page?: Page<unknown>; busy: boolean; error: string; unit: Unit }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div class="row spread status">
    <p class="muted" role="status">
      <template v-if="busy">{{ t('ui.loading') }}</template>
      <template v-else-if="page">
        {{ t(`list.${unit}`, { total: page.total }) }}<span v-if="page.nextCursor">{{ t('ui.shown', { items: page.items.length }) }}</span>
      </template>
    </p>
    <slot />
  </div>
  <div v-if="error" class="row" role="alert">
    <span>{{ error }}</span>
    <button type="button" class="quiet" @click="$emit('retry')">{{ t('ui.retry') }}</button>
  </div>
  <SkeletonBlock v-if="busy && !page" :rows="6" aria-hidden="true" />
</template>

<style scoped>
.status { min-height: 24px; }
.status > p { margin: 0; }
</style>
