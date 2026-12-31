<script setup lang="ts">
import type { Page } from './session'
import SkeletonBlock from './SkeletonBlock.vue'

defineProps<{ page?: Page<unknown>; busy: boolean; error: string; unit: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div class="row spread status">
    <p class="muted" role="status">
      <template v-if="busy">載入中…</template>
      <template v-else-if="page">
        共 {{ page.total }} {{ unit }}<span v-if="page.nextCursor">，已顯示 {{ page.items.length }} 筆</span>
      </template>
    </p>
    <slot />
  </div>
  <div v-if="error" class="row" role="alert">
    <span>{{ error }}</span>
    <button type="button" class="quiet" @click="$emit('retry')">重試查詢</button>
  </div>
  <SkeletonBlock v-if="busy && !page" :rows="6" aria-hidden="true" />
</template>

<style scoped>
.status { min-height: 24px; }
.status > p { margin: 0; }
</style>
