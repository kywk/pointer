<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { useExport } from './useExport'

const { basePath, filenamePrefix } = defineProps<{ basePath: string; filenamePrefix: string }>()
const formats = { markdown: { name: 'Markdown', ending: 'md' }, pdf: { name: 'PDF', ending: 'pdf' } }
type Format = keyof typeof formats
const { active, error, notice, save } = useExport<Format>('已匯出報告')

const exportReport = (format: Format) => save(
  format,
  basePath + (basePath.includes('?') ? '&' : '?') + 'format=' + format,
  filenamePrefix + '.' + formats[format].ending,
)
</script>

<template>
  <div class="export">
    <div class="row">
      <button v-for="(f, format) in formats" :key="format" type="button" class="quiet" :disabled="active !== null" @click="exportReport(format)">
        {{ active === format ? '匯出中…' : '匯出 ' + f.name }}
      </button>
    </div>
    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />
  </div>
</template>
