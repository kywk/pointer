<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { useExport } from './useExport'
import { t } from './i18n'

const { basePath, filenamePrefix } = defineProps<{ basePath: string; filenamePrefix: string }>()
const formats = { markdown: { name: 'Markdown', ending: 'md' }, pdf: { name: 'PDF', ending: 'pdf' } }
type Format = keyof typeof formats
const { active, error, notice, save } = useExport<Format>(() => t('ui.reportExported'))

const exportReport = (format: Format) => save(
  format,
  basePath + (basePath.includes('?') ? '&' : '?') + 'format=' + format,
  filenamePrefix + '.' + formats[format].ending,
)
</script>

<template>
  <div class="export">
    <button v-for="(f, format) in formats" :key="format" type="button" :disabled="active !== null" @click="exportReport(format)">
      {{ active === format ? t('ui.exporting') : t('ui.export2', { format: f.name }) }}
    </button>
    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />
  </div>
</template>
