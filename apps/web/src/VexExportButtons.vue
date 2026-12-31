<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { useExport } from './useExport'
import { t } from './i18n'

const { serviceId, buildId } = defineProps<{ serviceId: number; buildId?: number }>()
const formats = { openvex: { name: 'OpenVEX JSON', ending: 'openvex' }, cyclonedx: { name: 'CycloneDX VEX', ending: 'cyclonedx-vex' } }
type Format = keyof typeof formats
const { active, error, notice, save } = useExport<Format>(() => t('ui.vexExported'))

const exportVex = (format: Format) => save(
  format,
  `services/${serviceId}/vex?format=${format}` + (buildId ? '&buildId=' + buildId : ''),
  `pointer-service-${serviceId}-${formats[format].ending}.json`,
)
defineExpose({ exportVex, error, notice })
</script>

<template>
  <div class="export">
    <button v-for="(f, format) in formats" :key="format" type="button" :disabled="active !== null" @click="exportVex(format)">
      {{ active === format ? t('ui.exporting') : t('ui.export2', { format: f.name }) }}
    </button>
    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />
  </div>
</template>
