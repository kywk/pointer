<script setup lang="ts">
import SuccessNotice from './SuccessNotice.vue'
import { useExport } from './useExport'

const { serviceId, buildId } = defineProps<{ serviceId: number; buildId?: number }>()
const formats = { openvex: { name: 'OpenVEX JSON', ending: 'openvex' }, cyclonedx: { name: 'CycloneDX VEX', ending: 'cyclonedx-vex' } }
type Format = keyof typeof formats
const { active, error, notice, save } = useExport<Format>('已匯出 VEX')

const exportVex = (format: Format) => save(
  format,
  `services/${serviceId}/vex?format=${format}` + (buildId ? '&buildId=' + buildId : ''),
  `pointer-service-${serviceId}-${formats[format].ending}.json`,
)
defineExpose({ exportVex, error, notice })
</script>

<template>
  <div class="export">
    <div class="row">
      <button v-for="(f, format) in formats" :key="format" type="button" class="quiet" :disabled="active !== null" @click="exportVex(format)">
        {{ active === format ? '匯出中…' : '匯出 ' + f.name }}
      </button>
    </div>
    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />
  </div>
</template>
