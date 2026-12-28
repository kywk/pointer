<script setup lang="ts">
import { shallowRef } from 'vue'
import SuccessNotice from './SuccessNotice.vue'
import { useSession } from './session'
import { messageOf } from './useTask'

const { serviceId, buildId } = defineProps<{
  serviceId: number
  buildId?: number
}>()

const session = useSession()
const activeFormat = shallowRef<'openvex' | 'cyclonedx' | null>(null)
const error = shallowRef('')
const notice = shallowRef('')

async function exportVex(format: 'openvex' | 'cyclonedx') {
  if (activeFormat.value !== null) return
  activeFormat.value = format
  error.value = ''
  notice.value = ''
  try {
    const buildQuery = buildId ? `&buildId=${buildId}` : ''
    const fallback = format === 'openvex'
      ? `pointer-service-${serviceId}-openvex.json`
      : `pointer-service-${serviceId}-cyclonedx-vex.json`
    const filename = await session.download(`services/${serviceId}/vex?format=${format}${buildQuery}`, fallback)
    notice.value = `已匯出 VEX ${filename}`
  } catch (e) {
    error.value = messageOf(e)
  } finally {
    activeFormat.value = null
  }
}

defineExpose({ exportVex, error, notice })
</script>

<template>
  <div class="export-wrap">
    <div class="row export-actions">
      <button type="button" class="quiet" :disabled="activeFormat !== null" @click="exportVex('openvex')">
        {{ activeFormat === 'openvex' ? '匯出中…' : '匯出 OpenVEX JSON' }}
      </button>
      <button type="button" class="quiet" :disabled="activeFormat !== null" @click="exportVex('cyclonedx')">
        {{ activeFormat === 'cyclonedx' ? '匯出中…' : '匯出 CycloneDX VEX' }}
      </button>
    </div>
    <p v-if="error" role="alert" class="export-error">{{ error }}</p>
    <SuccessNotice v-model="notice" />
  </div>
</template>

<style scoped>
.export-wrap {
  display: grid;
  gap: 8px;
  min-width: 0;
  max-width: 100%;
}

.export-actions {
  gap: 8px;
}

.export-error {
  margin: 0;
}
</style>
