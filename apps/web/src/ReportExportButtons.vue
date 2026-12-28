<script setup lang="ts">
import { shallowRef } from 'vue'
import SuccessNotice from './SuccessNotice.vue'
import { useSession } from './session'
import { messageOf } from './useTask'

const { basePath, filenamePrefix } = defineProps<{
  basePath: string
  filenamePrefix: string
}>()

const session = useSession()
const activeFormat = shallowRef<'markdown' | 'pdf' | null>(null)
const error = shallowRef('')
const notice = shallowRef('')

async function exportReport(format: 'markdown' | 'pdf') {
  if (activeFormat.value !== null) return
  activeFormat.value = format
  error.value = ''
  notice.value = ''
  try {
    const ext = format === 'markdown' ? 'md' : 'pdf'
    const sep = basePath.includes('?') ? '&' : '?'
    const filename = await session.download(`${basePath}${sep}format=${format}`, `${filenamePrefix}.${ext}`)
    notice.value = `已匯出報告 ${filename}`
  } catch (e) {
    error.value = messageOf(e)
  } finally {
    activeFormat.value = null
  }
}
</script>

<template>
  <div class="export-wrap">
    <div class="row export-actions">
      <button type="button" class="quiet" :disabled="activeFormat !== null" @click="exportReport('markdown')">
        {{ activeFormat === 'markdown' ? '匯出中…' : '匯出 Markdown' }}
      </button>
      <button type="button" class="quiet" :disabled="activeFormat !== null" @click="exportReport('pdf')">
        {{ activeFormat === 'pdf' ? '匯出中…' : '匯出 PDF' }}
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
}

.export-actions {
  gap: 8px;
}

.export-error {
  margin: 0;
}
</style>
