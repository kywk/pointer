<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import DataTable from 'primevue/datatable'
import Column from 'primevue/column'
import { useSession, type Page } from './session'
import { useTask } from './useTask'

type Event = { id: number; actor: string; action: string; target: string; result: string; at: string }
const session = useSession()
const page = shallowRef<Page<Event>>()
const { run, busy, error } = useTask()
function load(cursor?: string | null) {
  run(async () => {
    page.value = await session.api('admin/audit' + (cursor ? '?cursor=' + cursor : ''))
  })
}
onMounted(() => load())
// Repeated denials share one row, stored as denied×count.
function outcome(result: string) {
  const [state, more] = result.split('×')
  return state === 'success' ? '成功' : '拒絕' + (more ? `（另有 ${more} 次）` : '')
}
</script>

<template>
  <div class="row spread"><h1>稽核紀錄</h1><button @click="load()">載入最新紀錄</button></div>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-if="page">
    <DataTable :value="page.items" data-key="id">
      <Column header="時間"><template #body="{data}">{{ new Date(data.at).toLocaleString() }}</template></Column>
      <Column field="actor" header="操作者" />
      <Column field="action" header="操作" />
      <Column field="target" header="目標編號" />
      <Column header="結果"><template #body="{data}">{{ outcome(data.result) }}</template></Column>
    </DataTable>
    <button v-if="page.nextCursor" class="quiet" :disabled="busy" @click="load(page.nextCursor)">下一頁</button>
  </section>
</template>
