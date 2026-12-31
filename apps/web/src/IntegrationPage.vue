<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { confirmAction } from './confirm'

type Integration = Named & {
  kind: string; environment: string | null; serviceId: number | null; version: number
  revokedAt: string | null; lastUsedAt: string | null
}
const session = useSession()
const { run, busy, error } = useTask()
const items = shallowRef<Integration[]>([])
const services = shallowRef<Named[]>([])
const editing = shallowRef<Integration | null>()
const kind = shallowRef('cd')
const serviceId = shallowRef<number>()
const environment = shallowRef('')
const name = shallowRef('')
const secret = shallowRef('')
const path = 'admin/credentials'
async function load() {
  const [credList, serviceList] = await Promise.all([
    session.list<Integration>(path),
    session.list<Named>('services'),
  ])
  items.value = credList
  services.value = serviceList
}
onMounted(() => run(load))
function edit(item?: Integration | null) {
  editing.value = item
  name.value = environment.value = secret.value = ''
  serviceId.value = undefined
  kind.value = item?.kind ?? 'cd'
}
function save() {
  run(async () => {
    const item = editing.value
    try {
      if (item) {
        await session.api(path + '/' + item.id, 'PUT', { version: item.version, secret: secret.value })
      } else {
        const scope = kind.value === 'cd' ? { serviceId: serviceId.value, environment: environment.value } : {}
        await session.api(path, 'POST', { ...scope, name: name.value, kind: kind.value, secret: secret.value })
      }
      edit()
      await load()
    } finally {
      secret.value = ''
    }
  })
}
async function revoke(item: Integration) {
  if (!(await confirmAction({ title: '撤銷整合憑證', message: '確定撤銷「' + item.name + '」？現有憑證將立即失效。', confirmText: '撤銷憑證' }))) return
  run(async () => {
    await session.api(path + '/' + item.id, 'DELETE', { version: item.version })
    edit()
    await load()
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">整合憑證</h1><button :class="{ primary: editing === undefined }" @click="edit(null)">新增憑證</button></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-if="editing !== undefined" class="ds-panel">
    <form @submit.prevent="save">
      <h2 v-if="editing">輪替 {{ editing.name }}</h2>
      <template v-else>
        <label>名稱<input v-model.trim="name" required /></label>
        <label>用途<select v-model="kind">
          <option v-for="item in ['cd', 'smtp', 'slack', 'ai', 'agent']" :key="item" :value="item">{{ item.toUpperCase() }}</option>
        </select></label>
        <div v-if="kind === 'cd'" class="grid">
          <label>授權服務<select v-model="serviceId" required>
            <option v-for="service in services" :key="service.id" :value="service.id">{{ service.name }} #{{ service.id }}</option>
          </select></label>
          <label>環境<input v-model.trim="environment" required /></label>
        </div>
      </template>
      <label>新密鑰<input v-model="secret" type="password" autocomplete="new-password" :minlength="kind === 'cd' || kind === 'agent' ? 32 : 1" :pattern="kind === 'cd' || kind === 'agent' ? '\\S+' : undefined" required /></label>
      <small>儲存後無法查看密鑰。CD 與 AGENT 請使用至少 32 字元且不可包含空白的隨機值。</small>
      <div class="row"><button class="primary" :disabled="busy">儲存憑證</button>
        <button type="button" class="quiet" @click="edit()">取消</button></div>
    </form>
  </section>
  <section class="ds-panel">
    <p v-if="!busy && !items.length">尚未設定整合憑證。</p>
    <div v-for="item in items" :key="item.id" class="record row spread">
      <div><strong>{{ item.name }}</strong> <small>#{{ item.id }} · {{ item.kind.toUpperCase() }} · v{{ item.version }}</small>
        <div v-if="item.serviceId">服務 #{{ item.serviceId }} · {{ item.environment }}</div>
        <small>上次使用　{{ item.lastUsedAt ? time(item.lastUsedAt) : '無紀錄' }}</small>
      </div>
      <span v-if="item.revokedAt">已撤銷</span>
      <div v-else class="row">
        <button class="quiet" @click="edit(item)">輪替</button>
        <button class="quiet" :disabled="busy" @click="revoke(item)">撤銷</button>
      </div>
    </div>
  </section>
</template>
