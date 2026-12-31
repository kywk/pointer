<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Named } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { confirmAction } from './confirm'
import { t } from './i18n'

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
const route = useRoute()
onMounted(() => run(async () => {
  await load()
  const scope = Number(route.query.serviceId)
  const env = route.query.environment
  if (typeof env === 'string' && services.value.some(s => s.id === scope)) {
    edit(null)
    serviceId.value = scope
    environment.value = env
  }
}))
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
  if (!(await confirmAction({ title: t('administration.revokeCredential'), message: t('administration.revokeTheCurrentCredentialStops', { itemName: item.name }), confirmText: t('administration.revokeCredential2') }))) return
  run(async () => {
    await session.api(path + '/' + item.id, 'DELETE', { version: item.version })
    edit()
    await load()
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('administration.credentials') }}</h1><button :class="{ primary: editing === undefined }" @click="edit(null)">{{ t('administration.addCredential') }}</button></header>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-if="editing !== undefined" class="ds-panel">
    <form @submit.prevent="save">
      <h2 v-if="editing">{{ t('administration.rotate', { editingName: editing.name }) }}</h2>
      <template v-else>
        <label>{{ t('common.name') }}<input v-model.trim="name" required /></label>
        <label>{{ t('administration.purpose') }}<select v-model="kind">
          <option v-for="item in ['cd', 'smtp', 'slack', 'ai', 'agent']" :key="item" :value="item">{{ item.toUpperCase() }}</option>
        </select></label>
        <div v-if="kind === 'cd'" class="grid">
          <label>{{ t('administration.authorizedService') }}<select v-model="serviceId" required>
            <option v-for="service in services" :key="service.id" :value="service.id">{{ service.name }} #{{ service.id }}</option>
          </select></label>
          <label>{{ t('administration.environment') }}<input v-model.trim="environment" required /></label>
        </div>
      </template>
      <label>{{ t('administration.newSecret') }}<input v-model="secret" type="password" autocomplete="new-password" :minlength="kind === 'cd' || kind === 'agent' ? 32 : 1" :pattern="kind === 'cd' || kind === 'agent' ? '\\S+' : undefined" required /></label>
      <small>{{ t('administration.theSecretCannotBeViewed') }}</small>
      <div class="row"><button class="primary" :disabled="busy">{{ t('administration.saveCredential') }}</button>
        <button type="button" class="quiet" @click="edit()">{{ t('common.cancel') }}</button></div>
    </form>
  </section>
  <section class="ds-panel">
    <p v-if="!busy && !items.length">{{ t('administration.noCredentialsYet') }}</p>
    <div v-for="item in items" :key="item.id" class="record row spread">
      <div><strong>{{ item.name }}</strong> <small>#{{ item.id }} · {{ item.kind.toUpperCase() }} · v{{ item.version }}</small>
        <div v-if="item.serviceId">{{ t('administration.service', { serviceId: item.serviceId, environment: item.environment }) }}</div>
        <small>{{ t('administration.lastUsed', { lastUsedAt: item.lastUsedAt ? time(item.lastUsedAt) : t('administration.noRecord') }) }}</small>
      </div>
      <span v-if="item.revokedAt">{{ t('common.revoked') }}</span>
      <div v-else class="row">
        <button class="quiet" @click="edit(item)">{{ t('administration.rotate2') }}</button>
        <button class="quiet" :disabled="busy" @click="revoke(item)">{{ t('common.revoke') }}</button>
      </div>
    </div>
  </section>
</template>
