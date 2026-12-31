<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { t } from './i18n'
import type { Classification } from './environment'
import SuccessNotice from './SuccessNotice.vue'

const { serviceId, canManage } = defineProps<{ serviceId: number; canManage: boolean }>()
const emit = defineEmits<{ changed: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const path = 'services/' + serviceId + '/environments'
const items = shallowRef<Classification[]>([])
const name = shallowRef('')
const production = shallowRef(false)
const editing = shallowRef<Classification>()
const notice = shallowRef('')

function edit(item?: Classification) {
  editing.value = item
  name.value = item?.name ?? ''
  production.value = item?.production ?? false
}
function load() {
  return run(async () => {
    items.value = []
    items.value = await session.list<Classification>(path)
    edit()
  })
}
onMounted(load)

function save() {
  run(async () => {
    const result = await session.api<Classification>(path, 'PUT', {
      name: name.value, production: production.value, version: editing.value?.version ?? 0,
    })
    items.value = [...items.value.filter(item => item.id !== result.id), result]
    edit()
    notice.value = t('assets.environmentSaved')
    emit('changed')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('assets.environmentSettings') }}</h2>
    <SuccessNotice v-model="notice" />
    <p v-if="error" role="alert">{{ error }} <button class="quiet" :disabled="busy" @click="load">{{ t('assets.reloadSettings') }}</button></p>
    <form v-if="canManage" @submit.prevent="save">
      <div class="grid">
        <label>{{ t('assets.environment') }}<input v-model.trim="name" :readonly="!!editing" required maxlength="160" /></label>
        <label>{{ t('assets.classification') }}
          <select v-model="production">
            <option :value="false">{{ t('assets.nonProduction') }}</option>
            <option :value="true">{{ t('assets.production') }}</option>
          </select>
        </label>
      </div>
      <p v-if="editing?.production && !production">{{ t('assets.demotionWarning') }}</p>
      <div class="row">
        <button :disabled="busy">{{ editing ? t('assets.save') : t('assets.addEnvironment') }}</button>
        <button v-if="editing" type="button" class="quiet" :disabled="busy" @click="edit()">{{ t('common.cancel') }}</button>
      </div>
    </form>
    <article v-for="item in items" :key="item.id" class="record row spread">
      <div>
        <strong>{{ item.name }}</strong>
        <p>{{ item.production ? t('assets.production') : t('assets.nonProduction') }} · {{ item.source === 'explicit' ? t('assets.explicit') : t('assets.inherited') }}</p>
      </div>
      <div class="row">
        <button v-if="canManage" class="quiet" :disabled="busy" @click="edit(item)">{{ t('assets.editClassification') }}</button>
        <RouterLink v-if="session.admin" :to="{ path: '/integrations', query: { serviceId, environment: item.name } }">{{ t('assets.cdCredential') }}</RouterLink>
      </div>
    </article>
    <p v-if="!busy && !error && !items.length" class="muted">{{ t('assets.noEnvironments') }}</p>
  </section>
</template>
