<script setup lang="ts">
import { shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import type { Sbom } from './inventory'

const { build, allowed } = defineProps<{ build: Sbom['build']; allowed: boolean }>()
const emit = defineEmits<{ saved: [] }>()
const session = useSession()
const { run, busy, error } = useTask()
const evidence = shallowRef('')
function save(retired: boolean) {
  run(async () => {
    await session.api('builds/' + build.id + '/retirement', 'PUT', {
      version: build.rowVersion, retired, evidence: retired ? evidence.value : '',
    })
    emit('saved')
  })
}
</script>

<template>
  <section class="ds-panel">
    <h2>停止運行證據</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="build.retiredAt">
      <p>{{ build.retirementEvidence }}</p>
      <p class="muted">帳號 #{{ build.retiredBy }} 於 {{ time(build.retiredAt) }} 登錄</p>
      <button v-if="allowed" type="button" class="quiet" :disabled="busy" @click="save(false)">撤回證據</button>
    </template>
    <template v-else>
      <p>尚無證據，部署狀態視為未知。{{ build.historical ? '仍依一般門檻通報。' : '' }}</p>
      <form v-if="allowed" @submit.prevent="save(true)">
        <label>證據與查證方式<textarea v-model.trim="evidence" rows="2" maxlength="300" required></textarea></label>
        <small>只有標為歷史補登且確認已停止運行的建置才免發預警。</small>
        <div><button :disabled="busy">登錄已停止運行</button></div>
      </form>
    </template>
  </section>
</template>
