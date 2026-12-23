<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { deliveryStates, problemOf, type DeliveryDetail } from './notification'

const { id } = defineProps<{ id: number }>()
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<DeliveryDetail>()
onMounted(() => run(async () => { item.value = await session.api('deliveries/' + id) }))
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <template v-if="item">
    <p v-if="!item.tries.length" class="muted">尚未嘗試。</p>
    <ol>
      <li v-for="t in item.tries" :key="t.number">{{ time(t.startedAt) }} · {{ t.result ? deliveryStates[t.result] : '派送中' }}{{ t.error ? '：' + problemOf(t.error) : '' }}{{ t.startedBy ? ' · ' + t.startedBy + ' 補送' : '' }}</li>
    </ol>
    <p v-if="item.receipt" class="muted">回執 {{ item.receipt }}</p>
  </template>
</template>
