<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { deliveryStates, problemOf, type DeliveryDetail } from './notification'
import { t } from './i18n'

const { id } = defineProps<{ id: number }>()
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<DeliveryDetail>()
onMounted(() => run(async () => { item.value = await session.api('deliveries/' + id) }))
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <template v-if="item">
    <p v-if="!item.tries.length" class="muted">{{ t('notifications.notAttemptedYet') }}</p>
    <ol>
      <li v-for="attempt in item.tries" :key="attempt.number">{{ time(attempt.startedAt) }} · {{ attempt.result ? deliveryStates[attempt.result] : t('notifications.sending') }}{{ attempt.error ? t('notifications.problemof', { problemOf: problemOf(attempt.error) }) : '' }}{{ attempt.startedBy ? t('notifications.resentBy', { startedBy: attempt.startedBy }) : '' }}</li>
    </ol>
    <p v-if="item.receipt" class="muted">{{ t('notifications.receipt', { receipt: item.receipt }) }}</p>
  </template>
</template>
