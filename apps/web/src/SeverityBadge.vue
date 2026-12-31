<script setup lang="ts">
import { computed } from 'vue'
import { urgencies } from './assessment'
import { isImmediate, severityTier } from './severity'
import { t } from './i18n'

const {
  score,
  kev = false,
  urgency = null,
  closed = false,
  showUnscored = true,
  prefix = '',
} = defineProps<{
  score: number | null
  kev?: boolean
  urgency?: string | null
  closed?: boolean
  showUnscored?: boolean
  prefix?: string
}>()

const tier = computed(() => severityTier(score))
const immediate = computed(() => !closed && (urgency === 'immediate' || isImmediate(score, kev)))
const urgencyLabel = computed(() =>
  urgency && urgency !== 'immediate' && urgency !== 'none' ? urgencies[urgency] ?? '' : '',
)
const showScore = computed(() => tier.value.key !== 'unscored' || showUnscored)
</script>

<template>
  <span v-if="immediate" class="ds-status" data-tone="danger">{{ t('severity.immediate') }}</span>
  <span v-else-if="urgencyLabel">{{ urgencyLabel }}</span>
  <span v-if="kev" class="kev">{{ t('severity.kev') }}</span>
  <span v-if="showScore" class="score" :class="'tier-' + tier.key">{{ prefix }}{{ tier.text }}</span>
</template>

<style scoped>
.kev { color: var(--color-text-primary); font-weight: 600; }
</style>
