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
  <span v-if="immediate" class="tag tag-immediate">{{ t('severity.immediate') }}</span>
  <span v-else-if="urgencyLabel" class="tag tag-neutral">{{ urgencyLabel }}</span>
  <span v-if="kev" class="tag tag-immediate">{{ t('severity.kev') }}</span>
  <span v-if="showScore" class="tag score-pill" :class="'tier-' + tier.key">{{ prefix }}{{ tier.text }}</span>
</template>

<style scoped>
.tag-immediate {
  color: #8d2a1b;
  background: #fde6de;
}

.tag-neutral {
  color: #234a76;
  background: #e8eff8;
}

.score-pill {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

.tier-critical {
  color: #962c1d;
  background: #fce8e6;
}

.tier-high {
  color: #965800;
  background: #fff4d6;
}

.tier-medium {
  color: #234a76;
  background: #e8eff8;
}

.tier-low {
  color: #4a5a6d;
  background: #eef2f6;
}

.tier-unscored {
  color: #58677a;
  background: #f1f4f8;
}
</style>
