<script setup lang="ts">
import { useI18n } from './i18n'

const { locale, setLocale, t } = useI18n()
</script>

<template>
  <div class="locale-switch" role="group" :aria-label="t('locale.label')">
    <button
      type="button"
      class="locale-btn"
      :class="{ active: locale === 'zh-TW' }"
      :aria-pressed="locale === 'zh-TW'"
      @click="setLocale('zh-TW')"
    >繁中</button>
    <button
      type="button"
      class="locale-btn"
      :class="{ active: locale === 'en' }"
      :aria-pressed="locale === 'en'"
      @click="setLocale('en')"
    >EN</button>
  </div>
</template>

<style scoped>
.locale-switch {
  display: inline-flex;
  gap: 4px;
  padding: 2px;
  border: 1px solid var(--color-border);
  border-radius: var(--radius-sm);
  background: var(--color-background);
}
.locale-btn {
  min-height: 30px;
  padding: 2px 10px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--color-text-secondary);
  font-size: 12px;
  font-weight: 600;
}
.locale-btn:hover {
  background: var(--color-surface);
  color: var(--color-text-primary);
}
.locale-btn.active {
  background: var(--color-surface);
  box-shadow: 0 0 0 1px var(--color-border);
  color: var(--color-text-primary);
}
</style>
