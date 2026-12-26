<script setup lang="ts">
import UiIcon from './UiIcon.vue'
import { computed, onMounted, onUnmounted, shallowRef, useTemplateRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { sections } from './navigation'
import InboxCount from './InboxCount.vue'

const session = useSession()
const route = useRoute()
const visible = computed(() => sections.map(s => ({ ...s, pages: s.pages.filter(p => session.admits(p.admin)) })).filter(s => s.pages.length))
const current = computed(() => visible.value.find(s => s.id === route.meta.section))
// A record keeps the mark of the list that it belongs to.
const mark = (to: string) => route.path === to ? 'page' : route.path.startsWith(to + '/') || route.meta.list === to ? 'true' : undefined

defineEmits<{ signOut: [] }>()
const open = shallowRef<'primary' | 'account'>()
const primary = useTemplateRef('primary')
const account = useTemplateRef('account')
const trigger = computed(() => open.value === 'primary' ? primary.value : account.value)
function dismiss() {
  if (!open.value) return
  trigger.value?.focus({ preventScroll: true })
  open.value = undefined
}
function outside(event: Event) {
  if (!open.value || trigger.value?.parentElement?.contains(event.target as Node)) return
  // The main landmark is programmatically focusable, including on a click in blank space.
  if (event.type === 'focusin' && event.target === document.querySelector('main')) return
  if (event.type === 'click' && document.activeElement?.matches('body, main')) dismiss()
  else open.value = undefined
}
const wide = matchMedia('(min-width: 1120px)')
function close() { open.value = undefined }
function closeOnResize() {
  if (open.value === 'account' && account.value?.parentElement?.contains(document.activeElement)) dismiss()
  else close()
}
watch(() => route.fullPath, close)
onMounted(() => {
  document.addEventListener('click', outside, true)
  document.addEventListener('focusin', outside)
  wide.addEventListener('change', closeOnResize)
})
onUnmounted(() => {
  document.removeEventListener('click', outside, true)
  document.removeEventListener('focusin', outside)
  wide.removeEventListener('change', closeOnResize)
})
</script>

<template>
  <header @keydown.esc="dismiss">
    <RouterLink class="brand" to="/"><img src="/brand/mark.svg" alt="" width="38" height="38" />Pointer</RouterLink>
    <div class="primary">
      <button ref="primary" class="toggle" aria-label="主要導覽" aria-controls="sections" :aria-expanded="open === 'primary'"
        @click="open = open === 'primary' ? undefined : 'primary'"><UiIcon name="menu" /></button>
      <nav id="sections" aria-label="主要導覽" :class="{ expanded: open === 'primary' }">
        <RouterLink v-for="s in visible" :key="s.id" :to="s.pages[0]!.to" custom v-slot="{ href, navigate }">
          <a :href="href" :class="{ current: s === current }"
            :aria-current="s !== current ? undefined : s.pages.length > 1 ? 'true' : mark(s.pages[0]!.to) ?? 'true'"
            @click="dismiss(); navigate($event)">
            <UiIcon :name="s.id" />{{ s.name }}<InboxCount v-if="s.id === 'notifications'" />
          </a>
        </RouterLink>
      </nav>
    </div>
    <div class="account">
      <button ref="account" aria-label="更多功能" aria-controls="personal" :aria-expanded="open === 'account'"
        @click="open = open === 'account' ? undefined : 'account'">
        <span class="avatar">{{ Array.from(session.user?.name ?? '')[0] }}</span>
        <span class="name">{{ session.user?.name }}</span><UiIcon name="down" />
      </button>
      <div v-show="open === 'account'" id="personal">
        <strong>{{ session.user?.name }}</strong>
        <small>個人</small>
        <RouterLink to="/security" @click="dismiss"><UiIcon name="lock" />登入安全</RouterLink>
        <RouterLink to="/notifications" @click="dismiss"><UiIcon name="notifications" />通知</RouterLink>
        <button @click="dismiss(); $emit('signOut')"><UiIcon name="logout" />登出</button>
      </div>
    </div>
  </header>
  <nav v-if="current && current.pages.length > 1" class="pages" :aria-label="current.name">
    <ul><li v-for="p in current.pages" :key="p.to"><RouterLink :to="p.to" custom v-slot="{ href, navigate }">
      <a :href="href" :class="{ current: mark(p.to) }" :aria-current="mark(p.to)" @click="navigate">{{ p.name }}</a></RouterLink></li></ul>
  </nav>
</template>

<style scoped>
header {
  position: relative; display: flex; align-items: center; gap: 16px; min-height: var(--header-height);
  padding-inline: clamp(16px, 2.5vw, 40px); background: var(--ink); color: white; font-size: 15px;
}
a, button { display: flex; align-items: center; gap: 8px; color: inherit; text-decoration: none; min-height: 40px; }
button, header nav a, #personal a { background: transparent; padding: 4px 10px; border-radius: var(--radius-sm); }
header :focus-visible { outline-color: white; }
header nav { display: flex; gap: 4px; }
header nav a:hover, button:hover, button[aria-expanded=true], header .current { background: #ffffff25; }
.current { font-weight: 650; }
.brand { font: bold 21px Arial, sans-serif; letter-spacing: -.6px; margin-right: 8px; }
.account { margin-left: auto; }
.avatar { display: grid; place-items: center; width: 32px; height: 32px; border-radius: 50%; color: var(--accent); background: var(--color-brand-subtle); }
.name { max-width: 8vw; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.toggle { display: none; }
#personal, .expanded {
  position: absolute; z-index: 5; top: calc(100% + 6px); right: 16px; width: min(264px, 100% - 32px);
  max-height: calc(100dvh - 84px); overflow: auto; box-shadow: 0 10px 32px #16243826;
  padding: 8px; border-radius: var(--radius-md); background: var(--ink);
}
#personal { background: white; border: 1px solid var(--rule); color: var(--color-text-primary); }
#personal strong, #personal small { display: block; padding: 8px 10px; }
#personal strong { border-bottom: 1px solid var(--rule); }
#personal button { color: var(--accent); width: 100%; border-top: 1px solid var(--rule); }
#personal :focus-visible { outline-color: var(--accent); }
#personal a:hover, #personal button:hover { background: var(--color-brand-subtle); }
.pages { background: white; border-bottom: 1px solid var(--rule); padding-inline: var(--gutter); }
ul { display: flex; flex-wrap: wrap; gap: 0 20px; margin: auto; max-width: var(--content); padding: 0; list-style: none; }
.pages a { min-height: 44px; color: var(--color-text-secondary); border-bottom: 3px solid transparent; }
.pages .current, .pages a:hover { color: var(--accent); border-color: currentColor; }
@media (max-width: 1119.98px) {
  .toggle { display: flex; }
  header nav { display: none; }
  header nav.expanded { display: grid; }
  .primary { margin-left: auto; }
  .account { margin-left: 0; }
  .name { max-width: 28vw; }
}
@media (max-width: 540px) {
  header { gap: 4px; }
  .name { display: none; }
}
</style>
