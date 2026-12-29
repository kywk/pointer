<script setup lang="ts">
import { computed, onMounted, onUnmounted, shallowRef, useTemplateRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useInbox } from './inbox'
import InboxCount from './InboxCount.vue'
import {
  isPageActive,
  SIDEBAR_PREFERENCE_KEY,
  visibleSections,
  type SidebarPreference,
} from './navigation'
import { useSession } from './session'
import UiIcon from './UiIcon.vue'
import LocaleSwitch from './LocaleSwitch.vue'
import { t, type LocaleKey } from './i18n'

const sectionLabel = (id: string, fallback: string) => t(('section.' + id) as LocaleKey) || fallback
const pageLabel = (to: string, fallback: string) => t(('page.' + to) as LocaleKey) || fallback

const { heading = '' } = defineProps<{ heading?: string }>()
const emit = defineEmits<{ signOut: [] }>()

const session = useSession()
const inbox = useInbox()
const route = useRoute()

const visible = computed(() => visibleSections(session.admits))
const current = computed(() => visible.value.find(s => s.id === route.meta.section))
// A record keeps the mark of the list that it belongs to.
const mark = (to: string) => isPageActive(to, route.path, route.meta.list)
const subpageName = computed(() => {
  if (!current.value || current.value.pages.length <= 1) return undefined
  const active = current.value.pages.find(p => mark(p.to))
  return active ? pageLabel(active.to, active.name) : undefined
})
const inboxLabel = computed(() =>
  inbox.unread ? `未讀通知 ${inbox.unread > 99 ? '99+' : inbox.unread} 則` : '未讀通知',
)

const mobileRail = matchMedia('(max-width: 960px)')
const wideRail = matchMedia('(min-width: 1280px)')
function readPreference(): SidebarPreference | null {
  try {
    const value = localStorage.getItem(SIDEBAR_PREFERENCE_KEY)
    return value === 'expanded' || value === 'compact' ? value : null
  } catch {
    return null
  }
}

const mobile = shallowRef(mobileRail.matches)
const wide = shallowRef(wideRail.matches)
const mode = shallowRef<SidebarPreference | null>(readPreference())
const compact = computed(() => !mobile.value && (mode.value === 'compact' || (!mode.value && !wide.value)))

const toggleLabel = computed(() => t(compact.value ? 'nav.expandSidebar' : 'nav.collapseSidebar'))
const drawerOpen = shallowRef(false)
const accountOpen = shallowRef(false)
const railHost = useTemplateRef<HTMLElement>('railHost')
const primary = useTemplateRef<HTMLButtonElement>('primary')
const account = useTemplateRef<HTMLButtonElement>('account')
const accountWrap = useTemplateRef<HTMLElement>('accountWrap')
let skipDrawerFocusRestore = false

function toggleDesktopRail() {
  if (mobile.value) return
  const next: SidebarPreference = compact.value ? 'expanded' : 'compact'
  mode.value = next
  try {
    localStorage.setItem(SIDEBAR_PREFERENCE_KEY, next)
  } catch {
    /* Keep preference in memory when storage is unavailable. */
  }
}

function openDrawer() {
  if (!mobile.value || !(railHost.value instanceof HTMLDialogElement)) return
  if (!railHost.value.open) railHost.value.showModal()
  drawerOpen.value = true
}

function closeDrawer(restoreFocus = true) {
  accountOpen.value = false
  skipDrawerFocusRestore = !restoreFocus
  if (railHost.value instanceof HTMLDialogElement && railHost.value.open) {
    railHost.value.close()
  }
  drawerOpen.value = false
}

function onDrawerClose() {
  const shouldRestore = !skipDrawerFocusRestore
  skipDrawerFocusRestore = false
  drawerOpen.value = false
  accountOpen.value = false
  if (shouldRestore && mobile.value) {
    primary.value?.focus({ preventScroll: true })
  }
}

function onDrawerCancel(event: Event) {
  event.preventDefault()
  if (accountOpen.value) {
    dismissAccount(true)
    return
  }
  closeDrawer(true)
}

function onBackdropClick(event: MouseEvent) {
  if (mobile.value && event.target === railHost.value) {
    closeDrawer(true)
  }
}

function toggleAccount() {
  accountOpen.value = !accountOpen.value
}

function dismissAccount(restoreFocus = true) {
  if (!accountOpen.value) return
  accountOpen.value = false
  if (restoreFocus) {
    account.value?.focus({ preventScroll: true })
  }
}

function onRailKeydown(event: KeyboardEvent) {
  if (event.key !== 'Escape') return
  if (accountOpen.value) {
    event.preventDefault()
    event.stopPropagation()
    dismissAccount(true)
    return
  }
  if (mobile.value && drawerOpen.value) {
    event.preventDefault()
    event.stopPropagation()
    closeDrawer(true)
  }
}

function outside(event: Event) {
  if (!accountOpen.value) return
  const target = event.target as Node | null
  if (target && accountWrap.value?.contains(target)) return
  // The main landmark is programmatically focusable, including on a click in blank space.
  if (event.type === 'focusin' && target === document.querySelector('main')) return
  if (event.type === 'click' && document.activeElement?.matches('body, main')) dismissAccount(true)
  else dismissAccount(false)
}

function onMobileChange() {
  const nextMobile = mobileRail.matches
  if (!nextMobile && railHost.value instanceof HTMLDialogElement && railHost.value.open) {
    closeDrawer(false)
  }
  mobile.value = nextMobile
  if (accountOpen.value) {
    const hadFocus = accountWrap.value?.contains(document.activeElement)
    dismissAccount(Boolean(hadFocus))
  }
}

function onWideChange() {
  wide.value = wideRail.matches
  if (accountOpen.value) {
    const hadFocus = accountWrap.value?.contains(document.activeElement)
    dismissAccount(Boolean(hadFocus))
  }
}

function onNavClick(event: MouseEvent, navigate: (e?: MouseEvent) => void) {
  dismissAccount(false)
  if (mobile.value) closeDrawer(false)
  navigate(event)
}

function onAccountLink() {
  dismissAccount(false)
  if (mobile.value) closeDrawer(false)
}

function onSignOut() {
  dismissAccount(false)
  if (mobile.value) closeDrawer(false)
  emit('signOut')
}

watch(() => route.fullPath, () => {
  dismissAccount(false)
  if (mobile.value && drawerOpen.value) closeDrawer(false)
})

onMounted(() => {
  document.addEventListener('click', outside, true)
  document.addEventListener('focusin', outside)
  mobileRail.addEventListener('change', onMobileChange)
  wideRail.addEventListener('change', onWideChange)
})
onUnmounted(() => {
  document.removeEventListener('click', outside, true)
  document.removeEventListener('focusin', outside)
  mobileRail.removeEventListener('change', onMobileChange)
  wideRail.removeEventListener('change', onWideChange)
})
</script>

<template>
  <div class="app-shell" :class="{ compact }">
    <component
      :is="mobile ? 'dialog' : 'div'"
      ref="railHost"
      :class="mobile ? 'rail-drawer' : 'rail-host'"
      :aria-label="mobile ? '主要導覽' : undefined"
      @cancel="onDrawerCancel"
      @close="onDrawerClose"
      @click="onBackdropClick"
      @keydown="onRailKeydown"
    >
      <aside class="rail">
        <div class="rail-brand">
          <RouterLink class="brand" to="/" aria-label="Pointer" :title="compact ? 'Pointer' : undefined" @click="onAccountLink">
            <img src="/brand/mark.svg" alt="" width="38" height="38" />
            <span v-if="!compact">Pointer</span>
          </RouterLink>
          <button v-if="mobile" type="button" class="rail-close" :aria-label="t('nav.closeNav')" @click="closeDrawer(true)">
            <UiIcon name="close" :size="20" />
          </button>
        </div>

        <nav id="sidebar-nav" class="side-nav" :aria-label="t('nav.primary')">
          <RouterLink v-for="s in visible" :key="s.id" :to="s.pages[0]!.to" custom v-slot="{ href, navigate }">
            <a
              class="side-link"
              :class="{ current: s === current }"
              :href="href"
              :aria-label="sectionLabel(s.id, s.name)"
              :title="compact ? sectionLabel(s.id, s.name) : undefined"
              :aria-current="s !== current ? undefined : s.pages.length > 1 ? 'true' : mark(s.pages[0]!.to) ?? 'true'"
              @click="onNavClick($event, navigate)"
            >
              <UiIcon :name="s.id" :size="compact ? 22 : 20" />
              <span v-if="!compact" class="side-label">{{ sectionLabel(s.id, s.name) }}</span>
            </a>
          </RouterLink>
        </nav>

        <div ref="accountWrap" class="rail-tools">
          <button
            ref="account"
            type="button"
            class="utility-trigger"
            :aria-label="t('nav.moreTools')"
            :title="compact ? t('nav.moreTools') : undefined"
            aria-controls="personal"
            :aria-expanded="accountOpen"
            @click="toggleAccount"
          >
            <span class="avatar" aria-hidden="true">{{ Array.from(session.user?.name ?? '')[0] }}</span>
            <span v-if="!compact" class="name">{{ session.user?.name }}</span>
            <UiIcon v-if="!compact" class="utility-chevron" :name="accountOpen ? 'down' : 'up'" :size="16" />
          </button>

          <div v-show="accountOpen" id="personal" class="utility-panel">
            <strong>{{ session.user?.name }}</strong>
            <small>{{ t('nav.personal') }}</small>
            <RouterLink to="/security" @click="onAccountLink"><UiIcon name="lock" />{{ t('nav.security') }}</RouterLink>
            <RouterLink to="/notifications" @click="onAccountLink"><UiIcon name="notifications" />{{ t('nav.notifications') }}</RouterLink>
            <div class="utility-locale">
              <small>{{ t('locale.label') }}</small>
              <LocaleSwitch />
            </div>
            <button type="button" @click="onSignOut"><UiIcon name="logout" />{{ t('nav.signOut') }}</button>
          </div>
        </div>
      </aside>
    </component>

    <div class="shell-body">
      <header class="topbar">
        <button
          v-if="mobile"
          ref="primary"
          type="button"
          class="topbar-toggle"
          :aria-label="t('nav.primary')"
          aria-controls="sidebar-nav"
          :aria-expanded="drawerOpen"
          @click="openDrawer"
        >
          <UiIcon name="menu" :size="22" />
        </button>
        <button
          v-else
          type="button"
          class="topbar-toggle"
          :aria-label="toggleLabel"
          :title="toggleLabel"
          aria-controls="sidebar-nav"
          :aria-expanded="!compact"
          @click="toggleDesktopRail"
        >
          <svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none"
            stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="4" width="14" height="12" rx="2" />
            <path d="M7.5 4v12" />
          </svg>
        </button>

        <nav class="topbar-title" :aria-label="t('nav.currentPage')">
          <template v-if="current">
            <RouterLink
              v-if="current.pages[0] && route.path !== current.pages[0].to && (subpageName || (heading && heading !== sectionLabel(current.id, current.name)))"
              :to="current.pages[0].to"
              :aria-label="t('nav.backToSection', { name: sectionLabel(current.id, current.name) })"
              class="topbar-crumb"
            >{{ sectionLabel(current.id, current.name) }}</RouterLink>
            <template v-else>{{ sectionLabel(current.id, current.name) }}</template>
          </template>
          <template v-if="subpageName">
            <span v-if="current" class="topbar-sep" aria-hidden="true"> / </span>{{ subpageName }}
          </template>
          <template v-else-if="heading && heading !== (current ? sectionLabel(current.id, current.name) : '')">
            <span v-if="current" class="topbar-sep" aria-hidden="true"> / </span>{{ heading }}
          </template>
        </nav>

        <RouterLink to="/notifications" class="topbar-inbox" :aria-label="inboxLabel">
          <UiIcon name="notifications" :size="20" />
          <InboxCount />
        </RouterLink>
      </header>

      <nav v-if="current && current.pages.length > 1" class="pages" :aria-label="sectionLabel(current.id, current.name)">
        <ul>
          <li v-for="p in current.pages" :key="p.to">
            <RouterLink :to="p.to" custom v-slot="{ href, navigate }">
              <a :href="href" :class="{ current: mark(p.to) }" :aria-current="mark(p.to)" @click="navigate">{{ pageLabel(p.to, p.name) }}</a>
            </RouterLink>
          </li>
        </ul>
      </nav>

      <slot />
    </div>
  </div>
</template>

<style scoped>
.app-shell {
  --rail-inset: 14px;
  --utility-bottom: 14px;
  display: grid;
  grid-template-columns: var(--sidebar-width) minmax(0, 1fr);
  min-block-size: 100dvh;
  transition: grid-template-columns 180ms ease;
}
.app-shell.compact {
  --rail-inset: 8px;
  grid-template-columns: var(--sidebar-collapsed-width) minmax(0, 1fr);
}
.rail-host {
  position: sticky;
  top: 0;
  height: 100dvh;
  z-index: 4;
}
.rail-drawer {
  margin: 0;
  padding: 0;
  border: 0;
  border-radius: 0;
  width: min(var(--sidebar-width), 90vw);
  max-width: none;
  height: 100dvh;
  max-height: 100dvh;
  background: var(--ink);
  color: #ffffff;
  overflow: visible;
}
.rail-drawer::backdrop {
  background: #09162966;
}
.rail-drawer[open] {
  transition: translate 180ms ease;
  @starting-style {
    translate: -100% 0;
  }
}
.rail {
  display: flex;
  flex-direction: column;
  gap: 8px;
  height: 100%;
  padding: 0 var(--rail-inset) var(--utility-bottom);
  background: var(--ink);
  color: #ffffff;
  font-size: 15px;
  overflow: visible;
}
.rail :focus-visible,
.rail-drawer :focus-visible {
  outline: 3px solid #ffffff;
  outline-offset: -2px;
}
.rail #personal :focus-visible,
.rail-drawer #personal :focus-visible,
.topbar :focus-visible,
.pages :focus-visible {
  outline: 3px solid #245fba;
  outline-offset: 2px;
}
.rail-brand {
  min-height: var(--header-height);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-shrink: 0;
}
.compact .rail-brand {
  justify-content: center;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  min-height: 40px;
  padding: 4px 6px;
  border-radius: var(--radius-sm);
  color: #ffffff;
  text-decoration: none;
  font: 700 21px/1 var(--font-sans);
  letter-spacing: -0.02em;
  white-space: nowrap;
}
.topbar-crumb {
  color: inherit;
  text-decoration: none;
}
.topbar-crumb:hover {
  color: var(--accent);
  text-decoration: underline;
}
.brand img {
  display: block;
  flex-shrink: 0;
}
.utility-locale {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 8px;
  border-top: 1px solid var(--color-border);
  border-bottom: 1px solid var(--color-border);
  margin: 4px 0;
}
.compact .brand {
  padding-inline: 0;
  justify-content: center;
}
.side-nav {
  display: grid;
  align-content: start;
  gap: 2px;
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 2px 0;
  scrollbar-width: thin;
}
.side-link {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 40px;
  padding: 6px 10px;
  border-radius: var(--radius-sm);
  color: #e6edf6;
  text-decoration: none;
  white-space: nowrap;
  transition: background-color 180ms ease, color 180ms ease;
}
.side-link svg {
  flex-shrink: 0;
}
.side-link:hover {
  background: #ffffff1a;
  color: #ffffff;
}
.side-link.current {
  background: #ffffff25;
  box-shadow: inset 0 0 0 1px #ffffff38;
  color: #ffffff;
  font-weight: 650;
}
.compact .side-link {
  justify-content: center;
  padding-inline: 0;
}
.rail-tools {
  position: relative;
  margin-top: auto;
  padding-top: 8px;
  border-top: 1px solid #ffffff33;
  flex-shrink: 0;
}
.utility-trigger {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: 44px;
  padding: 6px 10px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: #ffffff;
  font-weight: 550;
  text-align: left;
}
.utility-trigger:hover,
.utility-trigger[aria-expanded="true"] {
  background: #ffffff1a;
}
.utility-chevron {
  margin-left: auto;
  flex-shrink: 0;
}
.compact .utility-trigger {
  justify-content: center;
  padding-inline: 0;
}
.avatar {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  border-radius: 50%;
  color: var(--accent);
  background: var(--color-brand-subtle);
  font-weight: 700;
  flex-shrink: 0;
}
.name {
  min-width: 0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.utility-panel {
  position: absolute;
  z-index: 6;
  left: 0;
  bottom: 100%;
  width: 100%;
  max-height: calc(100dvh - var(--utility-bottom) - 100% - 8px);
  overflow: auto;
  padding: 6px;
  border: 1px solid var(--rule);
  border-radius: var(--radius-md);
  background: var(--color-surface);
  color: var(--color-text-primary);
  box-shadow: 0 10px 32px #16243826;
}
.compact .utility-panel {
  left: calc(100% + var(--rail-inset) + 8px);
  bottom: 0;
  width: min(240px, calc(100vw - var(--sidebar-collapsed-width) - 16px));
  max-height: calc(100dvh - var(--utility-bottom) - 8px);
}
.utility-panel strong,
.utility-panel > small {
  display: block;
  padding: 8px 10px;
}
.utility-panel strong {
  border-bottom: 1px solid var(--rule);
}
.utility-panel a,
.utility-panel button {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-height: 40px;
  padding: 6px 10px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--color-text-primary);
  text-decoration: none;
  font-weight: 500;
  text-align: left;
}
.utility-panel button {
  color: var(--accent);
  border-top: 1px solid var(--rule);
  border-radius: 0 0 var(--radius-sm) var(--radius-sm);
  margin-top: 4px;
  font-weight: 550;
}
.utility-panel a:hover,
.utility-panel button:hover {
  background: var(--color-brand-subtle);
  color: var(--color-brand-hover);
}
.compact :is(.brand, .side-link, .utility-trigger:not([aria-expanded="true"])):is(:hover, :focus-visible)::after {
  content: attr(aria-label);
  position: fixed;
  left: calc(var(--sidebar-collapsed-width) + 8px);
  z-index: 6;
  padding: 6px 12px;
  border-radius: var(--radius-sm);
  background: var(--color-text-primary);
  color: #ffffff;
  font-size: 14px;
  font-weight: 500;
  line-height: 1.4;
  white-space: nowrap;
  pointer-events: none;
  box-shadow: 0 4px 12px #09162933;
}
.shell-body {
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 3;
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: var(--header-height);
  padding: 8px var(--gutter);
  background: var(--color-surface);
  box-shadow: inset 0 -1px var(--rule);
}
@media (width > 960px) {
  .topbar {
    padding-left: 20px;
  }
  .topbar .topbar-toggle {
    min-width: 36px;
    min-height: 36px;
    border: 1px solid var(--color-border);
    background: var(--color-surface);
  }
}
.topbar-toggle,
.rail-close {
  display: inline-grid;
  place-items: center;
  min-width: 40px;
  min-height: 40px;
  padding: 0;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  flex-shrink: 0;
}
.topbar-toggle {
  color: var(--color-text-primary);
}
.topbar .topbar-toggle:hover {
  background: var(--color-brand-subtle);
  color: var(--color-brand-hover);
}
.rail-close {
  color: #ffffff;
}
.rail-close:hover {
  background: #ffffff25;
}
.topbar-title {
  flex: 1;
  min-width: 0;
  font-size: 16px;
  font-weight: 650;
  color: var(--color-text-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.topbar-sep {
  color: var(--color-text-secondary);
  font-weight: 400;
}
.topbar-inbox {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 2px;
  min-width: 40px;
  min-height: 40px;
  padding: 6px 10px;
  border-radius: var(--radius-sm);
  color: var(--color-text-primary);
  text-decoration: none;
  flex-shrink: 0;
}
.topbar-inbox:hover {
  background: var(--color-brand-subtle);
  color: var(--color-brand-hover);
}
.pages {
  background: var(--color-surface);
  border-bottom: 1px solid var(--rule);
  padding-inline: var(--gutter);
  min-width: 0;
}
.pages ul {
  display: flex;
  flex-wrap: nowrap;
  gap: 0 20px;
  margin: auto;
  max-width: var(--content);
  padding: 0;
  list-style: none;
  overflow-x: auto;
  scrollbar-width: thin;
}
.pages a {
  display: flex;
  align-items: center;
  min-height: 44px;
  color: var(--color-text-secondary);
  text-decoration: none;
  white-space: nowrap;
  border-bottom: 3px solid transparent;
}
.pages .current,
.pages a:hover {
  color: var(--accent);
  border-color: currentColor;
}
.pages .current {
  font-weight: 650;
}
@media (max-width: 960px) {
  .app-shell {
    --utility-bottom: max(10px, env(safe-area-inset-bottom));
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
