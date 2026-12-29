import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import { createPinia } from 'pinia'
import { installDemoFetch } from './demoFetch'
import { locale, normalizeLocale } from './i18n'
import App from './App.vue'
import OverviewPage from './OverviewPage.vue'
import './main.css'

const params = new URLSearchParams(location.search)
const preview = window.parent !== window && params.has('preview')
if (preview) {
  // Keep the standalone demo's persisted preference independent.
  function applyPreviewLocale(lang: string | null) {
    locale.value = normalizeLocale(lang)
    document.documentElement.lang = locale.value
  }
  applyPreviewLocale(params.get('lang'))
  window.addEventListener('message', event => {
    if (event.origin !== location.origin || event.source !== window.parent ||
        event.data?.type !== 'pointer:locale') return
    const lang = event.data.locale
    if (lang === 'en' || lang === 'zh-TW') applyPreviewLocale(lang)
  })
}
installDemoFetch(preview)

const router = createRouter({
  history: createWebHashHistory(),
  scrollBehavior: (to, from, saved) => saved ?? (to.path === from.path ? undefined : { top: 0 }),
  routes: [
    { path: '/', meta: { section: 'overview' }, component: OverviewPage },
    { path: '/news', meta: { section: 'intelligence' }, component: () => import('./NewsPage.vue') },
    { path: '/daily/:id(\\d+)?', meta: { section: 'intelligence', list: '/daily' }, component: () => import('./DailyDigestPage.vue') },
    { path: '/vulnerabilities', meta: { section: 'intelligence' }, component: () => import('./VulnerabilityPage.vue') },
    { path: '/kev', meta: { section: 'intelligence' }, props: { exploited: true }, component: () => import('./VulnerabilityPage.vue') },
    { path: '/vulnerabilities/:key', meta: { section: 'intelligence' }, component: () => import('./VulnerabilityDetailPage.vue') },
    { path: '/watchlists', meta: { section: 'intelligence' }, component: () => import('./WatchlistPage.vue') },
    { path: '/watchlists/:id(\\d+)', meta: { section: 'intelligence' }, component: () => import('./WatchlistDetailPage.vue') },
    { path: '/intelligence', meta: { section: 'intelligence' }, component: () => import('./IntelligencePage.vue') },
    { path: '/intelligence/:id(\\d+)', meta: { section: 'intelligence' }, component: () => import('./DocumentPage.vue') },
    { path: '/sources', meta: { section: 'intelligence' }, component: () => import('./SourcePage.vue') },
    { path: '/imports', meta: { section: 'intelligence' }, component: () => import('./ImportPage.vue') },
    { path: '/services', meta: { section: 'inventory' }, component: () => import('./ServicePage.vue') },
    { path: '/services/:id(\\d+)', meta: { section: 'inventory' }, component: () => import('./ServiceDetailPage.vue') },
    { path: '/services/:id(\\d+)/comparison', meta: { section: 'inventory' }, component: () => import('./ComparisonPage.vue') },
    { path: '/projects/:id(\\d+)', meta: { section: 'inventory', list: '/services' }, component: () => import('./ProjectPage.vue') },
    { path: '/components', meta: { section: 'inventory' }, component: () => import('./ComponentPage.vue') },
    { path: '/components/:id(\\d+)', meta: { section: 'inventory' }, component: () => import('./ComponentDetailPage.vue') },
    { path: '/services/:id(\\d+)/sboms', meta: { section: 'inventory' }, component: () => import('./InventoryPage.vue') },
    { path: '/services/:id(\\d+)/deployments', meta: { section: 'inventory' }, component: () => import('./DeploymentPage.vue') },
    { path: '/sboms/:id(\\d+)', meta: { section: 'inventory', list: '/services' }, component: () => import('./SbomPage.vue') },
    { path: '/alerts', meta: { section: 'alerts' }, component: () => import('./AlertPage.vue') },
    { path: '/alerts/:id(\\d+)', meta: { section: 'alerts' }, component: () => import('./AlertDetailPage.vue') },
    { path: '/assessments', meta: { section: 'alerts' }, component: () => import('./AssessmentPage.vue') },
    { path: '/assessments/:id(\\d+)', meta: { section: 'alerts' }, component: () => import('./AssessmentDetailPage.vue') },
    { path: '/notifications', meta: { section: 'notifications' }, component: () => import('./NotificationPage.vue') },
    { path: '/notifications/:id(\\d+)', meta: { section: 'notifications' }, component: () => import('./NotificationDetailPage.vue') },
    { path: '/notification-policies', meta: { section: 'notifications' }, component: () => import('./PolicyPage.vue') },
    { path: '/notification-settings', meta: { section: 'administration', admin: true }, component: () => import('./NotificationSettingsPage.vue') },
    { path: '/ai', meta: { section: 'administration', admin: true }, component: () => import('./AiSettingsPage.vue') },
    { path: '/code-analysis', meta: { section: 'administration', admin: true }, component: () => import('./CodeAnalysisSettingsPage.vue') },
    { path: '/deliveries', meta: { section: 'administration', admin: true }, component: () => import('./DeliveryPage.vue') },
    { path: '/accounts', meta: { section: 'administration', admin: true }, component: () => import('./AccountPage.vue') },
    { path: '/integrations', meta: { section: 'administration', admin: true }, component: () => import('./IntegrationPage.vue') },
    { path: '/recovery', meta: { section: 'administration', admin: true }, component: () => import('./RecoveryPage.vue') },
    { path: '/retention', meta: { section: 'administration', admin: 'any' }, component: () => import('./RetentionPage.vue') },
    { path: '/audit', meta: { section: 'administration', admin: true }, component: () => import('./AuditPage.vue') },
    { path: '/security', component: () => import('./SecurityPage.vue') },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

if (preview) {
  router.afterEach((to, _from, failure) => {
    if (!failure) window.parent.postMessage({ type: 'pointer:preview', path: to.path }, location.origin)
  })
}

createApp(App).use(createPinia()).use(router).mount('#app')
