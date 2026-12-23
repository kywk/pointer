import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import { createPinia } from 'pinia'
import PrimeVue from 'primevue/config'
import App from './App.vue'
import ServicePage from './ServicePage.vue'
import './main.css'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: ServicePage },
    { path: '/intelligence', component: () => import('./IntelligencePage.vue') },
    { path: '/intelligence/:id(\\d+)', component: () => import('./DocumentPage.vue') },
    { path: '/sources', component: () => import('./SourcePage.vue') },
    { path: '/services/:id(\\d+)/sboms', component: () => import('./InventoryPage.vue') },
    { path: '/services/:id(\\d+)/deployments', component: () => import('./DeploymentPage.vue') },
    { path: '/sboms/:id(\\d+)', component: () => import('./SbomPage.vue') },
    { path: '/alerts', component: () => import('./AlertPage.vue') },
    { path: '/alerts/:id(\\d+)', component: () => import('./AlertDetailPage.vue') },
    { path: '/assessments', component: () => import('./AssessmentPage.vue') },
    { path: '/assessments/:id(\\d+)', component: () => import('./AssessmentDetailPage.vue') },
    { path: '/notifications', component: () => import('./NotificationPage.vue') },
    { path: '/notifications/:id(\\d+)', component: () => import('./NotificationDetailPage.vue') },
    { path: '/notification-policies', component: () => import('./PolicyPage.vue') },
    { path: '/notification-settings', meta: { admin: true }, component: () => import('./NotificationSettingsPage.vue') },
    { path: '/deliveries', meta: { admin: true }, component: () => import('./DeliveryPage.vue') },
    { path: '/accounts', meta: { admin: true }, component: () => import('./AccountPage.vue') },
    { path: '/integrations', meta: { admin: true }, component: () => import('./IntegrationPage.vue') },
    { path: '/audit', meta: { admin: true }, component: () => import('./AuditPage.vue') },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})
createApp(App).use(createPinia()).use(PrimeVue, { unstyled: true }).use(router).mount('#app')
