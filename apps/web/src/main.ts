import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import StatusPanel from './StatusPanel.vue'
import './main.css'

const router = createRouter({
  history: createWebHistory(),
  routes: [{ path: '/', component: StatusPanel }],
})
createApp(App).use(router).mount('#app')
