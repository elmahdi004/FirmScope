import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import Home from './views/Home.vue'
import './style.css'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: Home, meta: { title: 'Scans' } },
    { path: '/scan/:id/:tab?', component: () => import('./views/Scan.vue'), props: true, meta: { title: 'Scan' } },
    { path: '/compare', component: () => import('./views/Compare.vue'), meta: { title: 'Compare' } },
    { path: '/method', component: () => import('./views/Method.vue'), meta: { title: 'Method' } },
    { path: '/:rest(.*)*', redirect: '/' },
  ],
  scrollBehavior: (to, from, saved) => saved || (to.path.split('/')[2] === from.path.split('/')[2] ? undefined : { top: 0 }),
})
router.afterEach((to) => { document.title = `${to.meta.title} | FirmScope` })
createApp(App).use(router).mount('#app')
