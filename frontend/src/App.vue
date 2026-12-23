<script setup>
import { onMounted, ref } from 'vue'
import { loadMeta } from './api'

const error = ref('')
const system = matchMedia('(prefers-color-scheme: dark)')
const choice = ref(localStorage.getItem('theme') || 'auto')
function apply() {
  const dark = choice.value === 'dark' || (choice.value === 'auto' && system.matches)
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
}
function pick(e) {
  choice.value = e.target.value
  localStorage.setItem('theme', choice.value)
  apply()
}
apply()
system.addEventListener('change', apply)
onMounted(() => loadMeta().catch((e) => { error.value = e.message }))
</script>

<template>
  <header class="top">
    <div class="wrap bar">
      <RouterLink to="/" class="brand"><img src="/favicon.svg" alt="" width="24" height="24" /><span class="word">FirmScope</span></RouterLink>
      <nav aria-label="Main">
        <RouterLink to="/">Scans</RouterLink>
        <RouterLink to="/compare">Compare</RouterLink>
        <RouterLink to="/method">Method</RouterLink>
      </nav>
      <label class="theme"><span class="sr">Colours</span>
        <select :value="choice" @change="pick"><option value="auto">Auto</option><option value="light">Light</option><option value="dark">Dark</option></select>
      </label>
    </div>
  </header>
  <main class="wrap main">
    <p v-if="error" class="note bad" role="alert">{{ error }}</p>
    <RouterView />
  </main>
</template>

<style scoped>
.top { background: var(--surface); border-bottom: 1px solid var(--line); }
.bar { display: flex; align-items: center; gap: 26px; min-height: 56px; }
.brand { display: flex; align-items: center; gap: 9px; font-weight: 650; color: var(--ink); text-decoration: none; }
nav { display: flex; gap: 4px; flex: 1; }
nav a { padding: 7px 11px; border-radius: 7px; color: var(--ink-2); text-decoration: none; }
nav a:hover { background: var(--sunken); }
nav a.router-link-exact-active { color: var(--ink); background: var(--sunken); }
.theme select { min-height: 32px; width: auto; }
.main { padding-top: 28px; padding-bottom: 72px; }
@media (max-width: 640px) { .bar { gap: 8px; } nav { gap: 0; } nav a { padding: 7px 8px; } }
@media (max-width: 480px) { .word { display: none; } }
</style>
