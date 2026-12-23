<script setup>
import { computed, inject, ref } from 'vue'

const { id, scan } = inject('scan')
const hide = ref(false)
const busy = ref(false)
const error = ref('')
const url = (fmt, dl) => `/api/scans/${id()}/report.${fmt}?redact=${hide.value ? 1 : 0}&download=${dl ? 1 : 0}`
const preview = computed(() => `${url('html')}&v=${scan.value.summary.score}`)
const FILES = [['html', 'Web page', 'One file that opens in any browser'], ['md', 'Markdown', 'For a wiki or a Git project'], ['json', 'JSON', 'All data, for other programs'],
  ['sarif', 'SARIF', 'For GitHub code scanning'], ['sbom', 'SBOM', 'List of components in CycloneDX']]

// The first PDF of a scan takes some seconds, so the button shows that it is working.
async function pdf() {
  busy.value = true
  error.value = ''
  try {
    const r = await fetch(url('pdf', true))
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || 'The PDF could not be made. Try again.')
    const a = document.createElement('a')
    a.href = URL.createObjectURL(await r.blob())
    a.download = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '')?.[1] || 'report.pdf'
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 10000)
  } catch (e) {
    error.value = e.message
  }
  busy.value = false
}
</script>

<template>
  <div class="stack">
    <section class="panel top">
      <div class="main">
        <h2>Report</h2>
        <p class="muted">Starts with one page for managers: the verdict, the score and what to fix first. Then every finding with its proof and its fix.</p>
        <div class="row"><button class="btn primary" :disabled="busy" @click="pdf"><i v-if="busy" class="spin" aria-hidden="true" />{{ busy ? 'Making the PDF' : 'Download PDF' }}</button>
          <a class="btn" :href="url('html')" target="_blank" rel="noopener">Open in a new tab</a></div>
        <p v-if="error" class="note bad" role="alert">{{ error }}</p>
        <label class="check"><input v-model="hide" type="checkbox" /><span>Hide passwords and hashes<br /><span class="small muted">Use this before you share a report.</span></span></label>
      </div>
      <ul><li v-for="f in FILES" :key="f[0]"><a :href="url(f[0], true)" download>
        <span><b>{{ f[1] }}</b><span class="small muted">{{ f[2] }}</span></span>
        <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 2v8M4.6 7 8 10.4 11.4 7M3 13.5h10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" /></svg>
      </a></li></ul>
    </section>
    <iframe class="panel" :src="preview" title="Report preview" sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox" />
  </div>
</template>

<style scoped>
.top { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr); overflow: hidden; }
.main { padding: 24px; display: grid; gap: 14px; align-content: start; }
.main p.muted { max-width: 52ch; }
ul { border-left: 1px solid var(--line); }
li + li { border-top: 1px solid var(--line); }
li a { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 10px 20px; color: var(--ink); text-decoration: none; }
li a > span { display: grid; grid-template-columns: 92px 1fr; gap: 12px; align-items: baseline; }
li a:hover { background: var(--sunken); }
li b { font-weight: 600; }
li svg { color: var(--ink-2); flex: none; }
.spin { width: 14px; height: 14px; border-radius: 50%; border: 2px solid currentColor; border-right-color: transparent; animation: spin 0.8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
iframe { width: 100%; height: 86vh; min-height: 560px; background: #fff; }
@media (max-width: 860px) { .top { grid-template-columns: minmax(0, 1fr); } ul { border-left: 0; border-top: 1px solid var(--line); } }
</style>
