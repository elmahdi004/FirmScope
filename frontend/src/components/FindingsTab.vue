<script setup>
import { computed, inject, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Sev from './Sev.vue'
import { SEVERITIES, TRIAGE, base, patch } from '../api'

const { id, scan, findings, go } = inject('scan')
const route = useRoute(), router = useRouter()
const levels = ref(new Set(['critical', 'high', 'medium', 'low'])), category = ref(''), state = ref(''), text = ref(''), note = ref(''), saved = ref('')
const cats = computed(() => [...new Set(findings.value.map((f) => f.category))].sort())
const rows = computed(() => { const q = text.value.toLowerCase(); return findings.value.filter((f) => levels.value.has(f.severity) && (!category.value || f.category === category.value) && (!state.value || f.triage === state.value) && (!q || `${f.title} ${f.path} ${f.evidence} ${f.cwe}`.toLowerCase().includes(q))) })
const sel = computed(() => findings.value.find((f) => f.id === +route.query.f))
watch(sel, (f) => { note.value = f?.note || ''; saved.value = '' }, { immediate: true })
const count = (k) => findings.value.filter((f) => f.severity === k).length
function toggle(k) { const s = new Set(levels.value); s.has(k) ? s.delete(k) : s.add(k); levels.value = s }
const open = (f) => router.replace({ query: f && f.id !== sel.value?.id ? { f: f.id } : {} })
async function mark(triage) {
  const f = sel.value
  try { const r = await patch(`/api/scans/${id()}/findings/${f.id}`, { triage, note: note.value }); Object.assign(f, { triage, note: note.value }); scan.value.summary = r.summary; saved.value = 'Saved. The risk score was updated.' } catch (e) { saved.value = e.message }
}
</script>

<template>
  <div class="stack">
    <div class="filters">
      <div class="row" role="group" aria-label="Severity"><button v-for="k in SEVERITIES" :key="k" type="button" class="btn sm" :class="{ off: !levels.has(k) }" :aria-pressed="levels.has(k)" @click="toggle(k)"><Sev :level="k" :count="count(k)" /></button></div>
      <select v-model="category" aria-label="Category"><option value="">All categories</option><option v-for="c in cats" :key="c">{{ c }}</option></select>
      <select v-model="state" aria-label="Review state"><option value="">Any state</option><option v-for="(v, k) in TRIAGE" :key="k" :value="k">{{ v }}</option></select>
      <input v-model="text" type="search" placeholder="Search title, path or evidence" aria-label="Search findings" />
    </div>
    <div class="layout" :class="{ two: sel }">
      <section class="panel list">
        <p v-if="!rows.length" class="empty">No findings match these filters.</p>
        <button v-for="f in rows" :key="f.id" type="button" class="item" :class="{ on: sel?.id === f.id, done: ['false_positive', 'fixed'].includes(f.triage) }" :aria-expanded="sel?.id === f.id" @click="open(f)">
          <Sev :level="f.severity" /><span class="main"><span class="title">{{ f.title }}</span><span class="path">{{ f.path }}{{ f.line ? `:${f.line}` : '' }}</span></span>
          <span class="side small muted"><span v-if="f.triage !== 'open'" class="tag">{{ TRIAGE[f.triage] }}</span><span v-if="!sel">{{ f.category }}</span></span>
        </button>
      </section>
      <article v-if="sel" class="panel pad stack detail" aria-label="Finding details">
        <div class="spread top"><Sev :level="sel.severity" /><button type="button" class="btn quiet sm" @click="open(null)">Close</button></div>
        <h2>{{ sel.title }}</h2>
        <p v-if="sel.path" class="path">{{ sel.path }}{{ sel.line ? `, line ${sel.line}` : '' }}</p>
        <pre v-if="sel.evidence" class="code">{{ sel.evidence }}</pre>
        <p v-if="sel.detail">{{ sel.detail }}</p>
        <div><h3>Why it matters</h3><p>{{ sel.why }}</p></div><div><h3>How to fix it</h3><p>{{ sel.fix }}</p></div>
        <dl><div><dt>Weakness</dt><dd>{{ sel.cwe }}</dd></div><div><dt>OWASP IoT</dt><dd>{{ sel.owasp }} {{ sel.owasp_name }}</dd></div><div><dt>ETSI EN 303 645</dt><dd>{{ sel.etsi }} {{ sel.etsi_name }}</dd></div><div><dt>Confidence</dt><dd>{{ sel.confidence }}</dd></div></dl>
        <div class="row"><button v-if="sel.path && sel.path !== '(raw image)'" type="button" class="btn sm" @click="go('files', { path: sel.path, line: sel.line || undefined })">Open {{ base(sel.path) }}</button><button v-if="sel.rule === 'ghidra.sink'" type="button" class="btn sm" @click="go('code', { path: sel.path, fn: sel.extra.function })">Show the decompiled function</button></div>
        <div class="stack review"><h3>Your review</h3><textarea v-model="note" aria-label="Note" placeholder="How did you check this finding?" />
          <div class="row"><button v-for="(v, k) in TRIAGE" :key="k" type="button" class="btn sm" :class="{ primary: sel.triage === k }" :aria-pressed="sel.triage === k" @click="mark(k)">{{ v }}</button></div><p class="small muted" role="status">{{ saved }}</p></div>
      </article>
    </div>
  </div>
</template>

<style scoped>
.filters { display: grid; grid-template-columns: auto 190px 150px minmax(180px, 1fr); gap: 10px; align-items: center; } .filters .row { gap: 6px; } .off { opacity: 0.45; }
.layout { display: grid; gap: 20px; align-items: start; } .layout.two { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
.item { display: grid; grid-template-columns: 82px minmax(0, 1fr) auto; gap: 12px; width: 100%; text-align: left; padding: 11px 16px; border: 0; border-bottom: 1px solid var(--line); background: none; cursor: pointer; } .item:last-child { border-bottom: 0; }
.item:hover { background: var(--sunken); } .item.on { background: var(--accent-soft); } .item.done .title { text-decoration: line-through; color: var(--ink-2); }
.main { display: grid; gap: 1px; } .title { overflow-wrap: anywhere; line-height: 1.4; } .side { display: grid; gap: 4px; justify-items: end; align-content: start; }
.detail { position: sticky; top: 12px; max-height: calc(100vh - 24px); overflow: auto; gap: 14px; } .detail pre { max-height: 300px; }
dl { display: grid; gap: 5px; } dl div { display: grid; grid-template-columns: 130px 1fr; } dt { color: var(--ink-2); } .review { gap: 10px; border-top: 1px solid var(--line); padding-top: 14px; }
@media (max-width: 1000px) { .filters { grid-template-columns: 1fr 1fr; } .filters .row, .filters input { grid-column: 1 / -1; } .layout.two { grid-template-columns: minmax(0, 1fr); } .layout.two .detail { order: -1; position: static; max-height: none; } }
</style>
