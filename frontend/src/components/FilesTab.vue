<script setup>
import { computed, inject, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Sev from './Sev.vue'
import { SEVERITIES, get, size } from '../api'

const { id, results, result, findings, go } = inject('scan')
const route = useRoute(), router = useRouter()
const open = ref(new Set()), text = ref(''), file = ref(null), error = ref(''), src = ref(null)
onMounted(() => { result('inventory').catch((e) => { error.value = e.message }); result('patterns').catch(() => {}) })
const files = computed(() => results.inventory?.files || [])
const marks = computed(() => { const m = {}; for (const f of findings.value) if (f.path && f.severity !== 'info') { m[f.path] = m[f.path] == null ? f.rank : Math.min(m[f.path], f.rank) } return m })
const tree = computed(() => { const root = { dirs: {}, files: [] }; for (const f of files.value) { const p = f.path.split('/'); let n = root; for (const d of p.slice(0, -1)) n = n.dirs[d] ??= { dirs: {}, files: [] }; n.files.push(f) } return root })
const rows = computed(() => {
  const q = text.value.trim().toLowerCase()
  if (q) return files.value.filter((f) => f.path.toLowerCase().includes(q)).slice(0, 400).map((f) => ({ f, name: f.path, depth: 0, key: f.path }))
  const out = []
  const walk = (n, prefix, depth) => { for (const d of Object.keys(n.dirs).sort()) { const key = prefix + d; const on = open.value.has(key); out.push({ dir: true, name: d, key, depth, on }); if (on) walk(n.dirs[d], key + '/', depth + 1) } for (const f of n.files) out.push({ f, name: f.path.split('/').pop(), key: f.path, depth }) }
  walk(tree.value, '', 0)
  return out
})
const current = computed(() => files.value.find((f) => f.path === route.query.path))
const about = computed(() => findings.value.filter((f) => f.path === route.query.path))
function toggle(k) { const s = new Set(open.value); s.has(k) ? s.delete(k) : s.add(k); open.value = s }
watch([() => route.query.path, () => files.value.length], async ([path]) => {
  file.value = null; error.value = ''
  if (!path) { if (files.value.length && !open.value.size) open.value = new Set([files.value.find((f) => f.path.includes('/etc/'))?.path.split('/')[0]]); return }
  const s = new Set(open.value); const p = path.split('/'); for (let i = 1; i < p.length; i++) s.add(p.slice(0, i).join('/')); open.value = s
  if (current.value?.type === 'link') return
  try { const r = await get(`/api/scans/${id()}/file?${new URLSearchParams({ path })}`); if (path === route.query.path) { file.value = r; nextTick(() => src.value?.querySelector('.hit')?.scrollIntoView({ block: 'center' })) } } catch (e) { error.value = e.message }
}, { immediate: true })
const pick = (f) => router.replace({ query: { path: f.path } })
const link = (p) => `/api/scans/${id()}/file?${new URLSearchParams({ path: p, download: 1 })}`
const hits = computed(() => new Set([+route.query.line, ...about.value.map((f) => f.line)].filter(Boolean)))
</script>

<template>
  <div class="layout">
    <section class="panel tree"><div class="pad2"><input v-model="text" type="search" placeholder="Search files" aria-label="Search files" /></div>
      <ul><li v-for="r in rows" :key="r.key"><button type="button" :style="{ paddingLeft: 12 + r.depth * 15 + 'px' }" :class="{ on: r.f && r.key === route.query.path, dir: r.dir }" :aria-expanded="r.dir ? r.on : undefined" @click="r.dir ? toggle(r.key) : pick(r.f)">
        <svg viewBox="0 0 10 10" width="9" height="9" aria-hidden="true"><path v-if="r.dir" :d="r.on ? 'M1 3l4 4 4-4' : 'M3 1l4 4-4 4'" fill="none" stroke="currentColor" stroke-width="1.6" /></svg>
        <span>{{ r.name }}{{ r.f?.type === 'link' ? ` → ${r.f.target}` : '' }}</span><Sev v-if="r.f && marks[r.key] != null" :level="SEVERITIES[marks[r.key]]" class="small" /></button></li></ul></section>
    <section class="panel pad stack view">
      <template v-if="route.query.path">
        <div class="spread"><div><h2 class="mono">{{ route.query.path.split('/').pop() }}</h2><p class="path">{{ route.query.path }}</p><p v-if="current" class="small muted">{{ [current.type, size(current.size), current.mode && `permissions ${current.mode}`].filter(Boolean).join(', ') }}</p></div><a v-if="file" class="btn sm" :href="link(route.query.path)" download>Download</a></div>
        <p v-if="error" class="note bad">{{ error }}</p><p v-if="current?.type === 'link'" class="note">This is a link to {{ current.target }}.</p>
        <ul v-if="about.length" class="about"><li v-for="f in about" :key="f.id"><button type="button" class="btn sm" @click="go('findings', { f: f.id })"><Sev :level="f.severity" /><span class="cut">{{ f.title }}</span></button></li></ul>
        <template v-if="file">
          <ol v-if="file.kind === 'text'" ref="src" class="src" tabindex="0" aria-label="File content"><li v-for="(l, i) in file.content.split('\n').slice(0, 6000)" :key="i" :class="{ hit: hits.has(i + 1) }"><span class="ln">{{ i + 1 }}</span><span>{{ l || ' ' }}</span></li></ol>
          <template v-else><pre class="code hex">{{ file.content }}</pre><details v-if="file.strings.length"><summary>Readable text in this file</summary><pre class="code">{{ file.strings.join('\n') }}</pre></details></template>
          <p v-if="file.cut" class="small muted">Only the beginning is shown. Download the file to see all of it.</p>
        </template>
      </template>
      <template v-else><h2>Files worth a look</h2><p class="muted">Groups that usually matter in a firmware review, in the style of the firmwalker script.</p>
        <details v-for="g in results.patterns?.walk" :key="g.name"><summary>{{ g.name }} <span class="muted">{{ g.count }}</span></summary><ul class="group"><li v-for="p in g.files" :key="p"><button type="button" class="path" @click="pick({ path: p })">{{ p }}</button></li></ul></details></template>
    </section>
  </div>
</template>

<style scoped>
.layout { display: grid; grid-template-columns: 340px minmax(0, 1fr); gap: 20px; align-items: start; }
.tree { max-height: 80vh; overflow: auto; position: sticky; top: 12px; } .pad2 { padding: 10px; position: sticky; top: 0; background: var(--surface); z-index: 1; }
.tree button { display: flex; align-items: center; gap: 7px; width: 100%; text-align: left; padding: 3px 12px; border: 0; background: none; cursor: pointer; font: 13px/1.5 var(--mono); } .tree button:hover { background: var(--sunken); } .tree button.on { background: var(--accent-soft); } .tree svg { flex: none; color: var(--ink-2); } .tree button > span:nth-of-type(1) { flex: 1; overflow-wrap: anywhere; } .tree .sev { font-family: system-ui, sans-serif; }
.view { gap: 14px; min-height: 300px; } .about { display: flex; gap: 8px; flex-wrap: wrap; } .cut { overflow: hidden; text-overflow: ellipsis; max-width: 46ch; } .about .btn { max-width: 100%; }
.src { max-height: 68vh; overflow: auto; background: var(--sunken); border-radius: 8px; padding: 10px 0; font: 12.5px/1.55 var(--mono); } .src li { display: grid; grid-template-columns: 56px minmax(0, 1fr); white-space: pre-wrap; overflow-wrap: anywhere; } .ln { color: var(--ink-2); text-align: right; padding-right: 14px; user-select: none; } .src .hit { background: var(--warn-soft); }
.hex { white-space: pre; max-height: 60vh; } summary { cursor: pointer; padding: 6px 0; } .group { padding-left: 16px; } .group button { border: 0; background: none; cursor: pointer; text-align: left; padding: 2px 0; } .group button:hover { color: var(--accent); }
@media (max-width: 860px) { .layout { grid-template-columns: minmax(0, 1fr); } .tree { position: static; max-height: 320px; } }
</style>
