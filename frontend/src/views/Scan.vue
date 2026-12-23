<script setup>
import { computed, onBeforeUnmount, provide, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PipelineGraph from '../components/PipelineGraph.vue'
import Sev from '../components/Sev.vue'
import SevBar from '../components/SevBar.vue'
import FlashMap from '../components/FlashMap.vue'
import Overview from '../components/Overview.vue'
import FindingsTab from '../components/FindingsTab.vue'
import FilesTab from '../components/FilesTab.vue'
import ComponentsTab from '../components/ComponentsTab.vue'
import ProgramsTab from '../components/ProgramsTab.vue'
import CodeTab from '../components/CodeTab.vue'
import ReportTab from '../components/ReportTab.vue'
import { SEVERITIES, STATUS, get, loadMeta, meta, post, seconds, size } from '../api'

const props = defineProps({ id: String, tab: String })
const router = useRouter()
const scan = ref(null), error = ref(''), stages = reactive({}), logs = ref([]), live = ref([]), now = ref(Date.now() / 1000), step = ref('')
const findings = ref([]), results = reactive({}), logBox = ref(null)
const TABS = [['overview', 'Overview'], ['findings', 'Findings'], ['components', 'Components'], ['programs', 'Programs'], ['code', 'Decompiled code'], ['files', 'Files'], ['pipeline', 'Pipeline'], ['report', 'Report']]
const active = computed(() => scan.value && ['queued', 'running'].includes(scan.value.status))
const view = computed(() => active.value || (scan.value && scan.value.status !== 'done') ? 'pipeline' : props.tab || 'overview')
const counts = computed(() => Object.fromEntries(SEVERITIES.map((k) => [k, live.value.filter((f) => f.severity === k).length])))
const shown = computed(() => (step.value ? logs.value.filter((l) => l.stage === step.value) : logs.value).slice(-400))
const elapsed = computed(() => scan.value?.started ? seconds(Math.max(0, (scan.value.finished || now.value) - scan.value.started)) : '')
let source, clock, skew = 0, last = 0, stopped = false

async function result(stage, force) {
  if (!results[stage] || force) results[stage] = await get(`/api/scans/${props.id}/results/${stage}`)
  return results[stage]
}
async function refresh() {
  const s = await get(`/api/scans/${props.id}`)
  skew = s.now - Date.now() / 1000
  scan.value = s
  for (const x of s.stages) stages[x.key] = x
  if (s.status === 'done') findings.value = await get(`/api/scans/${props.id}/findings`)
}
function onEvent(e) {
  if (e.seq <= last) return
  last = e.seq
  const p = e.payload
  if (e.type === 'log') logs.value.push({ ...p, stage: e.stage, ts: e.ts, seq: e.seq })
  else if (e.type === 'finding') live.value.push(p)
  else if (e.type === 'progress' && stages[e.stage]) Object.assign(stages[e.stage], { progress: p.value, message: p.message ?? stages[e.stage].message })
  else if (e.type === 'stage') {
    const s = (stages[e.stage] ??= {})
    if (p.status === 'running') Object.assign(s, { status: 'running', started: e.ts, finished: null, progress: 0, message: '' })
    else Object.assign(s, { status: p.status, finished: e.ts, progress: 1, message: p.message || '' })
    if (p.status === 'done' && ['intake', 'unpack'].includes(e.stage)) result(e.stage, true).catch(() => {})
    if (e.stage === 'ghidra' && p.status !== 'running' && scan.value?.status === 'done') { result('ghidra', true); refresh() }
  } else if (e.type === 'scan' && scan.value) {
    if (['done', 'failed', 'cancelled'].includes(p.status)) refresh().catch(() => { scan.value.status = p.status })
    else scan.value.status = p.status
  }
}
function connect() {
  source?.close()
  source = new EventSource(`/api/scans/${props.id}/events?after=${last}`)
  source.onmessage = (m) => onEvent(JSON.parse(m.data))
}
async function open() {
  last = 0; stopped = false
  logs.value = []; live.value = []; findings.value = []; error.value = ''; scan.value = null
  for (const o of [stages, results]) for (const k of Object.keys(o)) delete o[k]
  try {
    await loadMeta()
    await refresh()
    if (stopped) return
    connect()
    for (const k of ['intake', 'unpack']) if (stages[k]?.status === 'done') result(k)
  } catch (e) { error.value = e.message }
}
watch(() => props.id, open, { immediate: true })
clock = setInterval(() => { now.value = Date.now() / 1000 + skew }, 250)
onBeforeUnmount(() => { stopped = true; source?.close(); clearInterval(clock) })
watch(() => shown.value.length, () => requestAnimationFrame(() => { const b = logBox.value; if (b && b.scrollHeight - b.scrollTop - b.clientHeight < 160) b.scrollTop = b.scrollHeight }))

const act = async (what) => { try { const r = await post(`/api/scans/${props.id}/${what}`); if (r.id) router.push(`/scan/${r.id}`) } catch (e) { error.value = e.message } }
const clockOf = (t) => new Date(t * 1000).toLocaleTimeString([], { hour12: false })
const title = (k) => meta.stages.find((s) => s.key === k)?.title || k
provide('scan', { id: () => props.id, scan, findings, results, result, refresh, stages, go: (tab, q) => router.push({ path: `/scan/${props.id}/${tab}`, query: q }) })
</script>

<template>
  <p v-if="error" class="note bad" role="alert">{{ error }}</p>
  <p v-if="!scan && !error" class="empty">Loading the scan</p>
  <div v-if="scan" class="stack">
    <div class="spread">
      <div><h1>{{ scan.name }}</h1><p class="muted">{{ [scan.vendor, scan.model, scan.version].filter(Boolean).join(' ') || scan.filename }} · {{ size(scan.size) }} · {{ STATUS[scan.status] }}<template v-if="elapsed"> · {{ elapsed }}</template></p></div>
      <button v-if="active" type="button" class="btn danger" @click="act('cancel')">Stop scan</button>
      <button v-else type="button" class="btn" @click="act('rerun')">Scan again</button>
    </div>
    <p v-if="scan.error" class="note bad">{{ scan.error }}</p>
    <nav v-if="scan.status === 'done'" class="tabs" aria-label="Results">
      <RouterLink v-for="t in TABS" :key="t[0]" :to="`/scan/${id}/${t[0]}`" :class="{ on: view === t[0] }" :aria-current="view === t[0] ? 'page' : undefined">{{ t[1] }}<span v-if="t[0] === 'findings'" class="n">{{ findings.length }}</span></RouterLink>
    </nav>

    <template v-if="view === 'pipeline'">
      <section class="panel pad"><PipelineGraph :stages="stages" :now="now" :selected="step" @select="(k) => (step = step === k ? '' : k)" /></section>
      <section v-if="results.intake?.entropy" class="panel pad stack"><h2>Flash map</h2><FlashMap :entropy="results.intake.entropy" :total="results.intake.size" :layout="results.unpack?.layout" /></section>
      <div class="split">
        <section class="panel pad stack tight"><div class="spread"><h2>{{ step ? `Log of ${title(step)}` : 'Log' }}</h2><button v-if="step" type="button" class="btn sm" @click="step = ''">Show all steps</button></div>
          <ol ref="logBox" class="log" tabindex="0" aria-label="Log lines"><li v-for="l in shown" :key="l.seq" :class="l.level"><time>{{ clockOf(l.ts) }}</time><b>{{ title(l.stage) }}</b><span>{{ l.message }}</span></li><li v-if="!shown.length" class="muted">No messages yet</li></ol></section>
        <section class="panel pad stack tight"><div class="spread"><h2>Found so far</h2><span class="muted">{{ live.length }}</span></div>
          <SevBar :counts="counts" thick /><div class="row small"><Sev v-for="k in SEVERITIES" v-show="counts[k]" :key="k" :level="k" :count="counts[k]" /></div>
          <ol class="feed"><li v-for="f in live.slice(-60).reverse()" :key="f.id"><Sev :level="f.severity" class="small" /><div>{{ f.title }}<div class="path">{{ f.path }}</div></div></li><li v-if="!live.length" class="muted">Findings appear here while the steps run</li></ol></section>
      </div>
    </template>
    <Overview v-else-if="view === 'overview'" />
    <FindingsTab v-else-if="view === 'findings'" />
    <ComponentsTab v-else-if="view === 'components'" />
    <ProgramsTab v-else-if="view === 'programs'" />
    <CodeTab v-else-if="view === 'code'" />
    <FilesTab v-else-if="view === 'files'" />
    <ReportTab v-else-if="view === 'report'" />
  </div>
</template>

<style scoped>
.tabs { display: flex; gap: 2px; overflow-x: auto; overflow-y: hidden; scrollbar-width: none; border-bottom: 1px solid var(--line-2); }
.tabs a { padding: 9px 13px; color: var(--ink-2); text-decoration: none; white-space: nowrap; border-bottom: 2px solid transparent; }
.tabs a:hover { color: var(--ink); } .tabs a.on { color: var(--ink); border-color: var(--accent); font-weight: 600; }
.n { margin-left: 6px; font-size: 12.5px; color: var(--ink-2); font-weight: 400; }
.split { display: grid; gap: 20px; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); }
.tight { gap: 12px; align-content: start; }
.log, .feed { height: 380px; overflow: auto; }
.log li { display: grid; grid-template-columns: 66px 104px minmax(0, 1fr); gap: 8px; font: 12.5px/1.6 var(--mono); overflow-wrap: anywhere; }
.log li.muted { display: block; }
.log time, .log b { color: var(--ink-2); font-weight: 400; } .log .warn span { font-weight: 650; } .log .error span { color: var(--bad-ink); font-weight: 650; }
.feed { height: 330px; } .feed li { display: grid; grid-template-columns: 78px minmax(0, 1fr); gap: 10px; padding: 8px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; line-height: 1.4; } .feed li.muted { display: block; }
@media (max-width: 900px) { .split { grid-template-columns: minmax(0, 1fr); } .log li { grid-template-columns: 62px minmax(0, 1fr); } .log span { grid-column: 1 / -1; } }
</style>
