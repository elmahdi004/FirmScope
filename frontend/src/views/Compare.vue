<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import Sev from '../components/Sev.vue'
import SevBar from '../components/SevBar.vue'
import { SEVERITIES, VERDICT, get } from '../api'

const route = useRoute(), router = useRouter()
const all = ref([]), data = ref(null), error = ref('')
const ids = computed(() => (route.query.ids || '').split(',').filter(Boolean))
onMounted(async () => {
  try {
    all.value = (await get('/api/scans')).filter((s) => s.status === 'done')
    if (!ids.value.length) { const seen = new Set(); const pick = all.value.filter((s) => !seen.has(s.sha256) && seen.add(s.sha256)).slice(0, 3); if (pick.length > 1) router.replace({ query: { ids: pick.map((s) => s.id).join(',') } }) }
  } catch (e) { error.value = e.message }
})
watch(ids, async (v) => { data.value = null; error.value = ''; if (v.length > 1) try { data.value = await get(`/api/compare?ids=${v.join(',')}`) } catch (e) { error.value = e.message } }, { immediate: true })
function toggle(id) { const s = ids.value.includes(id) ? ids.value.filter((x) => x !== id) : [...ids.value, id]; router.replace({ query: s.length ? { ids: s.join(',') } : {} }) }
const PROT = [['nx', 'NX'], ['canary', 'Stack canary'], ['pie', 'PIE'], ['relro', 'RELRO'], ['fortify', 'Fortify']]
const peak = computed(() => Math.max(1, ...(data.value?.scans || []).flatMap((s) => Object.values(s.owasp))))
const heat = (n) => (n ? { background: `color-mix(in oklab, var(--bar) ${Math.round(12 + 58 * (n / peak.value))}%, var(--surface))` } : {})
const name = (id) => data.value.scans.find((s) => s.id === id)?.name
</script>

<template>
  <div class="stack">
    <div><h1>Compare firmware</h1><p class="muted">Put images side by side to choose between products, or to see what a new version fixed.</p></div>
    <p v-if="error" class="note bad" role="alert">{{ error }}</p>
    <section class="panel pad"><div class="row picks"><label v-for="s in all" :key="s.id" class="check"><input type="checkbox" :checked="ids.includes(s.id)" :disabled="ids.length >= 6 && !ids.includes(s.id)" @change="toggle(s.id)" /><span>{{ s.name }} <span class="muted">{{ s.version }}</span></span></label></div><p v-if="all.length < 2" class="muted">You need at least two finished scans.</p></section>
    <template v-if="data">
      <section class="panel scroll"><table class="cmp">
        <thead><tr><th /><th v-for="s in data.scans" :key="s.id"><RouterLink :to="`/scan/${s.id}`">{{ s.name }}</RouterLink></th></tr></thead>
        <tbody>
          <tr><th>Risk score</th><td v-for="s in data.scans" :key="s.id"><span class="big">{{ s.summary.score }}</span> <span class="muted">grade {{ s.summary.grade }}</span></td></tr>
          <tr><th>Verdict</th><td v-for="s in data.scans" :key="s.id">{{ VERDICT[s.summary.gate.verdict] }}</td></tr>
          <tr><th>Findings</th><td v-for="s in data.scans" :key="s.id"><SevBar :counts="s.summary.severity" thick /><div class="sevs small"><Sev v-for="k in SEVERITIES.slice(0, 4)" :key="k" :level="k" :count="s.summary.severity[k]" /></div></td></tr>
          <tr><th>Processor</th><td v-for="s in data.scans" :key="s.id">{{ s.summary.arch }}</td></tr>
          <tr><th>Known CVEs</th><td v-for="s in data.scans" :key="s.id">{{ s.summary.cves.toLocaleString() }}<div class="small muted">{{ [s.summary.kernel_cves && `${s.summary.kernel_cves.toLocaleString()} more for the kernel`, s.summary.kev && `${s.summary.kev} exploited in the wild`].filter(Boolean).join(', ') }}</div></td></tr>
          <tr v-for="(c, i) in data.scans[0].summary.gate.checks" :key="c.name"><th>{{ c.name }}</th><td v-for="s in data.scans" :key="s.id"><span class="tag" :class="{ bad: s.summary.gate.checks[i].passed === false && c.blocking, warn: s.summary.gate.checks[i].passed === false && !c.blocking }">{{ s.summary.gate.checks[i].passed == null ? 'Not tested' : s.summary.gate.checks[i].passed ? 'Passed' : c.blocking ? 'Failed' : 'Condition' }}</span></td></tr>
        </tbody></table></section>
      <div class="cols">
        <section class="panel pad stack tight"><h2>Programs with each protection</h2><div class="scroll"><table class="cmp"><thead><tr><th /><th v-for="s in data.scans" :key="s.id">{{ s.name }}</th></tr></thead><tbody><tr v-for="p in PROT" :key="p[0]"><th>{{ p[1] }}</th><td v-for="s in data.scans" :key="s.id"><div class="pbar"><div class="meter"><i :style="{ width: (s.coverage[p[0]] || 0) + '%' }" /></div><span>{{ s.coverage[p[0]] || 0 }}%</span></div></td></tr></tbody></table></div></section>
        <section class="panel pad stack tight"><h2>Findings by OWASP IoT category</h2><div class="scroll"><table class="cmp"><thead><tr><th /><th v-for="s in data.scans" :key="s.id">{{ s.name }}</th></tr></thead><tbody><tr v-for="(n, k) in data.owasp" v-show="data.scans.some((s) => s.owasp[k])" :key="k"><th>{{ k }} {{ n }}</th><td v-for="s in data.scans" :key="s.id" class="heat" :style="heat(s.owasp[k])">{{ s.owasp[k] || '-' }}</td></tr></tbody></table></div></section>
      </div>
      <section class="panel"><h2 class="pad head">Components</h2><div class="scroll"><table class="cmp"><thead><tr><th>Component</th><th v-for="s in data.scans" :key="s.id">{{ s.name }}</th></tr></thead><tbody><tr v-for="c in data.components" :key="c.name"><th>{{ c.name }}</th><td v-for="s in data.scans" :key="s.id"><div v-for="v in c.versions[s.id]" :key="v.version"><span class="mono">{{ v.version }}</span> <span class="small muted">{{ v.cves == null ? '' : `${v.cves} CVEs` }}</span></div><span v-if="!c.versions[s.id]" class="muted">-</span></td></tr></tbody></table></div></section>
      <section class="panel pad stack tight"><h2>Secrets shared between images</h2><p v-if="!data.shared_keys.length && !data.shared_hashes.length" class="muted">These images share no private key and no password hash.</p><ul><li v-for="k in [...data.shared_keys, ...data.shared_hashes]" :key="k.value"><code>{{ k.value }}</code><div v-for="w in k.where" :key="w.scan + w.path" class="path">{{ name(w.scan) }}: {{ w.path }}</div></li></ul></section>
      <div v-if="data.diff" class="cols"><section v-for="(k, i) in ['only_first', 'only_second']" :key="k" class="panel pad stack tight"><h2>Only in {{ data.scans[i].name }}</h2><ul class="diff"><li v-for="f in data.diff[k].slice(0, 25)" :key="f.title + f.path"><Sev :level="f.severity" class="small" /><div>{{ f.title }}<div class="path">{{ f.path }}</div></div></li></ul></section></div>
    </template>
  </div>
</template>

<style scoped>
.picks { gap: 10px 26px; } .tight { gap: 12px; } .big { font-size: 28px; font-weight: 650; line-height: 1.1; } .head { padding-bottom: 6px; }
.cmp tbody th { font-size: 14px; color: var(--ink); font-weight: 500; border-bottom-color: var(--line); white-space: normal; min-width: 150px; vertical-align: top; } .cmp td { min-width: 140px; } .cmp thead th { white-space: normal; vertical-align: bottom; } .cmp tr:last-child > th { border-bottom: 0; }
.sevs { display: flex; flex-wrap: wrap; gap: 3px 14px; margin-top: 8px; } .heat { font-variant-numeric: tabular-nums; } .pbar { display: grid; grid-template-columns: 1fr 40px; gap: 8px; align-items: center; font-variant-numeric: tabular-nums; }
.diff li { display: grid; grid-template-columns: 78px minmax(0, 1fr); gap: 10px; padding: 8px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
</style>
