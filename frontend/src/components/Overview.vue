<script setup>
import { computed, inject, onMounted } from 'vue'
import FlashMap from './FlashMap.vue'
import Sev from './Sev.vue'
import SevBar from './SevBar.vue'
import { SEVERITIES, VERDICT, meta, size } from '../api'

const { scan, findings, results, result, go } = inject('scan')
onMounted(() => { ['intake', 'unpack', 'credentials'].forEach((k) => result(k)) })
const s = computed(() => scan.value.summary)
const top = computed(() => findings.value.filter((f) => !['false_positive', 'fixed'].includes(f.triage)).slice(0, 7))
const owasp = computed(() => Object.entries(meta.owasp).map(([k, name]) => ({ k, name, n: s.value.owasp[k] || 0 })).filter((x) => x.n).sort((a, b) => b.n - a.n))
const most = computed(() => Math.max(1, ...owasp.value.map((x) => x.n)))
const open = computed(() => (results.credentials?.accounts || []).filter((a) => a.password != null || a.state === 'empty'))
</script>

<template>
  <div class="stack">
    <section class="panel pad hero">
      <div><div class="score">{{ s.score }}<span>of 100</span></div><p>Risk score, grade {{ s.grade }}</p></div>
      <div class="mid"><SevBar :counts="s.severity" thick /><div class="row"><Sev v-for="k in SEVERITIES" :key="k" :level="k" :count="s.severity[k]" /></div></div>
      <dl><div><dt>Processor</dt><dd>{{ s.arch }}</dd></div><div><dt>Files</dt><dd>{{ s.files.toLocaleString() }}</dd></div>
        <div><dt>Components</dt><dd>{{ s.components }}</dd></div><div><dt>Known CVEs</dt><dd>{{ s.cves.toLocaleString() }}<template v-if="s.kernel_cves"> and {{ s.kernel_cves.toLocaleString() }} for the kernel</template></dd></div>
        <div v-if="s.kev"><dt>Exploited</dt><dd>{{ s.kev }} on the CISA list</dd></div></dl>
    </section>
    <div class="two">
      <section class="panel pad stack tight"><h2>Look at these first</h2>
        <ol class="list"><li v-for="f in top" :key="f.id"><button type="button" @click="go('findings', { f: f.id })"><Sev :level="f.severity" class="small" /><span>{{ f.title }}<span class="path">{{ f.path }}{{ f.line ? `:${f.line}` : '' }}</span></span></button></li><li v-if="!top.length" class="muted">No open findings</li></ol></section>
      <section class="panel pad stack tight"><div class="spread"><h2>Procurement checks</h2><b :class="s.gate.verdict">{{ VERDICT[s.gate.verdict] }}</b></div>
        <ul class="gate"><li v-for="c in s.gate.checks" :key="c.name"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="8" :fill="c.passed == null ? 'var(--info)' : c.passed ? 'var(--good)' : c.blocking ? 'var(--critical)' : 'var(--medium)'" /><path v-if="c.passed" d="M4.5 8.2l2.4 2.4 4.6-5" fill="none" stroke="#fff" stroke-width="1.8" /><path v-else-if="c.passed == null" d="M4.5 8h7" stroke="#fff" stroke-width="1.8" /><path v-else-if="c.blocking" d="M5 5l6 6M11 5l-6 6" stroke="#fff" stroke-width="1.8" /><path v-else d="M8 4v5M8 11v1.4" stroke="#191b1f" stroke-width="1.8" /></svg>
          <div>{{ c.name }}<div class="small muted">{{ c.passed == null ? 'Not tested, check by hand' : c.passed ? 'Passed' : c.blocking ? 'Failed' : 'Condition' }}, ETSI EN 303 645 section {{ c.etsi }}</div></div></li></ul></section>
    </div>
    <section v-if="results.intake?.entropy" class="panel pad stack"><h2>Flash map</h2><FlashMap :entropy="results.intake.entropy" :total="results.intake.size" :layout="results.unpack?.layout" /></section>
    <div class="cols">
      <section class="panel pad stack tight"><h2>Findings by OWASP IoT category</h2>
        <ul class="bars"><li v-for="o in owasp" :key="o.k" :title="`${o.name}: ${o.n}`"><span>{{ o.k }} {{ o.name }}</span><span class="track"><i :style="{ width: (o.n / most) * 100 + '%' }" /><b>{{ o.n }}</b></span></li></ul></section>
      <section class="panel pad stack tight"><h2>Unpacked parts</h2>
        <div class="scroll"><table><thead><tr><th>Part</th><th>Details</th><th class="num">Files</th><th class="num">Size</th></tr></thead><tbody><tr v-for="p in results.unpack?.parts" :key="p.name"><td class="mono">{{ p.name }}</td><td class="small muted">{{ [p.rootfs && 'root file system', p.note].filter(Boolean).join(', ') }}</td><td class="num">{{ p.files }}</td><td class="num">{{ size(p.bytes) }}</td></tr></tbody></table></div></section>
      <section v-if="open.length" class="panel pad stack tight"><h2>Accounts anyone can use</h2>
        <table><thead><tr><th>User</th><th>Password</th><th>File</th></tr></thead><tbody><tr v-for="a in open" :key="a.path + a.user"><td class="mono">{{ a.user }}</td><td class="mono">{{ a.state === 'empty' ? '(empty)' : a.password }}</td><td class="path">{{ a.path }}</td></tr></tbody></table></section>
    </div>
  </div>
</template>

<style scoped>
.hero { display: grid; grid-template-columns: auto minmax(220px, 1fr) minmax(260px, auto); gap: 20px 44px; align-items: center; }
.score { font-size: 60px; line-height: 1; font-weight: 650; letter-spacing: -0.03em; } .score span { font-size: 16px; font-weight: 400; letter-spacing: 0; color: var(--ink-2); margin-left: 8px; }
.mid { display: grid; gap: 12px; } .mid .row { gap: 6px 18px; }
dl { display: grid; gap: 4px; } dl div { display: grid; grid-template-columns: 100px 1fr; } dt { color: var(--ink-2); }
.two { display: grid; gap: 20px; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); align-items: start; } .tight { gap: 12px; }
.list button { display: grid; grid-template-columns: 78px minmax(0, 1fr); gap: 10px; width: calc(100% + 20px); margin: 0 -10px; padding: 9px 10px; border: 0; background: none; text-align: left; cursor: pointer; border-radius: 7px; line-height: 1.4; } .list button:hover { background: var(--sunken); }
.list .path { display: block; }
.gate { display: grid; gap: 10px; } .gate li { display: grid; grid-template-columns: 16px 1fr; gap: 10px; line-height: 1.35; } .gate svg { margin-top: 2px; }
.reject { color: var(--bad-ink); } .accept { color: var(--good-ink); }
.bars { display: grid; gap: 11px; } .bars li { display: grid; gap: 4px; } .track { display: flex; align-items: center; gap: 8px; } .track i { height: 12px; min-width: 3px; background: var(--bar); border-radius: 0 4px 4px 0; } .track b { font-weight: 500; font-variant-numeric: tabular-nums; } .bars .track { padding-right: 34px; }
@media (max-width: 1000px) { .hero { grid-template-columns: auto 1fr; } .hero dl { grid-column: 1 / -1; } .two { grid-template-columns: minmax(0, 1fr); } }
@media (max-width: 560px) { .hero { grid-template-columns: 1fr; } }
</style>
