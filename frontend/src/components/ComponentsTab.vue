<script setup>
import { computed, inject, onMounted, ref } from 'vue'
import Sev from './Sev.vue'

const { results, result, stages } = inject('scan')
const open = ref(''), error = ref('')
onMounted(async () => { try { await result('components'); await result('cves') } catch (e) { error.value = e.message } })
const looked = computed(() => stages.cves?.status === 'done')
const rows = computed(() => [...((results.cves?.components?.length ? results.cves.components : results.components?.components) || [])].sort((a, b) => (b.count || 0) - (a.count || 0)))
const worst = (c) => Math.max(0, ...(c.cves || []).map((v) => v.cvss || 0))
const pct = (x) => x == null ? '-' : `${(x * 100).toFixed(x < 0.1 ? 1 : 0)}%`
const band = (s) => (s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : 'low')
</script>

<template>
  <div class="stack">
    <p v-if="error" class="note bad">{{ error }}</p>
    <p class="muted wide">Software recognised by version strings and file names. Vulnerabilities are matched by version number, so check whether the vendor fixed them without changing the version. EPSS is the estimated chance of attacks in the next 30 days.</p>
    <p v-if="results.cves?.unavailable?.length" class="note warn">No data from: {{ results.cves.unavailable.join(', ') }}.</p>
    <section class="panel scroll"><table>
      <thead><tr><th>Component</th><th>Version</th><th>Status</th><th class="num">Known CVEs</th><th class="num">Highest CVSS</th><th>Found in</th><th /></tr></thead>
      <tbody><template v-for="c in rows" :key="c.name + c.version">
        <tr><td><b>{{ c.name }}</b></td><td class="mono">{{ c.version }}</td><td><span class="tag" :class="{ bad: c.eol }">{{ c.eol ? 'Outdated' : 'Current' }}</span></td><td class="num">{{ looked ? c.count ?? 0 : '-' }}</td><td class="num">{{ worst(c) || '-' }}</td><td class="path">{{ c.paths[0] }}<template v-if="c.paths.length > 1"> and {{ c.paths.length - 1 }} more</template></td>
          <td class="num"><button v-if="c.cves?.length" type="button" class="btn sm" :aria-expanded="open === c.name + c.version" @click="open = open === c.name + c.version ? '' : c.name + c.version">{{ open === c.name + c.version ? 'Hide' : 'Show' }}</button></td></tr>
        <tr v-if="open === c.name + c.version"><td colspan="7" class="inner"><table><thead><tr><th>CVE</th><th>Severity</th><th class="num">CVSS</th><th class="num">EPSS</th><th>Description</th></tr></thead>
          <tbody><tr v-for="v in c.cves.slice(0, 40)" :key="v.id"><td class="nowrap"><a :href="`https://nvd.nist.gov/vuln/detail/${v.id}`" target="_blank" rel="noopener noreferrer">{{ v.id }}</a><div v-if="v.kev" class="tag bad">Exploited in the wild</div></td><td><Sev :level="band(v.cvss || 0)" /></td><td class="num">{{ v.cvss ?? '-' }}</td><td class="num">{{ pct(v.epss) }}</td><td class="small">{{ v.text }}</td></tr></tbody></table>
          <p v-if="c.count > 40" class="small muted">The 40 most urgent of {{ c.count }}. The SBOM export has the rest.</p></td></tr>
      </template></tbody></table><p v-if="!rows.length" class="empty">{{ results.components ? 'No known components were recognised.' : 'Loading components' }}</p></section>
    <section v-if="results.cves?.device?.length" class="panel"><div class="pad"><h2>Published vulnerabilities for this device</h2><p class="muted">Found by model name. "This version" means the advisory lists the scanned firmware version.</p></div>
      <div class="scroll"><table><thead><tr><th>CVE</th><th>Severity</th><th class="num">CVSS</th><th>Applies to</th><th>Description</th></tr></thead><tbody><tr v-for="v in results.cves.device" :key="v.id"><td class="nowrap"><a :href="`https://nvd.nist.gov/vuln/detail/${v.id}`" target="_blank" rel="noopener noreferrer">{{ v.id }}</a><div v-if="v.kev" class="tag bad">Exploited in the wild</div></td><td><Sev :level="band(v.cvss || 0)" /></td><td class="num">{{ v.cvss ?? '-' }}</td><td class="nowrap">{{ v.exact ? 'This version' : 'Check by hand' }}</td><td class="small">{{ v.text }}</td></tr></tbody></table></div></section>
  </div>
</template>

<style scoped>
.wide { max-width: 82ch; } .inner { background: var(--page); padding: 6px 14px 14px; } .nowrap { white-space: nowrap; }
</style>
