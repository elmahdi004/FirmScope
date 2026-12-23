<script setup>
import { computed, inject, onMounted, ref } from 'vue'
import { base, post, size } from '../api'

const { id, results, result, stages, go } = inject('scan')
const text = ref(''), net = ref(false), error = ref(''), limit = ref(60)
onMounted(() => result('binaries').catch((e) => { error.value = e.message }))
const COVER = [['nx', 'NX', 'Memory for data cannot be run as code'], ['canary', 'Stack canary', 'Detects stack overflows before a function returns'], ['pie', 'PIE', 'Program is loaded at a random address'], ['relro', 'RELRO', 'Protects the table of library addresses'], ['fortify', 'Fortify', 'Checked versions of copy functions']]
const rows = computed(() => (results.binaries?.binaries || []).filter((b) => (!net.value || b.network.length) && b.path.toLowerCase().includes(text.value.toLowerCase())))
const done = computed(() => new Set((results.ghidra?.targets || []).map((t) => t.path)))
const busy = computed(() => stages.ghidra?.status === 'running')
onMounted(() => result('ghidra').catch(() => {}))
const yes = (b, k) => (k === 'relro' ? b.protections.relro !== 'none' : b.protections[k])
async function decompile(p) { error.value = ''; try { await post(`/api/scans/${id()}/ghidra?${new URLSearchParams({ path: p })}`); go('code', { path: p }) } catch (e) { error.value = e.message } }
</script>

<template>
  <div class="stack">
    <p v-if="error" class="note bad" role="alert">{{ error }}</p>
    <section v-if="results.binaries" class="panel pad stack tight"><h2>Programs with each protection</h2>
      <ul class="cover"><li v-for="c in COVER" :key="c[0]"><div class="spread"><b>{{ c[1] }}</b><span>{{ results.binaries.coverage[c[0]] }}%</span></div><div class="meter"><i :style="{ width: results.binaries.coverage[c[0]] + '%' }" /></div><p class="small muted">{{ c[2] }}</p></li></ul></section>
    <div class="row"><input v-model="text" type="search" class="search" placeholder="Search by path" aria-label="Search programs" /><label class="check"><input v-model="net" type="checkbox" /><span>Only programs that handle network data</span></label></div>
    <section class="panel scroll"><table>
      <thead><tr><th class="num">Priority</th><th>Program</th><th v-for="c in COVER.slice(0, 4)" :key="c[0]">{{ c[1] }}</th><th>Unsafe functions</th><th /></tr></thead>
      <tbody><tr v-for="b in rows.slice(0, limit)" :key="b.path"><td class="num"><b>{{ b.score }}</b></td><td class="prog"><b>{{ base(b.path) }}</b> <span class="small muted">{{ b.kind === 'library' ? 'library, ' : '' }}{{ size(b.size) }}</span><div class="path">{{ b.path }}</div><div class="small muted">{{ b.why.join(', ') }}</div></td>
        <td v-for="c in COVER.slice(0, 4)" :key="c[0]"><span v-if="yes(b, c[0]) == null" class="muted">n/a</span><span v-else class="tag" :class="{ bad: !yes(b, c[0]) }">{{ yes(b, c[0]) ? 'Yes' : 'No' }}</span></td>
        <td class="small mono fns">{{ b.unsafe.join(', ') || '-' }}</td>
        <td class="num"><button v-if="done.has(b.path)" type="button" class="btn sm" @click="go('code', { path: b.path })">Show code</button><button v-else type="button" class="btn sm" :disabled="busy" @click="decompile(b.path)">Decompile</button></td></tr></tbody></table>
      <p v-if="results.binaries && !rows.length" class="empty">No program matches.</p></section>
    <div v-if="rows.length > limit"><button type="button" class="btn" @click="limit += 100">Show more ({{ rows.length - limit }} left)</button></div>
  </div>
</template>

<style scoped>
.tight { gap: 14px; } .cover { display: grid; gap: 18px 28px; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); } .cover li { display: grid; gap: 6px; align-content: start; } .cover b { font-weight: 600; }
.search { max-width: 340px; } .prog { min-width: 260px; } .fns { min-width: 180px; max-width: 300px; overflow-wrap: anywhere; }
</style>
