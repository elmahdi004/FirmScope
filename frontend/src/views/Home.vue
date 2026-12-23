<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import SevBar from '../components/SevBar.vue'
import { STATUS, VERDICT, date, del, get, meta, post, size, upload } from '../api'

const router = useRouter()
const scans = ref(null), samples = ref([]), error = ref(''), over = ref(false), picked = ref(null), busy = ref(null), chosen = ref([]), input = ref(null)
const form = reactive({ name: '', vendor: '', model: '', version: '', cves: true, ghidra: true, john: true })
let timer, job

async function load() {
  try { scans.value = await get('/api/scans') } catch (e) { error.value = e.message }
  clearTimeout(timer)
  timer = setTimeout(load, scans.value?.some((s) => ['queued', 'running'].includes(s.status)) ? 2000 : 15000)
}
onMounted(() => { load(); get('/api/samples').then((s) => { samples.value = s }).catch(() => {}) })
onBeforeUnmount(() => clearTimeout(timer))

const HINTS = [[/wnap320/i, 'Netgear', 'WNAP320'], [/wr840n/i, 'TP-Link', 'TL-WR840N'], [/camera|ipc/i, '', '']]
function choose(f) {
  if (!f) return
  error.value = ''
  if (f.size > meta.max_upload && meta.max_upload) { error.value = `This file is larger than ${size(meta.max_upload)}.`; return }
  picked.value = f
  const text = f.path || f.name
  const h = HINTS.find((x) => x[0].test(text))
  const v = text.match(/[_\s-]v?(\d+\.\d+(?:\.\d+)*)/i)
  Object.assign(form, { name: (h?.[2] ? `${h[1]} ${h[2]}` : f.name.replace(/\.\w{2,4}$/, '').replace(/_/g, ' ')), vendor: h?.[1] || '', model: h?.[2] || '', version: v ? v[1] : '' })
}
function drop(e) { over.value = false; choose(e.dataTransfer.files[0]) }

async function start() {
  const p = Object.fromEntries(Object.entries(form).map(([k, v]) => [k, typeof v === 'boolean' ? (v ? '1' : '0') : v.trim()]))
  error.value = ''
  busy.value = 0
  try {
    let r
    if (picked.value.path) r = await post(`/api/samples/scan?${new URLSearchParams({ path: picked.value.path, ...p })}`)
    else { job = upload(picked.value, p, (x) => { busy.value = x }); r = await job.done }
    router.push(`/scan/${r.id}`)
  } catch (e) { error.value = e.message; busy.value = null }
}
function reset() { job?.abort(); picked.value = null; busy.value = null; if (input.value) input.value.value = '' }
async function remove(s) {
  if (!confirm(`Delete the scan "${s.name}" and its report?`)) return
  try { await del(`/api/scans/${s.id}`); chosen.value = chosen.value.filter((x) => x !== s.id); load() } catch (e) { error.value = e.message }
}
const missing = computed(() => Object.entries(meta.tools).filter((t) => !t[1]).map((t) => t[0]))
</script>

<template>
  <div class="stack">
    <p v-if="error" class="note bad" role="alert">{{ error }}</p>
    <section class="panel intake" :class="{ over }" @dragover.prevent="over = true" @dragleave.self="over = false" @drop.prevent="drop">
      <div v-if="!picked" class="ask">
        <div class="stack left">
          <div><h1>Scan a firmware image</h1><p class="muted">Drop a file here, or choose one. Nothing in the image is ever run.</p></div>
          <div class="row">
            <button type="button" class="btn primary" @click="input.click()">Choose a file</button>
            <input ref="input" type="file" class="sr" tabindex="-1" aria-label="Firmware file" @change="choose($event.target.files[0])" />
            <span class="small muted">BIN, IMG, ZIP, TAR, TRX and others, up to {{ size(meta.max_upload) }}</span>
          </div>
        </div>
        <div v-if="samples.length" class="samples">
          <h2>Firmware on this machine</h2>
          <ul><li v-for="s in samples" :key="s.path"><button type="button" @click="choose(s)"><span class="name">{{ s.path }}</span><span class="small muted">{{ size(s.size) }}</span></button></li></ul>
        </div>
      </div>
      <form v-else class="stack" @submit.prevent="start">
        <div class="spread"><div><h1>{{ picked.name }}</h1><p class="muted">{{ size(picked.size) }}</p></div>
          <button type="button" class="btn quiet" @click="reset">{{ busy != null ? 'Cancel' : 'Choose another' }}</button></div>
        <div class="fields">
          <label class="field"><span>Name in the list</span><input v-model="form.name" type="text" maxlength="80" /></label>
          <label class="field"><span>Vendor</span><input v-model="form.vendor" type="text" maxlength="80" placeholder="Netgear" /></label>
          <label class="field"><span>Model, used to find advisories</span><input v-model="form.model" type="text" maxlength="80" placeholder="WNAP320" /></label>
          <label class="field"><span>Firmware version</span><input v-model="form.version" type="text" maxlength="40" placeholder="2.1.1" /></label>
        </div>
        <div class="opts">
          <label class="check"><input v-model="form.cves" type="checkbox" /><span>Look up known vulnerabilities<br /><span class="small muted">Sends only product names and the model to public databases.</span></span></label>
          <label class="check"><input v-model="form.ghidra" type="checkbox" /><span>Decompile the riskiest program<br /><span class="small muted">Uses Ghidra and takes about a minute more.</span></span></label>
          <label class="check"><input v-model="form.john" type="checkbox" /><span>Try a large password list<br /><span class="small muted">Up to 25 seconds, when a hash resists the short list.</span></span></label>
        </div>
        <div v-if="busy != null && !picked.path" class="meter" role="progressbar" :aria-valuenow="Math.round(busy * 100)" aria-label="Upload"><i :style="{ width: busy * 100 + '%' }" /></div>
        <div><button class="btn primary" :disabled="busy != null">{{ busy != null ? 'Uploading' : 'Start scan' }}</button></div>
      </form>
    </section>
    <p v-if="missing.length" class="note warn">Not installed on this machine: {{ missing.join(', ') }}. The steps that need them are skipped.</p>

    <section class="panel">
      <div class="spread pad head"><h2>Scans</h2>
        <RouterLink v-if="chosen.length > 1" class="btn primary sm" :to="`/compare?ids=${chosen.join(',')}`">Compare {{ chosen.length }} scans</RouterLink>
        <span v-else-if="scans?.filter((s) => s.status === 'done').length > 1" class="small muted">Tick two or more scans to compare them</span></div>
      <p v-if="!scans" class="empty">Loading scans</p>
      <p v-else-if="!scans.length" class="empty">No scans yet. Choose a firmware file above to start the first one.</p>
      <div v-else class="scroll"><table>
        <thead><tr><th><span class="sr">Compare</span></th><th>Firmware</th><th>Status</th><th class="num">Risk</th><th>Findings</th><th>Verdict</th><th>Date</th><th><span class="sr">Actions</span></th></tr></thead>
        <tbody><tr v-for="s in scans" :key="s.id">
          <td><input v-if="s.status === 'done'" v-model="chosen" type="checkbox" :value="s.id" :aria-label="`Compare ${s.name}`" :disabled="chosen.length >= 6 && !chosen.includes(s.id)" /></td>
          <td class="fw"><RouterLink :to="`/scan/${s.id}`">{{ s.name }}</RouterLink><div class="small muted">{{ [s.vendor, s.model, s.version].filter(Boolean).join(' ') || s.filename }} · {{ size(s.size) }}</div></td>
          <td>{{ STATUS[s.status] }}</td>
          <td class="num"><template v-if="s.status === 'done'"><b>{{ s.summary.score }}</b> <span class="muted">{{ s.summary.grade }}</span></template></td>
          <td class="sevcol"><SevBar v-if="s.status === 'done'" :counts="s.summary.severity" /></td>
          <td>{{ s.status === 'done' ? VERDICT[s.summary.gate.verdict] : '' }}</td>
          <td class="small muted nowrap">{{ date(s.created) }}</td>
          <td class="num"><button v-if="!['queued', 'running'].includes(s.status)" type="button" class="btn quiet sm" @click="remove(s)">Delete</button></td>
        </tr></tbody></table></div>
    </section>
  </div>
</template>

<style scoped>
.intake { padding: 28px; }
.intake.over { border-color: var(--accent); background: var(--accent-soft); }
.ask { display: grid; grid-template-columns: minmax(280px, 1fr) minmax(300px, 1fr); gap: 36px; align-items: center; }
.left { gap: 22px; }
.samples { border-left: 1px solid var(--line); padding-left: 32px; }
.samples h2 { margin-bottom: 8px; }
.samples button { display: flex; justify-content: space-between; gap: 16px; width: 100%; text-align: left; padding: 8px 10px; margin: 0 -10px; border: 0; border-radius: 7px; background: none; cursor: pointer; }
.samples button:hover { background: var(--sunken); }
.name { overflow-wrap: anywhere; } .samples .small { white-space: nowrap; }
.fields { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); }
.opts { display: grid; gap: 14px 28px; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); }
.head { padding-bottom: 8px; }
.fw { min-width: 220px; } .sevcol { min-width: 150px; padding-top: 18px; } .nowrap { white-space: nowrap; }
td input { width: 17px; height: 17px; accent-color: var(--accent); }
@media (max-width: 820px) { .ask { grid-template-columns: 1fr; } .samples { border-left: 0; padding-left: 0; } .intake { padding: 18px; } }
</style>
