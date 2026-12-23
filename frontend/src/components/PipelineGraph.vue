<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { meta, seconds } from '../api'

const props = defineProps({ stages: Object, now: Number, selected: String })
const emit = defineEmits(['select'])
const box = ref(null), paths = ref([]), nodes = {}
const LABEL = { pending: 'Waiting', running: 'Running', done: 'Done', failed: 'Failed', skipped: 'Turned off', cancelled: 'Stopped' }

const columns = computed(() => {
  const depth = {}
  const d = (s) => depth[s.key] ??= s.needs.length ? 1 + Math.max(...s.needs.map((n) => d(meta.stages.find((x) => x.key === n)))) : 0
  const out = []
  for (const s of meta.stages) (out[d(s)] ??= []).push(s)
  return out
})
const state = (k) => props.stages[k] || { status: 'pending', progress: 0 }
const time = (k) => { const s = state(k); return s.started ? seconds(Math.max(0, (s.finished || props.now) - s.started)) : '' }

function draw() {
  if (!box.value) return
  const o = box.value.getBoundingClientRect()
  const at = (k) => { const r = nodes[k]?.getBoundingClientRect(); return r && { l: r.left - o.left, r: r.right - o.left, y: r.top - o.top + r.height / 2 } }
  const out = []
  for (const s of meta.stages) {
    // The report needs everything. Draw only links from steps that nothing else follows, so the picture stays readable.
    const from = s.key === 'report' ? s.needs.filter((n) => !meta.stages.some((x) => x.key !== 'report' && x.needs.includes(n))) : s.needs
    for (const n of from) {
      const a = at(n), b = at(s.key)
      if (a && b && b.l > a.r) { const m = b.l - Math.min(18, (b.l - a.r) / 2); out.push({ d: `M${a.r},${a.y}H${m}V${b.y}H${b.l}`, from: n, to: s.key }) }
    }
  }
  paths.value = out
}
let ro
onMounted(() => { ro = new ResizeObserver(draw); ro.observe(box.value); nextTick(draw) })
onBeforeUnmount(() => ro?.disconnect())
watch(() => meta.stages.length, () => nextTick(draw))
</script>

<template>
  <div class="scroll">
    <div ref="box" class="graph">
      <svg class="links" aria-hidden="true"><path v-for="p in paths" :key="p.from + p.to" :d="p.d" :class="{ on: state(p.from).status === 'done' }" /></svg>
      <ol v-for="(col, i) in columns" :key="i" class="col">
        <li v-for="s in col" :key="s.key" :ref="(el) => { nodes[s.key] = el }">
          <button type="button" class="node" :class="[state(s.key).status, { sel: selected === s.key }]" :aria-pressed="selected === s.key" @click="emit('select', s.key)">
            <span class="head">
              <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                <template v-if="state(s.key).status === 'done'"><circle cx="8" cy="8" r="8" fill="var(--good)" /><path d="M4.5 8.2l2.4 2.4 4.6-5" fill="none" stroke="#fff" stroke-width="1.8" /></template>
                <template v-else-if="state(s.key).status === 'failed'"><circle cx="8" cy="8" r="8" fill="var(--critical)" /><path d="M5 5l6 6M11 5l-6 6" stroke="#fff" stroke-width="1.8" /></template>
                <g v-else-if="state(s.key).status === 'running'" class="spin"><circle cx="8" cy="8" r="6.5" fill="none" stroke="var(--bar-soft)" stroke-width="3" /><path d="M8 1.5A6.5 6.5 0 0 1 14.5 8" fill="none" stroke="var(--bar)" stroke-width="3" /></g>
                <circle v-else cx="8" cy="8" r="6.5" fill="none" stroke="var(--line-2)" stroke-width="2" :stroke-dasharray="state(s.key).status === 'pending' ? '' : '2 2'" />
              </svg>
              <b>{{ s.title }}</b>
            </span>
            <span class="msg"><span v-if="time(s.key)" class="t">{{ time(s.key) }}</span> {{ state(s.key).status === 'running' || state(s.key).status === 'done' || state(s.key).status === 'failed' ? state(s.key).message || LABEL[state(s.key).status] : LABEL[state(s.key).status] }}</span>
            <span v-if="state(s.key).status === 'running'" class="meter"><i :style="{ width: Math.max(4, (state(s.key).progress || 0) * 100) + '%' }" /></span>
          </button>
        </li>
        <li v-if="col.length === 1 && col[0].key === 'ghidra'" class="gap" aria-hidden="true" />
      </ol>
    </div>
  </div>
</template>

<style scoped>
.graph { position: relative; display: grid; grid-template-columns: repeat(7, minmax(148px, 1fr)); gap: 30px; min-width: 1210px; padding: 2px; }
.links { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }
.links path { fill: none; stroke: var(--line-2); stroke-width: 1.5; } .links path.on { stroke: var(--good); }
.col { display: flex; flex-direction: column; justify-content: center; gap: 10px; min-width: 0; }
.node { position: relative; display: grid; gap: 4px; width: 100%; text-align: left; padding: 9px 11px; border: 1px solid var(--line); border-radius: 8px; background: var(--raised); cursor: pointer; }
.node:hover { border-color: var(--line-2); } .node.sel { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
.node.pending, .node.skipped, .node.cancelled { background: var(--surface); color: var(--ink-2); }
.head { display: flex; align-items: center; gap: 7px; min-width: 0; } .head svg { flex: none; }
.head b { font-weight: 600; font-size: 14px; overflow: hidden; text-overflow: ellipsis; }
.t { color: var(--ink); font-variant-numeric: tabular-nums; white-space: nowrap; margin-right: 3px; }
.gap { height: 78px; }
.msg { font-size: 12.5px; line-height: 1.35; color: var(--ink-2); display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; }
.spin { transform-origin: 8px 8px; animation: spin 0.9s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 760px) { .graph { display: block; min-width: 0; } .links, .gap { display: none; } .col { margin-bottom: 10px; } }
</style>
