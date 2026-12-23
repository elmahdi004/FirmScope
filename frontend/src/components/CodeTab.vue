<script setup>
import { computed, inject, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { base } from '../api'

const { results, result, stages, go } = inject('scan')
const route = useRoute(), router = useRouter(), box = ref(null), all = ref(false)
onMounted(() => result('ghidra'))
const targets = computed(() => results.ghidra?.targets || [])
const target = computed(() => targets.value.find((t) => t.path === route.query.path) || targets.value[0])
const list = computed(() => (target.value?.results || []).filter((f) => all.value || f.risky))
const fn = computed(() => target.value?.results.find((f) => f.name === route.query.fn) || list.value[0])
const lines = computed(() => {
  if (!fn.value) return []
  const names = [...new Set(fn.value.calls.map((c) => c.callee))]
  const rx = names.length && new RegExp(`\\b(?:PTR_)?_*(${names.join('|')})(?:_[0-9a-f]{6,})?\\b`)
  return fn.value.code.replace(/\s+$/, '').split('\n').map((t) => ({ t, hit: rx && rx.test(t) }))
})
const running = computed(() => stages.ghidra?.status === 'running')
const pick = (q) => router.replace({ query: { ...route.query, ...q } })
watch(fn, () => nextTick(() => { box.value?.scrollTo(0, 0) }))
const arg = (a) => (a.kind === 'string' ? `"${a.value}"` : a.kind === 'number' ? a.value : a.kind)
</script>

<template>
  <div class="stack">
    <p v-if="running" class="note">Ghidra is working: {{ stages.ghidra.message || 'starting' }}. The result appears here when it is ready.</p>
    <p v-if="!running && results.ghidra && !targets.length" class="panel empty">No program was decompiled yet. Open the Programs tab and choose Decompile.</p>
    <template v-if="target">
      <div class="spread"><div class="row"><select :value="target.path" aria-label="Program" @change="pick({ path: $event.target.value, fn: undefined })"><option v-for="t in targets" :key="t.path" :value="t.path">{{ base(t.path) }}</option></select><span class="muted">{{ target.functions }} functions, {{ target.risky }} dangerous {{ target.risky === 1 ? 'call' : 'calls' }} with variable data</span></div>
        <button type="button" class="btn sm" @click="go('programs')">Decompile another program</button></div>
      <p class="muted wide">These calls receive data that is not a fixed text. That is a lead, not proof: follow the value back to its source to see whether an attacker can control it.</p>
      <div class="layout">
        <section class="panel fns"><label class="check pad2"><input v-model="all" type="checkbox" /><span>Show functions without risky calls</span></label>
          <button v-for="f in list" :key="f.entry" type="button" :class="{ on: fn?.entry === f.entry }" @click="pick({ fn: f.name, path: target.path })"><span class="mono">{{ f.name }}</span><span class="small muted">{{ f.risky }} to check{{ f.sources.length ? `, reads ${f.sources.join(', ')}` : '' }}</span></button></section>
        <section v-if="fn" class="panel pad stack code-side">
          <div><h2 class="mono">{{ fn.name }}</h2><p class="small muted">Address {{ fn.entry }}, {{ fn.size }} bytes{{ fn.calledBy.length ? `, called by ${fn.calledBy.join(', ')}` : '' }}</p></div>
          <ul class="calls"><li v-for="c in fn.calls.filter((x) => x.risky)" :key="c.at"><code>{{ c.callee }}({{ c.args.map(arg).join(', ') }})</code><span class="small">{{ c.reason }}, at {{ c.at }}</span></li></ul>
          <ol ref="box" class="src" tabindex="0" aria-label="Decompiled code"><li v-for="(l, i) in lines" :key="i" :class="{ hit: l.hit }"><span class="ln">{{ i + 1 }}</span><span>{{ l.t || ' ' }}</span></li></ol>
        </section>
      </div>
    </template>
  </div>
</template>

<style scoped>
select { width: auto; max-width: 300px; } .wide { max-width: 82ch; }
.layout { display: grid; grid-template-columns: 290px minmax(0, 1fr); gap: 20px; align-items: start; }
.fns { max-height: 76vh; overflow: auto; } .pad2 { padding: 12px 14px; border-bottom: 1px solid var(--line); }
.fns button { display: grid; width: 100%; text-align: left; padding: 9px 14px; border: 0; border-bottom: 1px solid var(--line); background: none; cursor: pointer; overflow-wrap: anywhere; } .fns button:hover { background: var(--sunken); } .fns button.on { background: var(--accent-soft); }
.code-side { gap: 14px; } .calls { display: grid; gap: 8px; max-height: 210px; overflow: auto; } .calls li { display: grid; gap: 1px; } .calls code { overflow-wrap: anywhere; }
.src { max-height: 62vh; overflow: auto; background: var(--sunken); border-radius: 8px; padding: 10px 0; font: 12.5px/1.55 var(--mono); } .src li { display: grid; grid-template-columns: 52px minmax(0, 1fr); white-space: pre-wrap; overflow-wrap: anywhere; } .src .ln { color: var(--ink-2); text-align: right; padding-right: 14px; user-select: none; } .src .hit { background: var(--warn-soft); }
@media (max-width: 860px) { .layout { grid-template-columns: minmax(0, 1fr); } .fns { max-height: 260px; } }
</style>
