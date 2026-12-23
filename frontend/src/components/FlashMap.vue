<script setup>
// The firmware image as a strip: where each part sits, with the entropy of the raw bytes above it.
import { computed, ref } from 'vue'
import { hex, size } from '../api'

const props = defineProps({ entropy: Array, block: Number, total: Number, layout: Array, parts: Array })
const NAMES = { squashfs: 'SquashFS file system', jffs2: 'JFFS2 file system', uimage: 'Kernel (uImage)', lzma: 'LZMA data', xz: 'XZ data', gzip: 'Gzip data',
  cpio: 'CPIO archive', tar: 'TAR archive', zip: 'ZIP archive', dtb: 'Device tree', uboot: 'U-Boot bootloader', config: 'Saved settings', ubi: 'UBI volume', cramfs: 'CramFS file system', bzip2: 'Bzip2 data' }
const COLOR = { squashfs: 'var(--bar)', jffs2: 'var(--bar)', cramfs: 'var(--bar)', ubi: 'var(--bar)', cpio: 'var(--bar)', tar: 'var(--bar)', zip: 'var(--bar)',
  uimage: 'var(--series-2)', lzma: 'var(--series-2)', xz: 'var(--series-2)', gzip: 'var(--series-2)', bzip2: 'var(--series-2)' }
const color = (k) => COLOR[k] || 'var(--series-3)'
const W = 1000, H = 90
const hover = ref(null)
const segs = computed(() => (props.layout || []).map((l) => ({ ...l, name: NAMES[l.kind] || l.kind, x: (l.offset / props.total) * 100, w: Math.max(0.35, (l.size / props.total) * 100) })))
const line = computed(() => (props.entropy || []).map((v, i, a) => `${i ? 'L' : 'M'}${((i / Math.max(1, a.length - 1)) * W).toFixed(1)},${(H - (v / 8) * H).toFixed(1)}`).join(''))
const legend = computed(() => {
  const k = new Set(segs.value.map((s) => color(s.kind)))
  return [['var(--bar)', 'File system or archive'], ['var(--series-2)', 'Kernel or compressed data'], ['var(--series-3)', 'Boot loader, settings, hardware description']].filter((x) => k.has(x[0]))
})
function move(e) {
  const r = e.currentTarget.getBoundingClientRect()
  const p = Math.min(0.9999, Math.max(0, (e.clientX - r.left) / r.width))
  const off = Math.floor(p * props.total)
  const v = props.entropy?.[Math.min(props.entropy.length - 1, Math.floor(p * props.entropy.length))]
  hover.value = { p: p * 100, off, v, seg: segs.value.find((s) => off >= s.offset && off < s.offset + s.size) }
}
</script>

<template>
  <figure>
    <div class="plot" @pointermove="move" @pointerleave="hover = null">
      <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" role="img" aria-label="Entropy along the image, from 0 to 8 bits per byte">
        <line x1="0" :x2="W" y1="0.5" y2="0.5" class="grid" /><line x1="0" :x2="W" :y1="H / 2" :y2="H / 2" class="grid" />
        <path v-if="line" :d="`${line}L${W},${H}L0,${H}Z`" class="area" /><path v-if="line" :d="line" class="line" />
      </svg>
      <span class="y top">8</span><span class="y mid">4</span>
      <div class="strip"><i v-for="s in segs" :key="s.offset + s.kind" :style="{ left: s.x + '%', width: s.w + '%', background: color(s.kind) }" /></div>
      <template v-if="hover">
        <div class="cross" :style="{ left: hover.p + '%' }" />
        <div class="tip" :style="hover.p > 60 ? { right: 100 - hover.p + 1 + '%' } : { left: hover.p + 1 + '%' }">
          <b>{{ hover.seg?.name || 'Not identified or empty' }}</b><br /><span class="mono">{{ hex(hover.off) }}</span> · entropy {{ hover.v?.toFixed(2) }}
        </div>
      </template>
    </div>
    <div class="ends mono small muted"><span>0x0</span><span>{{ hex(total) }}</span></div>
    <figcaption class="small muted">
      <span v-for="l in legend" :key="l[1]" class="key"><i :style="{ background: l[0] }" />{{ l[1] }}</span>
      <span>The line shows entropy in bits per byte. Values near 8 mean compressed or encrypted data.</span>
    </figcaption>
    <details v-if="segs.length"><summary class="small">Show as a table</summary>
      <div class="scroll"><table><thead><tr><th>Part</th><th class="num">Start</th><th class="num">Size</th></tr></thead>
        <tbody><tr v-for="s in segs" :key="s.offset + s.kind"><td>{{ s.name }}</td><td class="num mono">{{ hex(s.offset) }}</td><td class="num">{{ size(s.size) }}</td></tr></tbody></table></div>
    </details>
  </figure>
</template>

<style scoped>
.plot { position: relative; padding-left: 18px; }
.plot svg { display: block; width: 100%; height: 90px; }
.grid { stroke: var(--line); vector-effect: non-scaling-stroke; }
.area { fill: var(--ink-2); opacity: 0.1; }
.line { fill: none; stroke: var(--ink-2); stroke-width: 1.5; vector-effect: non-scaling-stroke; }
.y { position: absolute; left: 0; font-size: 11px; color: var(--ink-2); line-height: 1; }
.top { top: 0; } .mid { top: 40px; }
.strip { position: relative; height: 24px; margin-top: 6px; background: var(--sunken); border-radius: 4px; overflow: hidden; }
.strip i { position: absolute; top: 0; bottom: 0; border-right: 2px solid var(--surface); }
.cross { position: absolute; top: 0; bottom: 0; width: 1px; background: var(--ink); pointer-events: none; }
.tip { position: absolute; top: 4px; background: var(--raised); border: 1px solid var(--line-2); border-radius: 7px; padding: 6px 10px; font-size: 13px; box-shadow: var(--shadow); pointer-events: none; white-space: nowrap; z-index: 2; }
.ends { display: flex; justify-content: space-between; padding: 4px 0 8px 18px; }
figcaption { display: flex; flex-wrap: wrap; gap: 4px 18px; }
.key { display: inline-flex; align-items: center; gap: 6px; }
.key i { width: 10px; height: 10px; border-radius: 2px; }
details { margin-top: 10px; } summary { cursor: pointer; color: var(--accent); }
</style>
