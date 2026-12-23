<script setup>
import { computed } from 'vue'
import { SEVERITIES } from '../api'

const props = defineProps({ counts: Object, thick: Boolean })
const parts = computed(() => SEVERITIES.filter((k) => props.counts?.[k]).map((k) => ({ k, n: props.counts[k] })))
const label = computed(() => parts.value.map((p) => `${p.n} ${p.k}`).join(', ') || 'No findings')
</script>

<template>
  <div class="bar" :class="{ thick }" role="img" :aria-label="label" :title="label">
    <i v-for="p in parts" :key="p.k" :style="{ flexGrow: p.n, background: `var(--${p.k})` }" />
    <i v-if="!parts.length" class="none" />
  </div>
</template>

<style scoped>
.bar { display: flex; gap: 2px; height: 8px; border-radius: 4px; overflow: hidden; min-width: 90px; }
.bar.thick { height: 12px; border-radius: 6px; }
i { min-width: 4px; }
.none { flex: 1; background: var(--line); }
</style>
