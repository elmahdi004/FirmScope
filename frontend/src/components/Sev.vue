<script setup>
defineProps({ level: String, count: Number })
const NAMES = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
</script>

<template>
  <span class="sev">
    <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true" :style="{ color: `var(--${level})` }">
      <path v-if="level === 'critical'" d="M3.6 0h4.8L12 3.6v4.8L8.4 12H3.6L0 8.4V3.6z" fill="currentColor" />
      <path v-else-if="level === 'high'" d="M6 .5 12 11.5H0z" fill="currentColor" />
      <path v-else-if="level === 'medium'" d="M6 0l6 6-6 6-6-6z" fill="currentColor" />
      <circle v-else-if="level === 'low'" cx="6" cy="6" r="5" fill="currentColor" />
      <circle v-else cx="6" cy="6" r="4" fill="none" stroke="currentColor" stroke-width="2" />
    </svg>
    <b v-if="count != null">{{ count }}</b>{{ NAMES[level] }}
  </span>
</template>

<style scoped>
.sev { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
b { font-weight: 650; font-variant-numeric: tabular-nums; }
</style>
