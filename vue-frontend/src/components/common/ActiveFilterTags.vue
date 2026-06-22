<template>
  <div class="filter-tags" v-if="entries.length">
    <span v-for="{ key, label, value } in entries" :key="key" class="filter-tag">
      {{ label }}: {{ value }}
      <button @click="records.removeFilter(key)">×</button>
    </span>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useRecordsStore } from '@/stores/records'

const records = useRecordsStore()

const entries = computed(() => {
  return Object.entries(records.filters)
    .filter(([, v]) => v && String(v).trim())
    .map(([key, value]) => ({
      key,
      value,
      label: records.filterColumns.find((c) => c.key === key)?.label || key,
    }))
})
</script>

<style scoped>
.filter-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
  min-height: 0;
}

.filter-tag {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: var(--primary-light);
  border: 1px solid rgba(37, 99, 235, 0.25);
  color: var(--primary);
  border-radius: 999px;
  padding: 4px 12px;
  font-size: 0.82rem;
}

.filter-tag button {
  background: none;
  border: none;
  color: var(--primary);
  cursor: pointer;
  font-size: 1.1rem;
  line-height: 1;
  padding: 0;
  opacity: 0.6;
}

.filter-tag button:hover { opacity: 1; }
</style>
