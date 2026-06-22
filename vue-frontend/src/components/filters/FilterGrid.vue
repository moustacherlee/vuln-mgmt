<template>
  <div class="filter-grid">
    <ComboboxFilter
      v-for="col in records.filterColumns"
      :key="col.key"
      :column-key="col.key"
      :label="col.label"
      :model-value="records.filters[col.key] || ''"
    />
  </div>
</template>

<script setup>
import { useRecordsStore } from '@/stores/records'
import ComboboxFilter from './ComboboxFilter.vue'

const records = useRecordsStore()
</script>

<style scoped>
.filter-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
  gap: 10px;
  max-height: 420px;
  overflow-y: auto;
}
</style>
