<template>
  <div class="pagination">
    <button class="btn sm" :disabled="records.page <= 0" @click="records.prevPage()">上一页</button>
    <span>第 {{ records.page + 1 }} / {{ records.totalPages }} 页，共 {{ records.total }} 条</span>
    <button class="btn sm" :disabled="records.page >= records.totalPages - 1" @click="records.nextPage()">下一页</button>
  </div>
</template>

<script setup>
import { useRecordsStore } from '@/stores/records'
const records = useRecordsStore()
</script>

<style scoped>
.pagination {
  display: flex;
  justify-content: center;
  align-items: center;
  gap: 12px;
  margin-top: 16px;
  color: var(--muted);
  font-size: 0.9rem;
}
</style>
