<template>
  <div class="scope-tabs">
    <button
      v-for="s in scopes"
      :key="s.key"
      class="scope-tab"
      :class="{ active: records.scope === s.key }"
      @click="records.setScope(s.key)"
    >
      {{ s.label }}
    </button>
  </div>
</template>

<script setup>
import { useRecordsStore } from '@/stores/records'

const records = useRecordsStore()

const scopes = [
  { key: 'active', label: '仍关注' },
  { key: 'history', label: '历史留存' },
  { key: 'all', label: '全部' },
]
</script>

<style scoped>
.scope-tabs {
  display: flex;
  gap: 8px;
  margin-bottom: 16px;
}

.scope-tab {
  background: var(--surface2);
  border: 1px solid var(--border);
  color: var(--muted);
  border-radius: 8px;
  padding: 8px 18px;
  cursor: pointer;
  font-size: 0.88rem;
  font-family: inherit;
  transition: all 0.15s;
}

.scope-tab.active {
  background: var(--primary-light);
  border-color: var(--primary);
  color: var(--primary);
}
</style>
