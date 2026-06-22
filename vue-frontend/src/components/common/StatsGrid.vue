<template>
  <div class="stats-grid" v-if="systems.current">
    <div
      v-for="(card, i) in cards"
      :key="i"
      class="stat-card"
      :class="{ highlight: card.highlight, 'reconcile-ok': card.reconcileOk, 'reconcile-fail': card.reconcileFail }"
      :title="card.title || ''"
      @click="handleCardClick(card)"
    >
      <div class="stat-label">{{ card.label }}</div>
      <div class="stat-value">{{ card.value }}</div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()

const cards = computed(() => {
  const stats = records.stats
  const recon = records.reconcile
  if (!stats) return []

  const result = []
  const closedCount = stats.closed_count ?? stats.by_status?.Closed ?? 0

  if (ui.mode === 'scanner' && recon) {
    if (recon.platform_count_a != null) {
      result.push({
        label: recon.reconcile_ok ? '对账 A=B ✓' : '对账 A≠B ✗',
        value: `新表 ${recon.platform_count_a} · 库表 ${recon.ledger_count_b}`,
        title: recon.reconcile_message,
        highlight: true,
        reconcileFail: recon.reconcile_ok === false,
        reconcileOk: recon.reconcile_ok === true,
      })
    } else {
      result.push({
        label: '对账（待导入）',
        value: `库表仍关注 ${recon.ledger_count_b}`,
        title: recon.reconcile_message,
        highlight: true,
      })
    }
  }

  result.push(
    { label: '仍需关注', value: (stats.active_total ?? 0).toLocaleString(), highlight: true, scope: 'active' },
    { label: '新增', value: (stats.new_count ?? 0).toLocaleString(), highlight: true, filterKey: '_status', filterVal: '新增的' },
    { label: '关闭', value: closedCount.toLocaleString(), scope: 'history' },
    { label: '总数', value: (stats.total ?? 0).toLocaleString(), highlight: true, scope: 'all' },
  )

  return result
})

function handleCardClick(card) {
  if (card.scope) records.setScope(card.scope)
  if (card.filterKey) {
    records.setFilter(card.filterKey, card.filterVal)
  }
}
</script>

<style scoped>
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 14px;
  margin-bottom: 20px;
}

.stat-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px 20px;
  box-shadow: var(--shadow);
  cursor: pointer;
  transition: border-color 0.15s, box-shadow 0.15s;
}

.stat-card:hover {
  border-color: var(--primary);
  box-shadow: var(--shadow-md);
}

.stat-card.highlight {
  border-color: rgba(37, 99, 235, 0.3);
  background: var(--primary-light);
}

.stat-card.highlight .stat-value {
  color: var(--primary);
}

.stat-card.reconcile-ok {
  border-color: rgba(22, 163, 74, 0.3);
  background: var(--success-light);
}

.stat-card.reconcile-ok .stat-value {
  color: var(--success);
}

.stat-card.reconcile-fail {
  border-color: rgba(220, 38, 38, 0.3);
  background: var(--danger-light);
}

.stat-card.reconcile-fail .stat-value {
  color: var(--danger);
}

.stat-label {
  color: var(--muted);
  font-size: 0.82rem;
  margin-bottom: 6px;
}

.stat-value {
  font-size: 1.5rem;
  font-weight: 700;
  color: var(--text);
}
</style>
