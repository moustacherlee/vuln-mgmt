<template>
  <div class="stats-grid" v-if="systems.current">
    <!-- ═══════ 对账卡片（扫描模式） ═══════ -->
    <div
      v-if="reconcileCard"
      class="reconcile-card"
      :class="{ 'reconcile-ok': reconcileCard.ok, 'reconcile-fail': reconcileCard.fail }"
      :title="reconcileCard.title"
    >
      <div class="reconcile-row">
        <div class="reconcile-side">
          <span class="reconcile-label">文件</span>
          <span class="reconcile-num">{{ reconcileCard.file }}</span>
        </div>
        <div class="reconcile-op">{{ reconcileCard.op }}</div>
        <div class="reconcile-side">
          <span class="reconcile-label">库</span>
          <span class="reconcile-num">{{ reconcileCard.ledger }}</span>
        </div>
      </div>
    </div>

    <!-- ═══════ 普通卡片 ═══════ -->
    <div
      v-for="(card, i) in regularCards"
      :key="i"
      class="stat-card"
      :class="{ highlight: card.highlight, 'style-new': card.style === 'new', 'style-closed': card.style === 'closed', 'style-active': card.style === 'active' }"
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
  if (!stats) return { reconcile: null, regular: [] }

  if (ui.mode === 'scanner' && recon) {
    return buildScannerCards(recon)
  }

  return { reconcile: null, regular: buildSystemCards(stats) }
})

const reconcileCard = computed(() => cards.value.reconcile)
const regularCards = computed(() => cards.value.regular)

function buildScannerCards(recon) {
  const regular = []

  // 本次新增
  if (recon.batch_new_added != null) {
    regular.push({
      label: '本次新增',
      value: recon.batch_new_added.toLocaleString(),
      highlight: true,
      style: 'new',
    })
  }

  // 本次关闭
  if (recon.batch_closed != null) {
    regular.push({
      label: '本次关闭',
      value: recon.batch_closed.toLocaleString(),
      style: 'closed',
    })
  }

  // 库内仍关注
  regular.push({
    label: '库内仍关注',
    value: (recon.ledger_count_b ?? 0).toLocaleString(),
    scope: 'active',
    highlight: true,
    style: 'active',
  })

  // 对账卡片
  const reconcile = buildReconcileCard(recon)

  return { reconcile, regular }
}

function buildReconcileCard(recon) {
  if (recon.platform_count_a != null) {
    return {
      file: recon.platform_count_a.toLocaleString(),
      ledger: recon.ledger_count_b.toLocaleString(),
      op: '=',
      ok: recon.reconcile_ok === true,
      fail: recon.reconcile_ok === false,
      title: recon.reconcile_message,
    }
  }

  // 没有导入记录
  return {
    file: '—',
    ledger: (recon.ledger_count_b ?? 0).toLocaleString(),
    op: '⟳',
    ok: false,
    fail: false,
    title: recon.reconcile_message,
  }
}

function buildSystemCards(stats) {
  const closedCount = stats.closed_count ?? stats.by_status?.Closed ?? 0

  return [
    { label: '仍需关注', value: (stats.active_total ?? 0).toLocaleString(), highlight: true, scope: 'active' },
    { label: '新增', value: (stats.new_count ?? 0).toLocaleString(), highlight: true, filterKey: '_status', filterVal: '新增的' },
    { label: '关闭', value: closedCount.toLocaleString(), scope: 'history' },
    { label: '总数', value: (stats.total ?? 0).toLocaleString(), scope: 'all' },
  ]
}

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

/* ── 对账卡片 ── */
.reconcile-card {
  border-radius: var(--radius);
  padding: 18px 20px;
  cursor: default;
  transition: box-shadow 0.15s;
}

.reconcile-card.reconcile-ok {
  background: linear-gradient(135deg, #f0fdf4, #dcfce7);
  border: 1px solid #86efac;
}

.reconcile-card.reconcile-fail {
  background: linear-gradient(135deg, #fef2f2, #fee2e2);
  border: 1px solid #fca5a5;
}

.reconcile-row {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 14px;
}

.reconcile-side {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
}

.reconcile-label {
  font-size: 0.75rem;
  font-weight: 500;
  color: var(--muted);
}

.reconcile-card.reconcile-ok .reconcile-num {
  font-size: 1.5rem;
  font-weight: 700;
  color: #15803d;
  font-variant-numeric: tabular-nums;
}

.reconcile-card.reconcile-fail .reconcile-num {
  font-size: 1.5rem;
  font-weight: 700;
  color: #b91c1c;
  font-variant-numeric: tabular-nums;
}

.reconcile-op {
  font-size: 1.3rem;
  font-weight: 700;
  color: var(--muted);
  line-height: 1;
}

.reconcile-card.reconcile-ok .reconcile-op { color: #15803d; }
.reconcile-card.reconcile-fail .reconcile-op { color: #b91c1c; }

/* ── 普通统计卡片 ── */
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

.stat-card.style-new {
  border-color: rgba(6, 182, 212, 0.3);
  background: var(--info-light);
}

.stat-card.style-new .stat-value {
  color: #0891b2;
}

.stat-card.style-closed {
  border-color: rgba(100, 116, 139, 0.3);
  background: var(--surface2);
}

.stat-card.style-closed .stat-value {
  color: var(--muted);
}

.stat-card.style-active {
  border-color: rgba(37, 99, 235, 0.3);
  background: var(--primary-light);
}

.stat-card.style-active .stat-value {
  color: var(--primary);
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
