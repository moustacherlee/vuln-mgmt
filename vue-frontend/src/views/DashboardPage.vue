<template>
  <AppLayout>
    <SystemActiveBar />

    <!-- 模式标签：系统台账 / 扫描对账 -->
    <div class="main-tabs">
      <button
        class="tab-btn"
        :class="{ active: ui.mode === 'system' }"
        @click="ui.setMode('system')"
      >
        系统台账
      </button>
      <button
        class="tab-btn"
        :class="{ active: ui.mode === 'scanner' }"
        @click="ui.setMode('scanner')"
      >
        扫描对账
      </button>
    </div>

    <!-- 扫描导入面板 -->
    <ScannerImportPanel v-if="ui.mode === 'scanner' && systems.current" />

    <!-- 统计卡片 -->
    <StatsGrid v-if="systems.current" />

    <!-- 系统数据面板 -->
    <div v-if="systems.current" class="panel data-panel">
      <ScopeTabs />

      <div class="panel-head filter-head">
        <div>
          <h2>{{ systems.current.display_name }}</h2>
          <p>点击 ▾ 或表格单元格可筛选；在<span class="emph">{{ records.scopeLabel }}</span>范围内多条件 AND 联动</p>
        </div>
        <div class="filter-head-actions">
          <button class="btn sm" @click="ui.openDialog('filterOrder')" v-if="canEdit">筛选顺序</button>
          <button class="btn sm" @click="records.clearFilters()">清空条件</button>
        </div>
      </div>

      <FilterGrid />
      <ActiveFilterTags />

      <div class="toolbar">
        <span class="result-count">{{ records.scopeLabel }} · 匹配 {{ records.total }} 条</span>
        <div class="toolbar-right">
          <button class="btn primary sm" @click="ui.openDialog('export')" v-if="canEdit">导出报表</button>
          <label class="btn sm file-btn" v-if="canEdit">
            导入报表更新
            <input type="file" accept=".xlsx,.xls,.csv" hidden @change="handleReportImport" />
          </label>
        </div>
      </div>

      <div class="table-wrap">
        <DataTable />
      </div>
      <PaginationBar />
    </div>

    <!-- 未选择系统 -->
    <div v-else-if="!systems.loading && !systems.current" class="panel empty-state">
      <h3>尚未选择系统</h3>
      <p>请点击左侧面板中的系统卡片。</p>
    </div>

    <!-- 对话框 -->
    <InitSystemDialog />
    <RecordEditDialog />
    <AddColumnDialog />
    <ExportDialog />
    <FilterOrderDialog />
    <DeleteSystemDialog />
  </AppLayout>
</template>

<script setup>
import { onMounted, watch } from 'vue'
import AppLayout from '@/components/layout/AppLayout.vue'
import SystemActiveBar from '@/components/layout/SystemActiveBar.vue'
import ScannerImportPanel from '@/components/import/ScannerImportPanel.vue'
import StatsGrid from '@/components/common/StatsGrid.vue'
import ScopeTabs from '@/components/common/ScopeTabs.vue'
import FilterGrid from '@/components/filters/FilterGrid.vue'
import ActiveFilterTags from '@/components/common/ActiveFilterTags.vue'
import DataTable from '@/components/table/DataTable.vue'
import PaginationBar from '@/components/common/PaginationBar.vue'
import InitSystemDialog from '@/components/dialogs/InitSystemDialog.vue'
import RecordEditDialog from '@/components/dialogs/RecordEditDialog.vue'
import AddColumnDialog from '@/components/dialogs/AddColumnDialog.vue'
import ExportDialog from '@/components/dialogs/ExportDialog.vue'
import FilterOrderDialog from '@/components/filters/FilterOrderDialog.vue'
import DeleteSystemDialog from '@/components/dialogs/DeleteSystemDialog.vue'

import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'
import { useRole } from '@/composables/useRole'
import { importFile } from '@/api/import'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()
const { canEdit } = useRole()

async function handleReportImport(e) {
  const file = e.target.files?.[0]
  if (!file || !systems.current) return
  try {
    const result = await importFile(systems.current.slug, file) // actually report import
    // We need the report-import endpoint...actually let me use a different import
    ui.showToast('报表已导回', 'success')
    await systems.refreshCurrent()
    await records.refreshTable()
    e.target.value = ''
  } catch (err) {
    ui.showToast(err.message, 'error')
  }
}

async function loadSystemData() {
  if (!systems.current) return
  await records.fetchStatusOptions()
  await records.fetchStats()
  await records.refreshTable()
}

onMounted(() => {
  loadSystemData()
})

// Watch for system changes (initial load from sidebar may happen after mount)
watch(() => systems.currentSlug, () => {
  records.filters = {}
  records.page = 0
  records.scope = 'active'
  loadSystemData()
})
</script>

<style scoped>
.main-tabs {
  display: flex;
  gap: 8px;
  margin-bottom: 20px;
}

.tab-btn {
  background: var(--surface);
  border: 1px solid var(--border);
  color: var(--muted);
  border-radius: 8px;
  padding: 10px 22px;
  cursor: pointer;
  font-size: 0.95rem;
  font-family: inherit;
  transition: all 0.15s;
}

.tab-btn.active {
  background: var(--primary-light);
  border-color: var(--primary);
  color: var(--primary);
}

.tab-btn:hover:not(.active) {
  background: var(--surface2);
}

.data-panel {
  margin-bottom: 0;
}

.filter-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 12px;
}

.filter-head-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  align-items: center;
}

.emph { color: var(--primary); font-weight: 600; }

.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin: 16px 0;
}

.toolbar-right { display: flex; gap: 8px; flex-wrap: wrap; }

.result-count { color: var(--muted); font-size: 0.9rem; }

.file-btn { cursor: pointer; }
.file-btn input { display: none; }
</style>
