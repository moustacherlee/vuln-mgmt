<template>
  <div class="active-bar panel" v-if="systems.current">
    <div class="active-bar-row">
      <div class="active-bar-info">
        <span class="active-system-name">{{ systems.current.display_name }}</span>
        <code class="active-system-table">{{ systems.current.physical_table }}</code>
        <span v-if="systems.current.platform_name" class="active-platform-badge">
          {{ systems.current.platform_name }}
        </span>
      </div>
      <div class="active-bar-actions" v-if="ui.mode === 'system'">
        <button class="btn sm" @click="ui.openDialog('addColumn')" v-if="canEdit">添加列</button>
        <button class="btn sm" @click="openAddRecord" v-if="canEdit">新增记录</button>
        <button class="btn sm danger" @click="ui.openDialog('deleteSystem')" v-if="canEdit">删除当前系统</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'
import { useRole } from '@/composables/useRole'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()
const { canEdit } = useRole()

function openAddRecord() {
  records.editingId = null
  ui.openDialog('recordEdit')
}
</script>

<style scoped>
.active-bar { margin-bottom: 20px; }

.active-bar-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 16px;
  justify-content: space-between;
}

.active-bar-info {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.active-system-name {
  font-size: 1.05rem;
  font-weight: 700;
}

.active-system-table {
  font-size: 0.82rem;
  padding: 3px 10px;
  background: var(--surface2);
  border-radius: 4px;
}

.active-platform-badge {
  font-size: 0.8rem;
  color: #0891b2;
  background: var(--info-light);
  padding: 3px 12px;
  border-radius: 999px;
  font-weight: 500;
}

.active-bar-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
