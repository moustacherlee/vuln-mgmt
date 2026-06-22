<template>
  <table>
    <thead>
      <tr>
        <th v-for="col in records.filterColumns" :key="col.key">{{ col.label }}</th>
        <th v-if="canEdit">操作</th>
      </tr>
    </thead>
    <tbody>
      <tr v-if="!records.items.length">
        <td :colspan="colSpan" class="empty-row">暂无数据</td>
      </tr>
      <tr v-for="row in records.items" :key="row.id">
        <td v-for="col in records.filterColumns" :key="col.key">
          <span
            v-if="row.data[col.key] != null && row.data[col.key] !== ''"
            class="clickable-cell cell-ellipsis"
            :title="String(row.data[col.key])"
            @click="records.setFilter(col.key, row.data[col.key])"
          >
            {{ row.data[col.key] }}
          </span>
          <span v-else class="cell-ellipsis muted">-</span>
        </td>
        <td v-if="canEdit" class="actions">
          <button class="btn sm" @click="editRecord(row.id)">编辑</button>
          <button class="btn sm danger" @click="deleteRecord(row.id)">删除</button>
        </td>
      </tr>
    </tbody>
  </table>
</template>

<script setup>
import { computed } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'
import { useRole } from '@/composables/useRole'
import { fetchRecord } from '@/api/records'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()
const { canEdit } = useRole()

const colSpan = computed(() => records.filterColumns.length + (canEdit.value ? 1 : 0))

async function editRecord(id) {
  if (!id || !systems.current) return
  try {
    await fetchRecord(systems.current.slug, id)
    records.editingId = id
    ui.openDialog('recordEdit')
  } catch (err) {
    ui.showToast(err.message, 'error')
  }
}

async function deleteRecord(id) {
  if (!confirm('确定删除该记录？')) return
  try {
    await records.deleteRecord(id)
    ui.showToast('已删除', 'success')
  } catch (err) {
    ui.showToast(err.message, 'error')
  }
}
</script>

<style scoped>
.empty-row {
  text-align: center;
  color: var(--muted);
  padding: 32px !important;
}

.clickable-cell {
  cursor: pointer;
  text-decoration: underline dotted;
  text-underline-offset: 3px;
  color: var(--primary);
}

.clickable-cell:hover { color: var(--primary-hover); }

.cell-ellipsis {
  max-width: 180px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  display: inline-block;
}

.actions { display: flex; gap: 6px; align-items: center; }
</style>
