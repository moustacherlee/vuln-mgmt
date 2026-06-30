<template>
  <dialog ref="dialogRef" v-if="ui.dialogStates.recordEdit" open>
    <div class="dialog-head">
      <h3>{{ isEdit ? '编辑记录' : '新增记录' }}</h3>
      <button class="icon-btn" @click="close">×</button>
    </div>
    <form @submit.prevent="save">
      <div class="dialog-body">
        <div class="form-grid">
          <template v-for="col in nonMetaColumns" :key="col.key">
            <label :class="{ full: true }">
              {{ col.label }}
              <input
                v-model="formData[col.key]"
                type="text"
              />
            </label>
          </template>
        </div>
        <div v-if="editableMeta.length" class="meta-section">
          <p class="section-title">台账元数据</p>
          <div class="form-grid">
            <template v-for="col in editableMeta" :key="col.key">
              <label v-if="col.key === '_status'" class="full">
                {{ col.label }}
                <select v-model="formData._status">
                  <option v-for="opt in statusOpts" :key="opt" :value="opt">{{ opt }}</option>
                </select>
              </label>
              <label v-else class="full">
                {{ col.label }}
                <input v-model="formData[col.key]" type="text" />
              </label>
            </template>
          </div>
        </div>
        <div v-if="readonlyMeta.length && isEdit" class="meta-section">
          <p class="section-title">系统字段（只读）</p>
          <div class="form-grid">
            <label v-for="col in readonlyMeta" :key="col.key" class="full">
              {{ col.label }}
              <input :value="formData[col.key] || '-'" disabled />
            </label>
          </div>
        </div>
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="close">取消</button>
        <button type="submit" class="btn primary" :disabled="saving">保存</button>
      </div>
    </form>
  </dialog>
</template>

<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'
import { fetchRecord } from '@/api/records'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()

const saving = ref(false)
const formData = reactive({})
const loadedData = ref({})

const isEdit = computed(() => !!records.editingId)

const nonMetaColumns = computed(() => {
  if (!systems.current) return []
  return (systems.current.columns || []).filter((c) => !c.meta)
})

const editableMeta = computed(() => {
  if (!systems.current) return []
  return records.columns.filter((c) => c.meta && !c.readonly)
})

const readonlyMeta = computed(() => {
  if (!systems.current) return []
  return records.columns.filter((c) => c.meta && c.readonly)
})

const statusOpts = computed(() => {
  const cur = formData._status || 'Open'
  const opts = [...new Set([cur, ...records.statusOptions, 'Open', '新增的', 'Closed', '例外的'].filter(Boolean))]
  return opts
})

watch(() => ui.dialogStates.recordEdit, async (val) => {
  if (!val) return
  // Reset
  Object.keys(formData).forEach((k) => delete formData[k])

  if (isEdit.value && systems.current) {
    try {
      const row = await fetchRecord(systems.current.slug, records.editingId)
      loadedData.value = row.data || {}
      Object.assign(formData, row.data || {})
      if (!formData._status) formData._status = 'Open'
    } catch (err) {
      ui.showToast(err.message, 'error')
      ui.closeDialog('recordEdit')
    }
  } else {
    loadedData.value = {}
    formData._status = 'Open'
    ;(systems.current?.columns || []).forEach((c) => {
      if (!formData[c.key]) formData[c.key] = ''
    })
  }
}, { immediate: true, flush: 'post' })

async function save() {
  saving.value = true
  try {
    const data = { ...formData }
    await records.saveRecord(data)
    ui.showToast('保存成功', 'success')
    ui.closeDialog('recordEdit')
    await records.fetchStats()
  } catch (err) {
    ui.showToast(err.message, 'error')
  } finally {
    saving.value = false
  }
}

function close() {
  ui.closeDialog('recordEdit')
}
</script>

<style scoped>
.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}

.form-grid label {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.85rem;
  color: var(--muted);
}

.form-grid label.full { grid-column: 1 / -1; }

.meta-section {
  border-top: 1px solid var(--border);
  padding-top: 12px;
  margin-top: 8px;
}

.section-title {
  margin: 0 0 10px;
  font-size: 0.85rem;
  color: var(--muted);
  font-weight: 600;
}
</style>
