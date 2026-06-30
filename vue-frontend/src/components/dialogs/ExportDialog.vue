<template>
  <dialog ref="dialogRef" v-if="ui.dialogStates.export" open>
    <div class="dialog-head">
      <h3>导出报表</h3>
      <button class="icon-btn" @click="close">×</button>
    </div>
    <form @submit.prevent="doExport">
      <div class="dialog-body">
        <p class="hint-text">
          导出范围与当前 <strong>{{ scopeLabel }}</strong> 一致，并应用已选筛选条件。<br />
          <span v-if="errorMsg" class="count-error">{{ errorMsg }}</span>
          <span v-else :class="countClass">{{ countHint }}</span>
        </p>

        <!-- 模板 -->
        <div class="export-template-bar">
          <label class="template-select-label">
            导出模板
            <select v-model="selectedTemplateId" @change="applyTemplate">
              <option value="">— 手动选择字段 —</option>
              <option v-for="t in templates" :key="t.id" :value="t.id">
                {{ t.name }}{{ t.is_default ? ' ★' : '' }}
              </option>
            </select>
          </label>
          <button type="button" class="btn sm" @click="saveTemplate" v-if="canEdit">存为模板</button>
          <button type="button" class="btn sm danger" @click="deleteTemplate" v-if="canEdit">删除模板</button>
        </div>

        <!-- 全选/全不选 -->
        <div class="export-field-actions">
          <button type="button" class="btn sm" @click="checkAll(true)">全选</button>
          <button type="button" class="btn sm" @click="checkAll(false)">全不选</button>
        </div>

        <!-- 加载中 -->
        <div v-if="loading" class="muted text-sm" style="padding: 20px; text-align: center;">正在加载导出配置…</div>

        <!-- 字段列表 -->
        <ul v-else class="export-field-list">
          <li v-for="key in exportFieldOrder" :key="key">
            <label class="export-field-label">
              <input type="checkbox" :value="key" v-model="checkedFields" />
              <span>{{ getLabel(key) }}</span>
            </label>
          </li>
        </ul>

        <!-- 进度条 -->
        <div v-if="exporting" class="export-progress">
          <div class="progress-bar">
            <div class="progress-fill" :style="{ width: progressPct + '%' }"></div>
          </div>
          <span>正在生成文件…</span>
        </div>
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="close">取消</button>
        <button type="submit" class="btn primary" :disabled="exporting || !checkedFields.length">
          {{ exporting ? '生成中…' : '下载 Excel' }}
        </button>
      </div>
    </form>
  </dialog>
</template>

<script setup>
import { ref, computed, watch, onMounted } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'
import { useRole } from '@/composables/useRole'
import * as sysApi from '@/api/systems'
import * as expApi from '@/api/export'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()
const { canEdit } = useRole()

const dialogRef = ref(null)
const exporting = ref(false)
const loading = ref(false)
const progressPct = ref(0)
const errorMsg = ref('')
let progressTimer = null

const SCOPE_LABELS = { active: '仍关注', history: '历史留存', all: '全部' }
const exportScope = ref('active')
const exportColumns = ref([])
const exportFieldOrder = ref([])
const checkedFields = ref([])
const templates = ref([])
const selectedTemplateId = ref('')
const totalCount = ref(null)
const maxRows = ref(null)

// Sync state when browser closes dialog (e.g. Escape key)
onMounted(() => {
  dialogRef.value?.addEventListener('close', () => {
    if (ui.dialogStates.export) {
      ui.closeDialog('export')
    }
  })
})

const scopeLabel = computed(() => SCOPE_LABELS[exportScope.value] || exportScope.value)

const countHint = computed(() => {
  if (totalCount.value == null) return '正在查询匹配行数…'
  if (maxRows.value && totalCount.value > maxRows.value) {
    return `当前「${scopeLabel.value}」范围匹配 ${totalCount.value.toLocaleString()} 条 · ⚠️ 超出上限 ${maxRows.value.toLocaleString()} 条！`
  }
  return `当前「${scopeLabel.value}」范围匹配 ${totalCount.value.toLocaleString()} 条 · ✅ 可以导出`
})

const countClass = computed(() => {
  if (totalCount.value == null) return 'muted'
  if (maxRows.value && totalCount.value > maxRows.value) return 'count-error'
  return 'count-ok'
})

function getLabel(key) {
  return exportColumns.value.find((c) => c.key === key)?.label || key
}

async function loadExportData() {
  if (!systems.current) return
  loading.value = true
  errorMsg.value = ''
  exportScope.value = records.scope
  selectedTemplateId.value = ''
  totalCount.value = null

  try {
    const [colData, tmpls] = await Promise.all([
      sysApi.fetchExportColumns(systems.current.slug),
      expApi.fetchExportTemplates(systems.current.slug),
    ])
    exportColumns.value = colData.columns || []
    templates.value = tmpls || []

    const allKeys = exportColumns.value.map((c) => c.key)
    exportFieldOrder.value = [...allKeys]
    checkedFields.value = [...allKeys]

    // Apply default template
    const defaultTpl = tmpls?.find((t) => t.is_default) || tmpls?.[0]
    if (defaultTpl) {
      selectedTemplateId.value = defaultTpl.id
      const available = new Set(allKeys)
      const fields = (defaultTpl.fields || []).filter((k) => available.has(k))
      if (fields.length) {
        checkedFields.value = fields
        exportFieldOrder.value = [...new Set([...fields, ...allKeys])]
      }
      if (defaultTpl.scope && SCOPE_LABELS[defaultTpl.scope]) {
        exportScope.value = defaultTpl.scope
      }
    }

    // Fetch count
    const params = records.buildParams()
    params.set('scope', exportScope.value)
    const countData = await sysApi.fetchExportCount(systems.current.slug, params)
    totalCount.value = countData.total
    maxRows.value = countData.max_export_rows
  } catch (err) {
    errorMsg.value = err.message || '加载导出配置失败'
    // Keep dialog open so user can see the error
  } finally {
    loading.value = false
  }
}

watch(() => ui.dialogStates.export, (val) => {
  if (val) {
    if (!systems.current) return
    loadExportData()
  }
}, { immediate: true, flush: 'post' })

function checkAll(on) {
  checkedFields.value = on ? [...exportFieldOrder.value] : []
}

async function applyTemplate() {
  if (!selectedTemplateId.value) return
  const tpl = templates.value.find((t) => t.id === selectedTemplateId.value)
  if (!tpl) return
  const available = new Set(exportColumns.value.map((c) => c.key))
  const fields = (tpl.fields || []).filter((k) => available.has(k))
  if (fields.length) {
    checkedFields.value = fields
    if (tpl.scope && SCOPE_LABELS[tpl.scope]) exportScope.value = tpl.scope
  }

  if (canEdit.value) {
    try {
      await expApi.setDefaultExportTemplate(systems.current.slug, tpl.id)
    } catch (_) {}
  }
}

async function saveTemplate() {
  if (!canEdit.value) return
  const name = prompt('模板名称（保存到数据库，随系统迁移）', '')
  if (!name?.trim()) return
  try {
    const saved = await expApi.createExportTemplate(systems.current.slug, {
      name: name.trim(),
      fields: checkedFields.value,
      scope: exportScope.value,
      is_default: true,
    })
    templates.value = templates.value.filter((t) => t.id !== saved.id).concat([saved])
    selectedTemplateId.value = saved.id
    ui.showToast(`模板「${name.trim()}」已保存`, 'success')
  } catch (err) {
    ui.showToast(err.message, 'error')
  }
}

async function deleteTemplate() {
  if (!canEdit.value || !selectedTemplateId.value) return
  const tpl = templates.value.find((t) => t.id === selectedTemplateId.value)
  if (!tpl) return
  if (!confirm(`删除模板「${tpl.name}」？`)) return
  try {
    await expApi.deleteExportTemplate(systems.current.slug, selectedTemplateId.value)
    templates.value = templates.value.filter((t) => t.id !== selectedTemplateId.value)
    selectedTemplateId.value = ''
    ui.showToast('模板已删除', 'success')
  } catch (err) {
    ui.showToast(err.message, 'error')
  }
}

async function doExport() {
  if (!checkedFields.value.length) return ui.showToast('请至少选择一个导出字段', 'error')
  if (maxRows.value && totalCount.value > maxRows.value) {
    return ui.showToast(`超出导出上限`, 'error')
  }

  exporting.value = true
  progressPct.value = 0
  progressTimer = setInterval(() => {
    progressPct.value = Math.min(progressPct.value + Math.random() * 15, 90)
  }, 400)

  try {
    const params = records.buildParams()
    params.set('scope', exportScope.value)
    const { blob, headers } = await expApi.downloadExport(
      systems.current.slug,
      params,
      checkedFields.value
    )
    const rows = headers.get('X-Export-Rows') || '?'
    const filename = parseFilename(headers.get('Content-Disposition'))
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = filename; a.click()
    URL.revokeObjectURL(url)
    ui.closeDialog('export')
    ui.showToast(`已导出 ${Number(rows).toLocaleString()} 行：${filename}`, 'success')
  } catch (err) {
    ui.showToast(err.message, 'error')
  } finally {
    exporting.value = false
    clearInterval(progressTimer)
    progressTimer = null
  }
}

function parseFilename(disposition) {
  if (!disposition) return '报表.xlsx'
  const utf = /filename\*=UTF-8''([^;]+)/i.exec(disposition)
  if (utf) {
    try { return decodeURIComponent(utf[1].trim()) } catch (_) { return utf[1] }
  }
  const plain = /filename="?([^";]+)"?/i.exec(disposition)
  return plain ? plain[1] : '报表.xlsx'
}

function close() {
  clearInterval(progressTimer)
  ui.closeDialog('export')
}
</script>

<style scoped>
.hint-text { margin: -8px 0 12px; color: var(--muted); font-size: 0.85rem; line-height: 1.5; }
.count-ok { color: var(--success); }
.count-error { color: var(--danger); font-weight: 600; }

.export-template-bar {
  display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-bottom: 10px;
}
.template-select-label {
  display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); min-width: 200px; flex: 1;
}

.export-field-actions { display: flex; gap: 8px; margin-bottom: 10px; }

.export-field-list {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 6px;
  max-height: 300px;
  overflow-y: auto;
  padding: 8px;
  border: 1px solid var(--border);
  border-radius: 8px;
  margin-bottom: 12px;
  list-style: none;
}

.export-field-label {
  display: flex; align-items: center; gap: 8px; font-size: 0.88rem; cursor: pointer;
}

.export-progress {
  margin-bottom: 8px; padding: 12px 14px; border-radius: 8px;
  background: var(--surface2); border: 1px solid var(--border);
}

.progress-bar {
  width: 100%; height: 8px; background: var(--border); border-radius: 4px; overflow: hidden; margin-bottom: 8px;
}

.progress-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--primary), #06b6d4);
  border-radius: 4px;
  transition: width 0.4s ease;
}
</style>
