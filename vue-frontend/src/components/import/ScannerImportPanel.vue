<template>
  <div class="panel scanner-panel">
    <div class="panel-head">
      <h2>导入扫描结果</h2>
      <p>
        与 <strong>{{ systems.current?.physical_table }}</strong> 比对；按<strong>数据指纹</strong>识别同一漏洞。
        匹配且扫描列无变化则不写库；扩展列永不覆盖。A=B：导出行数 = 仍关注总数
      </p>
    </div>
    <div class="import-row">
      <input type="file" ref="fileRef" accept=".xlsx,.xls,.csv" />
      <button class="btn primary" @click="doImport" :disabled="importing" v-if="canEdit">
        {{ importing ? '上传中...' : '上传并比对' }}
      </button>
    </div>
    <div v-if="result" class="import-result">
      <template v-if="polling">
        <strong>导入进行中...</strong> 文件 {{ result.total_in_file }} 行
      </template>
      <template v-else-if="result.error_message">
        <strong>导入失败</strong><br />{{ result.error_message }}
      </template>
      <template v-else>
        <strong>比对完成</strong> · 目标表 <code>{{ systems.current?.physical_table }}</code><br />
        本次新增：<span class="emph-new">{{ result.new_added }}</span> ·
        本次关闭：<span class="emph-closed">{{ result.closed }}</span> ·
        仍开着不变：<span class="emph-ok">{{ result.unchanged }}</span> ·
        扫描字段有变已写库：{{ result.updated ?? 0 }} ·
        关后又出现→新记录：{{ result.reopened }}<br />
        平台导出 A：<strong>{{ result.total_in_file }}</strong> ·
        库内台账 B：<strong>{{ result.still_active }}</strong>
        <span v-if="result.reconcile_ok === true" class="reconcile-pass"> · 对账 A=B ✓</span>
        <span v-if="result.reconcile_ok === false" class="reconcile-fail">
          · 对账 A≠B（差 {{ result.reconcile_diff > 0 ? '+' : '' }}{{ result.reconcile_diff }}）
        </span>
      </template>
    </div>
  </div>
</template>

<script setup>
import { ref, onUnmounted } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'
import { useRole } from '@/composables/useRole'
import { fetchImportStatus } from '@/api/import'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()
const { canEdit } = useRole()

const fileRef = ref(null)
const importing = ref(false)
const polling = ref(false)
const result = ref(null)
let pollTimer = null

onUnmounted(() => { clearInterval(pollTimer) })

async function doImport() {
  if (!canEdit.value) return ui.showToast('无导入权限', 'error')
  if (!systems.current) return ui.showToast('请先选择系统', 'error')
  const file = fileRef.value?.files?.[0]
  if (!file) return ui.showToast('请选择文件', 'error')

  importing.value = true
  result.value = null
  try {
    const fd = new FormData()
    fd.append('file', file)
    const r = await fetch(`/api/systems/${systems.current.slug}/import`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${localStorage.getItem('token')}` },
      body: fd,
    })
    if (r.status === 401) { location.href = '/login'; return }
    if (!r.ok) {
      const err = await r.json()
      throw new Error(err.detail || r.statusText)
    }
    const data = await r.json()
    result.value = data
    if (fileRef.value) fileRef.value.value = ''
    startPolling(data.batch_id)
  } catch (err) {
    ui.showToast(err.message, 'error')
    result.value = { error_message: err.message }
  } finally {
    importing.value = false
  }
}

function startPolling(batchId) {
  polling.value = true
  pollTimer = setInterval(async () => {
    try {
      const r = await fetchImportStatus(batchId)
      result.value = r
      if (r.status !== 'running' && r.status !== 'pending') {
        stopPolling()
        await records.fetchStats()
        await records.refreshTable()
      }
    } catch (err) {
      result.value = { error_message: err.message }
      stopPolling()
    }
  }, 1500)
}

function stopPolling() {
  polling.value = false
  clearInterval(pollTimer)
  pollTimer = null
}
</script>

<style scoped>
.scanner-panel { margin-bottom: 20px; }
.import-row { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
.import-result {
  margin-top: 14px; padding: 12px 14px; border-radius: 8px;
  background: var(--surface2); border: 1px solid var(--border);
  font-size: 0.9rem; line-height: 1.7;
}
.emph-new { color: var(--info); font-weight: 600; }
.emph-closed { color: var(--muted); font-weight: 600; }
.emph-ok { color: var(--success); font-weight: 600; }
.reconcile-pass { color: var(--success); font-weight: 600; }
.reconcile-fail { color: var(--danger); font-weight: 600; }
</style>
