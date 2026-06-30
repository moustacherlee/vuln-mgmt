<template>
  <dialog ref="dialogRef" v-if="ui.dialogStates.initSystem" open>
    <div class="dialog-head">
      <h3>初始化业务系统</h3>
      <button class="icon-btn" @click="close">×</button>
    </div>
    <form @submit.prevent="submit">
      <div class="dialog-body">
        <p class="hint-text">
          上传 Excel 首行作为表头，在 PostgreSQL 创建独立物理表（sys_表名）并导入数据。<br />
          选择对应平台后，后续扫描对账将使用该平台的解析规则和身份指纹算法。
        </p>
        <div class="form-grid">
          <label>
            系统显示名称
            <input v-model="form.displayName" required placeholder="如：Asia Ali云安全中心" />
          </label>
          <label>
            漏洞扫描平台
            <select v-model="form.platformSlug">
              <option value="">— 通用（不绑定平台） —</option>
              <option v-for="p in systems.platforms" :key="p.id" :value="p.id">{{ p.name }}</option>
            </select>
            <span class="field-hint">绑定后扫描对账将自动匹配对应平台适配器；通用模式仅支持台账管理</span>
          </label>
          <label>
            数据库表名（英文）
            <input
              v-model="form.tableName"
              required
              pattern="[a-z][a-z0-9_]{0,62}"
              placeholder="如：asia_ali_cloud"
            />
            <span class="field-hint">小写字母开头；实际表名为 sys_表名</span>
          </label>
          <label class="full">
            初始文件（Excel 或 CSV）
            <input type="file" ref="fileRef" accept=".xlsx,.xls,.csv" required />
          </label>
        </div>
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="close">取消</button>
        <button type="submit" class="btn primary" :disabled="submitting">创建并导入</button>
      </div>
    </form>
  </dialog>
</template>

<script setup>
import { ref, reactive, onMounted, watch } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useUiStore } from '@/stores/ui'

const systems = useSystemsStore()
const ui = useUiStore()

const fileRef = ref(null)
const submitting = ref(false)

const form = reactive({
  displayName: '',
  tableName: '',
  platformSlug: '',
})

watch(() => ui.dialogStates.initSystem, (val) => {
  if (val) {
    form.displayName = ''
    form.tableName = ''
    form.platformSlug = ''
    if (fileRef.value) fileRef.value.value = ''
    systems.fetchPlatforms()
  }
}, { immediate: true, flush: 'post' })

async function submit() {
  const file = fileRef.value?.files?.[0]
  if (!file) {
    ui.showToast('请选择 Excel 文件', 'error')
    return
  }
  submitting.value = true
  try {
    const result = await systems.initSystem(
      form.displayName.trim(),
      form.tableName.trim().toLowerCase(),
      form.platformSlug,
      file
    )
    ui.showToast(`已创建系统，导入 ${result.imported_rows} 行`, 'success')
    ui.closeDialog('initSystem')
  } catch (err) {
    ui.showToast(err.message, 'error')
  } finally {
    submitting.value = false
  }
}

function close() {
  ui.closeDialog('initSystem')
}
</script>

<style scoped>
.hint-text {
  margin: -8px 0 12px;
  color: var(--muted);
  font-size: 0.85rem;
  line-height: 1.5;
}

.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
}

.form-grid label {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.85rem;
  color: var(--muted);
}

.form-grid label.full { grid-column: 1 / -1; }

.field-hint {
  font-size: 0.76rem;
  color: var(--muted);
  line-height: 1.4;
}
</style>
