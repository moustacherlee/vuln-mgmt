<template>
  <dialog ref="dialogRef" v-if="ui.dialogStates.addColumn" open>
    <div class="dialog-head">
      <h3>添加自定义列</h3>
      <button class="icon-btn" @click="close">×</button>
    </div>
    <form @submit.prevent="submit">
      <div class="dialog-body">
        <p class="hint-text">新列将 ALTER TABLE 写入当前系统物理表，并出现在筛选与表格中。</p>
        <label class="full-field">
          列显示名称
          <input v-model="label" required maxlength="128" placeholder="如：修复负责人" />
        </label>
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="close">取消</button>
        <button type="submit" class="btn primary" :disabled="submitting">添加</button>
      </div>
    </form>
  </dialog>
</template>

<script setup>
import { ref, watch } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useUiStore } from '@/stores/ui'

const systems = useSystemsStore()
const ui = useUiStore()

const label = ref('')
const submitting = ref(false)

watch(() => ui.dialogStates.addColumn, (val) => {
  if (val) {
    label.value = ''
  }
}, { immediate: true, flush: 'post' })

async function submit() {
  if (!label.value.trim()) return
  submitting.value = true
  try {
    await systems.addColumnToCurrent(label.value.trim())
    ui.showToast(`已添加列「${label.value.trim()}」`, 'success')
    ui.closeDialog('addColumn')
    label.value = ''
  } catch (err) {
    ui.showToast(err.message, 'error')
  } finally {
    submitting.value = false
  }
}

function close() {
  ui.closeDialog('addColumn')
}
</script>

<style scoped>
.hint-text { margin: -8px 0 12px; color: var(--muted); font-size: 0.85rem; }
.full-field { display: flex; flex-direction: column; gap: 6px; font-size: 0.85rem; color: var(--muted); }
</style>
