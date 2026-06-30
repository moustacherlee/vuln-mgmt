<template>
  <dialog ref="dialogRef" v-if="ui.dialogStates.deleteSystem" open>
    <div class="dialog-head">
      <h3>删除系统</h3>
      <button class="icon-btn" @click="close">×</button>
    </div>
    <div class="dialog-body">
      <p>确定删除系统「<strong>{{ systems.current?.display_name }}</strong>」？</p>
      <p class="muted text-sm">将永久删除数据库表 <code>{{ systems.current?.physical_table }}</code> 及全部 {{ systems.current?.row_count }} 条数据，不可恢复。</p>
    </div>
    <div class="dialog-actions">
      <button class="btn" @click="close">取消</button>
      <button class="btn danger" @click="confirm" :disabled="deleting">确认删除</button>
    </div>
  </dialog>
</template>

<script setup>
import { ref, watch } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useUiStore } from '@/stores/ui'

const systems = useSystemsStore()
const ui = useUiStore()
const deleting = ref(false)

watch(() => ui.dialogStates.deleteSystem, (val) => {
  // dialog shown via open attribute
}, { immediate: true, flush: 'post' })

async function confirm() {
  deleting.value = true
  try {
    await systems.deleteCurrentSystem()
    ui.showToast('系统已删除', 'success')
    ui.closeDialog('deleteSystem')
  } catch (err) {
    ui.showToast(err.message, 'error')
  } finally {
    deleting.value = false
  }
}

function close() {
  ui.closeDialog('deleteSystem')
}
</script>
