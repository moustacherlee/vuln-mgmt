import { defineStore } from 'pinia'
import { ref } from 'vue'
import { useAuthStore } from '@/stores/auth'

let toastId = 0

export const useUiStore = defineStore('ui', () => {
  const mode = ref('system') // 'system' | 'scanner'
  const toasts = ref([])

  const dialogStates = ref({
    initSystem: false,
    recordEdit: false,
    addColumn: false,
    export: false,
    filterOrder: false,
    deleteSystem: false,
  })

  function showToast(message, type = 'info') {
    const id = ++toastId
    toasts.value.push({ id, message, type })
    setTimeout(() => {
      toasts.value = toasts.value.filter((t) => t.id !== id)
    }, 3000)
  }

  function removeToast(id) {
    toasts.value = toasts.value.filter((t) => t.id !== id)
  }

  function openDialog(name) {
    console.log('[UI Store] openDialog called:', name)
    dialogStates.value[name] = true
    console.log('[UI Store] dialogStates after open:', { ...dialogStates.value })
  }

  function closeDialog(name) {
    dialogStates.value[name] = false
  }

  function setMode(newMode) {
    mode.value = newMode
  }

  return { mode, toasts, dialogStates, showToast, removeToast, openDialog, closeDialog, setMode }
})
