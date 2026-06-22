import { onMounted, onUnmounted } from 'vue'

export function useClickOutside(elementRef, callback) {
  function handler(e) {
    const el = elementRef.value
    if (el && !el.contains(e.target)) {
      callback(e)
    }
  }

  onMounted(() => {
    document.addEventListener('click', handler)
  })

  onUnmounted(() => {
    document.removeEventListener('click', handler)
  })

  function cleanup() {
    document.removeEventListener('click', handler)
  }

  return { cleanup }
}
