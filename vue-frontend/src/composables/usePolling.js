import { ref, onUnmounted } from 'vue'

export function usePolling(fn, interval = 1500) {
  const isPolling = ref(false)
  let timer = null

  function start() {
    if (isPolling.value) return
    isPolling.value = true
    const tick = async () => {
      if (!isPolling.value) return
      try {
        await fn()
      } catch (_) {}
      if (isPolling.value) {
        timer = setTimeout(tick, interval)
      }
    }
    tick()
  }

  function stop() {
    isPolling.value = false
    clearTimeout(timer)
    timer = null
  }

  onUnmounted(stop)

  return { isPolling, start, stop }
}
