import { ref, watch, onUnmounted } from 'vue'

export function useDebounce(source, delay = 400) {
  const debounced = ref(source.value)
  let timer = null

  watch(source, (val) => {
    clearTimeout(timer)
    timer = setTimeout(() => {
      debounced.value = val
    }, delay)
  })

  onUnmounted(() => clearTimeout(timer))

  return debounced
}
