<template>
  <div class="filter-combobox">
    <label>{{ label }}</label>
    <div class="combobox-wrap" ref="wrapRef">
      <input
        type="text"
        class="combobox-input"
        :value="inputValue"
        @input="onInput"
        @focus="openDropdown"
        @keydown="onKeydown"
        :placeholder="'输入或选择'"
        autocomplete="off"
      />
      <button type="button" class="combobox-toggle" tabindex="-1" @click.stop="toggleDropdown">▾</button>
      <ul v-if="isOpen" class="combobox-dropdown">
        <li
          v-for="opt in filteredOptions"
          :key="opt"
          class="combobox-option"
          @mousedown.prevent="selectOption(opt)"
        >
          {{ opt }}
        </li>
        <li v-if="!filteredOptions.length" class="combobox-empty">无匹配项</li>
      </ul>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, watch, nextTick } from 'vue'
import { useRecordsStore } from '@/stores/records'
import { useClickOutside } from '@/composables/useClickOutside'

const props = defineProps({
  columnKey: { type: String, required: true },
  label: { type: String, required: true },
  modelValue: { type: String, default: '' },
})

const emit = defineEmits(['update:modelValue', 'apply'])

const records = useRecordsStore()

const inputValue = ref(props.modelValue)
const isOpen = ref(false)
const allOptions = ref([])
const wrapRef = ref(null)
let debounceTimer = null

const filteredOptions = computed(() => {
  const q = inputValue.value.trim().toLowerCase()
  if (!q) return allOptions.value
  return allOptions.value.filter((o) => String(o).toLowerCase().includes(q))
})

watch(() => props.modelValue, (v) => {
  inputValue.value = v
})

async function openDropdown() {
  try {
    await records.fetchFilterOptions(props.columnKey)
    allOptions.value = records.filterOptions[props.columnKey] || []
  } catch (_) {
    allOptions.value = []
  }
  isOpen.value = true
}

function toggleDropdown() {
  if (isOpen.value) {
    isOpen.value = false
  } else {
    openDropdown()
  }
}

function closeDropdown() {
  isOpen.value = false
}

function onInput(e) {
  inputValue.value = e.target.value
  clearTimeout(debounceTimer)
  debounceTimer = setTimeout(() => {
    const val = inputValue.value.trim()
    if (val) {
      records.setFilter(props.columnKey, val)
      emit('update:modelValue', val)
      emit('apply', props.columnKey, val)
    } else {
      records.removeFilter(props.columnKey)
      emit('update:modelValue', '')
      emit('apply', props.columnKey, '')
    }
  }, 400)
}

function selectOption(opt) {
  inputValue.value = opt
  closeDropdown()
  clearTimeout(debounceTimer)
  records.setFilter(props.columnKey, opt)
  emit('update:modelValue', opt)
  emit('apply', props.columnKey, opt)
}

function onKeydown(e) {
  if (e.key === 'Escape') closeDropdown()
  if (e.key === 'Enter') {
    e.preventDefault()
    closeDropdown()
    clearTimeout(debounceTimer)
    const val = inputValue.value.trim()
    if (val) {
      records.setFilter(props.columnKey, val)
    } else {
      records.removeFilter(props.columnKey)
    }
  }
}

useClickOutside(wrapRef, closeDropdown)
</script>

<style scoped>
.filter-combobox {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.filter-combobox label {
  font-size: 0.8rem;
  color: var(--muted);
  font-weight: 500;
}

.combobox-wrap {
  position: relative;
  display: flex;
  align-items: stretch;
}

.combobox-input {
  flex: 1;
  min-width: 0;
  border-top-right-radius: 0 !important;
  border-bottom-right-radius: 0 !important;
  padding-right: 6px;
}

.combobox-toggle {
  flex-shrink: 0;
  width: 32px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: none;
  color: var(--muted);
  border-radius: 0 8px 8px 0;
  cursor: pointer;
  font-size: 0.75rem;
  padding: 0;
  font-family: inherit;
}

.combobox-toggle:hover {
  color: var(--text);
  background: var(--surface2);
}

.combobox-wrap:focus-within .combobox-input,
.combobox-wrap:focus-within .combobox-toggle {
  border-color: var(--primary);
}

.combobox-dropdown {
  position: absolute;
  top: calc(100% + 4px);
  left: 0;
  right: 0;
  max-height: 220px;
  overflow-y: auto;
  margin: 0;
  padding: 4px 0;
  list-style: none;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  box-shadow: var(--shadow-md);
  z-index: 50;
}

.combobox-option {
  padding: 7px 10px;
  font-size: 0.86rem;
  cursor: pointer;
  word-break: break-all;
}

.combobox-option:hover { background: var(--surface2); }

.combobox-empty {
  padding: 8px 10px;
  color: var(--muted);
  font-size: 0.85rem;
}
</style>
