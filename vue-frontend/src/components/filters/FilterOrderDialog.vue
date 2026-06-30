<template>
  <dialog ref="dialogRef" v-if="ui.dialogStates.filterOrder" open>
    <div class="dialog-head">
      <h3>筛选字段顺序 · {{ modeLabel }}</h3>
      <button class="icon-btn" @click="close">×</button>
    </div>
    <div class="dialog-body">
      <p class="hint-text">拖动左侧 ⠿ 手柄，或直接改序号（当前为「{{ modeLabel }}」）</p>
      <ul class="sortable-list" ref="listRef">
        <li
          v-for="(key, idx) in draft"
          :key="key"
          :data-key="key"
        >
          <span class="drag-handle" @mousedown.prevent="startDrag($event, key)" @touchstart.prevent="startTouchDrag($event, key)">⠿</span>
          <label class="rank-label">
            <span>序</span>
            <input
              type="number"
              class="rank-input"
              :value="idx + 1"
              :min="1"
              :max="draft.length"
              @change="setRank(key, $event.target.value)"
            />
          </label>
          <span class="item-label">{{ getLabel(key) }}</span>
        </li>
      </ul>
    </div>
    <div class="dialog-actions">
      <button class="btn" @click="resetDraft">恢复默认</button>
      <button class="btn" @click="close">取消</button>
      <button class="btn primary" @click="save">保存</button>
    </div>
  </dialog>
</template>

<script setup>
import { ref, computed, watch, onMounted } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useRecordsStore } from '@/stores/records'
import { useUiStore } from '@/stores/ui'

const systems = useSystemsStore()
const records = useRecordsStore()
const ui = useUiStore()

const dialogRef = ref(null)
const listRef = ref(null)
const draft = ref([])

// Sync state when browser closes dialog (e.g. Escape key)
onMounted(() => {
  dialogRef.value?.addEventListener('close', () => {
    if (ui.dialogStates.filterOrder) {
      ui.closeDialog('filterOrder')
    }
  })
})

const modeLabel = computed(() => ui.mode === 'scanner' ? '扫描对账' : '系统台账')

function getLabel(key) {
  return records.columns.find((c) => c.key === key)?.label || key
}

function loadDraft() {
  draft.value = records.filterColumns.map((c) => c.key)
}

function resetDraft() {
  draft.value = records.columns.map((c) => c.key)
}

async function save() {
  await systems.saveFilterOrderForCurrent(ui.mode === 'scanner' ? 'scanner' : 'system', draft.value)
  ui.closeDialog('filterOrder')
  await records.refreshTable()
}

function close() {
  ui.closeDialog('filterOrder')
}

function setRank(key, rankVal) {
  const pos = parseInt(String(rankVal).trim(), 10)
  if (Number.isNaN(pos)) return
  const clamped = Math.max(1, Math.min(draft.value.length, pos))
  const arr = draft.value.filter((k) => k !== key)
  arr.splice(clamped - 1, 0, key)
  draft.value = arr
}

// Simple drag-and-drop using HTML5 drag
let draggingKey = null

function startDrag(e, key) {
  draggingKey = key
  const li = e.target.closest('li')
  if (li) li.classList.add('dragging')
  document.addEventListener('mousemove', onDragOver)
  document.addEventListener('mouseup', onDragEnd)
}

function startTouchDrag(e, key) {
  draggingKey = key
  const li = e.target.closest('li')
  if (li) li.classList.add('dragging')
  document.addEventListener('touchmove', onTouchMove, { passive: false })
  document.addEventListener('touchend', onTouchEnd)
}

function onDragOver(e) {
  e.preventDefault()
  const el = document.elementFromPoint(e.clientX, e.clientY)
  const targetLi = el?.closest('li[data-key]')
  document.querySelectorAll('.drag-over').forEach((li) => li.classList.remove('drag-over'))
  if (targetLi && targetLi.dataset.key !== draggingKey) {
    targetLi.classList.add('drag-over')
  }
}

function onDragEnd(e) {
  document.removeEventListener('mousemove', onDragOver)
  document.removeEventListener('mouseup', onDragEnd)
  clearDragState()
  const el = document.elementFromPoint(e.clientX, e.clientY)
  const targetLi = el?.closest('li[data-key]')
  if (targetLi && targetLi.dataset.key && targetLi.dataset.key !== draggingKey) {
    reorder(draggingKey, targetLi.dataset.key)
  }
  draggingKey = null
}

function onTouchMove(e) {
  e.preventDefault()
  const touch = e.touches[0]
  if (!touch) return
  const el = document.elementFromPoint(touch.clientX, touch.clientY)
  const targetLi = el?.closest('li[data-key]')
  document.querySelectorAll('.drag-over').forEach((li) => li.classList.remove('drag-over'))
  if (targetLi && targetLi.dataset.key !== draggingKey) {
    targetLi.classList.add('drag-over')
  }
}

function onTouchEnd(e) {
  document.removeEventListener('touchmove', onTouchMove)
  document.removeEventListener('touchend', onTouchEnd)
  clearDragState()
  const touch = e.changedTouches[0]
  if (touch) {
    const el = document.elementFromPoint(touch.clientX, touch.clientY)
    const targetLi = el?.closest('li[data-key]')
    if (targetLi && targetLi.dataset.key && targetLi.dataset.key !== draggingKey) {
      reorder(draggingKey, targetLi.dataset.key)
    }
  }
  draggingKey = null
}

function clearDragState() {
  document.querySelectorAll('.dragging, .drag-over').forEach((el) => {
    el.classList.remove('dragging', 'drag-over')
  })
}

function reorder(dragKey, dropKey) {
  const arr = draft.value.filter((k) => k !== dragKey)
  const to = arr.indexOf(dropKey)
  if (to < 0) return
  arr.splice(to, 0, dragKey)
  draft.value = arr
}

watch(() => ui.dialogStates.filterOrder, (val) => {
  if (val) {
    loadDraft()
  }
}, { flush: 'post' })
</script>

<style scoped>
.hint-text {
  margin: 0 0 12px;
  color: var(--muted);
  font-size: 0.85rem;
}

.sortable-list {
  list-style: none;
  margin: 0;
  padding: 0;
  max-height: 420px;
  overflow-y: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
}

.sortable-list li {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  transition: background 0.15s;
}

.sortable-list li:last-child { border-bottom: none; }

.sortable-list li.dragging { opacity: 0.45; }
.sortable-list li.drag-over {
  background: var(--primary-light);
  box-shadow: inset 0 0 0 2px var(--primary);
}

.drag-handle {
  flex-shrink: 0;
  width: 1.4rem;
  color: var(--muted);
  font-size: 1.1rem;
  cursor: grab;
  user-select: none;
  text-align: center;
}

.rank-label {
  display: flex;
  align-items: center;
  gap: 4px;
  color: var(--muted);
  font-size: 0.78rem;
}

.rank-input {
  width: 3.2rem;
  padding: 4px 6px;
  text-align: center;
  font-size: 0.88rem;
}

.item-label {
  flex: 1;
  font-size: 0.9rem;
}
</style>
