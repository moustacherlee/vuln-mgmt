import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { useSystemsStore } from '@/stores/systems'
import { useUiStore } from '@/stores/ui'
import * as recordsApi from '@/api/records'
import * as filterApi from '@/api/filterOptions'
import * as statsApi from '@/api/stats'

export const useRecordsStore = defineStore('records', () => {
  const systems = useSystemsStore()
  const ui = useUiStore()

  const items = ref([])
  const total = ref(0)
  const page = ref(0)
  const limit = 20
  const scope = ref('active')
  const filters = ref({})
  const filterOptions = ref({})
  const statusOptions = ref([])
  const stats = ref(null)
  const reconcile = ref(null)
  const editingId = ref(null)

  const SCOPE_LABELS = { active: '仍关注', history: '历史留存', all: '全部' }

  const columns = computed(() => {
    if (!systems.current) return []
    const cols = systems.current.all_columns || systems.current.columns || []
    return cols.map((c) => ({
      key: c.key,
      label: c.label,
      meta: !!c.meta,
      readonly: !!c.readonly,
    }))
  })

  const filterOrder = computed(() => {
    const fo = systems.current?.filter_order || {}
    const mode = ui.mode === 'scanner' ? 'scanner' : 'system'
    return Array.isArray(fo[mode]) ? fo[mode] : []
  })

  const filterColumns = computed(() => {
    const cols = columns.value
    if (!filterOrder.value.length) return cols
    const rank = Object.fromEntries(filterOrder.value.map((k, i) => [k, i]))
    return cols
      .map((c, i) => ({ c, i }))
      .sort((a, b) => {
        const ra = rank[a.c.key]; const rb = rank[b.c.key]
        if (ra != null && rb != null) return ra - rb
        if (ra != null) return -1
        if (rb != null) return 1
        return a.i - b.i
      })
      .map(({ c }) => c)
  })

  const scopeLabel = computed(() => SCOPE_LABELS[scope.value] || scope.value)

  function buildParams() {
    const params = new URLSearchParams()
    params.set('scope', scope.value)
    Object.entries(filters.value).forEach(([k, v]) => {
      if (v && String(v).trim()) params.set(`f_${k}`, String(v).trim())
    })
    return params
  }

  function buildTableParams() {
    const params = buildParams()
    params.set('skip', page.value * limit)
    params.set('limit', limit)
    return params
  }

  async function fetchStats() {
    if (!systems.current) return
    try {
      ;[stats.value, reconcile.value] = await Promise.all([
        statsApi.fetchSystemStats(systems.current.slug),
        statsApi.fetchSystemReconcile(systems.current.slug),
      ])
    } catch (_) {
      stats.value = null; reconcile.value = null
    }
  }

  async function fetchStatusOptions() {
    if (!systems.current) return
    try {
      const data = await filterApi.fetchStatusOptions(systems.current.slug)
      statusOptions.value = data.options || []
    } catch (_) {
      statusOptions.value = ['Open', '新增的', 'Closed', '例外的']
    }
  }

  async function fetchFilterOptions(columnKey) {
    if (!systems.current) return
    const params = buildParams()
    params.set('column', columnKey)
    try {
      const data = await filterApi.fetchSystemFilterOptions(systems.current.slug, columnKey, buildParams())
      filterOptions.value[columnKey] = data.options || []
    } catch (_) {
      filterOptions.value[columnKey] = []
    }
  }

  async function fetchAllFilterOptions() {
    if (!systems.current) return
    filterOptions.value = {}
    await Promise.all(
      filterColumns.value.map(async (c) => {
        const params = buildParams()
        params.set('column', c.key)
        try {
          const data = await filterApi.fetchSystemFilterOptions(systems.current.slug, c.key, buildParams())
          filterOptions.value[c.key] = data.options || []
        } catch (_) {
          filterOptions.value[c.key] = []
        }
      })
    )
  }

  async function fetchTable() {
    if (!systems.current) return
    const params = buildTableParams()
    try {
      const data = await recordsApi.fetchRecords(systems.current.slug, params)
      total.value = data.total
      items.value = data.items
    } catch (err) {
      items.value = []
      total.value = 0
      throw err
    }
  }

  async function refreshTable() {
    await fetchAllFilterOptions()
    await fetchTable()
  }

  function setScope(newScope) {
    scope.value = newScope
    page.value = 0
    refreshTable()
  }

  function setFilter(key, value) {
    if (value == null || value === '' || value === '-') return
    filters.value = { ...filters.value, [key]: String(value).trim() }
    page.value = 0
    refreshTable()
  }

  function removeFilter(key) {
    const newFilters = { ...filters.value }
    delete newFilters[key]
    filters.value = newFilters
    page.value = 0
    refreshTable()
  }

  function clearFilters() {
    filters.value = {}
    page.value = 0
    refreshTable()
  }

  function nextPage() {
    const pages = Math.max(1, Math.ceil(total.value / limit))
    if (page.value < pages - 1) {
      page.value++
      fetchTable()
    }
  }

  function prevPage() {
    if (page.value > 0) {
      page.value--
      fetchTable()
    }
  }

  async function saveRecord(data) {
    if (!systems.current) return
    if (editingId.value) {
      await recordsApi.updateRecord(systems.current.slug, editingId.value, data)
    } else {
      await recordsApi.createRecord(systems.current.slug, data)
    }
    await systems.refreshCurrent()
    await systems.fetchAll()
    await refreshTable()
  }

  async function deleteRecord(id) {
    if (!systems.current) return
    await recordsApi.deleteRecord(systems.current.slug, id)
    await systems.refreshCurrent()
    await systems.fetchAll()
    await refreshTable()
  }

  const totalPages = computed(() => Math.max(1, Math.ceil(total.value / limit)))

  return {
    items, total, page, limit, scope, filters, filterOptions, statusOptions,
    stats, reconcile, editingId,
    columns, filterColumns, filterOrder, scopeLabel, totalPages,
    fetchStats, fetchStatusOptions, fetchFilterOptions, fetchAllFilterOptions,
    fetchTable, refreshTable,
    setScope, setFilter, removeFilter, clearFilters,
    nextPage, prevPage,
    saveRecord, deleteRecord,
    buildParams, buildTableParams,
  }
})
