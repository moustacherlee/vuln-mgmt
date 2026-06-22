import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import * as sysApi from '@/api/systems'
import * as platformApi from '@/api/platforms'

const PLATFORM_ICONS = {
  wiz_findings: '🔮',
  aliyun_security_center: '🛡️',
}

export const useSystemsStore = defineStore('systems', () => {
  const list = ref([])
  const current = ref(null)
  const platforms = ref([])
  const loading = ref(false)

  const groupedSystems = computed(() => {
    const groups = {}
    for (const s of list.value) {
      const key = s.platform_slug || '__generic__'
      if (!groups[key]) {
        groups[key] = {
          platform_slug: s.platform_slug,
          platform_name: s.platform_name || '通用（未绑定平台）',
          icon: PLATFORM_ICONS[s.platform_slug] || '📋',
          systems: [],
        }
      }
      groups[key].systems.push(s)
    }
    return Object.values(groups).sort((a, b) => {
      if (!a.platform_slug && b.platform_slug) return 1
      if (a.platform_slug && !b.platform_slug) return -1
      return (a.platform_name || '').localeCompare(b.platform_name || '')
    })
  })

  const currentSlug = computed(() => current.value?.slug || '')

  async function fetchAll() {
    loading.value = true
    try {
      list.value = await sysApi.fetchSystems()
    } finally {
      loading.value = false
    }
  }

  async function selectSystem(slug) {
    if (!slug) return
    current.value = await sysApi.fetchSystem(slug)
    localStorage.setItem('currentSystemSlug', slug)
  }

  async function initSystem(displayName, tableName, platformSlug, file) {
    const result = await sysApi.initSystem(displayName, tableName, platformSlug, file)
    localStorage.setItem('currentSystemSlug', result.system.slug)
    await fetchAll()
    await selectSystem(result.system.slug)
    return result
  }

  async function deleteCurrentSystem() {
    if (!current.value) return
    await sysApi.deleteSystem(current.value.slug)
    current.value = null
    localStorage.removeItem('currentSystemSlug')
    await fetchAll()
  }

  async function addColumnToCurrent(label) {
    if (!current.value) return
    await sysApi.addColumn(current.value.slug, label)
    current.value = await sysApi.fetchSystem(current.value.slug)
    await fetchAll()
  }

  async function saveFilterOrderForCurrent(mode, order) {
    if (!current.value) return
    const result = await sysApi.saveFilterOrder(current.value.slug, mode, order)
    current.value = { ...current.value, filter_order: result }
    return result
  }

  async function refreshCurrent() {
    if (!current.value) return
    current.value = await sysApi.fetchSystem(current.value.slug)
  }

  async function fetchPlatforms() {
    try {
      platforms.value = await platformApi.fetchPlatforms()
    } catch (_) {
      platforms.value = []
    }
  }

  return {
    list, current, platforms, loading,
    groupedSystems, currentSlug,
    fetchAll, selectSystem, initSystem, deleteCurrentSystem,
    addColumnToCurrent, saveFilterOrderForCurrent, refreshCurrent,
    fetchPlatforms,
  }
})
