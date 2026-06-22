import { apiRequest } from './client'

export function fetchSystems() {
  return apiRequest('/api/systems')
}

export function fetchSystem(slug) {
  return apiRequest(`/api/systems/${slug}`)
}

export function initSystem(displayName, tableName, platformSlug, file) {
  const params = new URLSearchParams({ display_name: displayName, table_name: tableName })
  if (platformSlug) params.set('platform_slug', platformSlug)
  const fd = new FormData()
  fd.append('file', file)
  return apiRequest(`/api/systems/init?${params}`, { method: 'POST', body: fd })
}

export function deleteSystem(slug) {
  return apiRequest(`/api/systems/${slug}`, { method: 'DELETE' })
}

export function saveFilterOrder(slug, mode, order) {
  return apiRequest(`/api/systems/${slug}/filter-order`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, order }),
  })
}

export function addColumn(slug, label) {
  return apiRequest(`/api/systems/${slug}/columns`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label }),
  })
}

export function fetchExportColumns(slug) {
  return apiRequest(`/api/systems/${slug}/export-columns`)
}

export function fetchExportCount(slug, params) {
  return apiRequest(`/api/systems/${slug}/export-count?${params}`)
}

export function exportExcel(slug, params, fields) {
  return apiRequest(`/api/systems/${slug}/export?${params}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields }),
  })
}
