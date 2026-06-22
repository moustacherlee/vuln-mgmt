import { apiRequest } from './client'

export function importFile(slug, file) {
  const fd = new FormData()
  fd.append('file', file)
  return apiRequest(`/api/systems/${slug}/import`, { method: 'POST', body: fd })
}

export function fetchImportStatus(batchId) {
  return apiRequest(`/api/import/${batchId}`)
}

export function reportImport(slug, file) {
  const fd = new FormData()
  fd.append('file', file)
  return apiRequest(`/api/systems/${slug}/report-import`, { method: 'POST', body: fd })
}
