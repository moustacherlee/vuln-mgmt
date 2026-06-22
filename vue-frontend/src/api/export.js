import { apiRequest, apiRequestBlob } from './client'

export function fetchExportTemplates(slug) {
  return apiRequest(`/api/systems/${slug}/export-templates`)
}

export function createExportTemplate(slug, data) {
  return apiRequest(`/api/systems/${slug}/export-templates`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  })
}

export function deleteExportTemplate(slug, templateId) {
  return apiRequest(`/api/systems/${slug}/export-templates/${templateId}`, {
    method: 'DELETE',
  })
}

export function setDefaultExportTemplate(slug, templateId) {
  return apiRequest(`/api/systems/${slug}/export-templates/${templateId}/default`, {
    method: 'POST',
  })
}

export function downloadExport(slug, params, fields) {
  return apiRequestBlob(`/api/systems/${slug}/export?${params}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields }),
  })
}
