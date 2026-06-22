import { apiRequest } from './client'

export function fetchRecords(slug, params) {
  return apiRequest(`/api/systems/${slug}/records?${params}`)
}

export function fetchRecord(slug, id) {
  return apiRequest(`/api/systems/${slug}/records/${id}`)
}

export function createRecord(slug, data) {
  return apiRequest(`/api/systems/${slug}/records`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ data }),
  })
}

export function updateRecord(slug, id, data) {
  return apiRequest(`/api/systems/${slug}/records/${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ data }),
  })
}

export function deleteRecord(slug, id) {
  return apiRequest(`/api/systems/${slug}/records/${id}`, { method: 'DELETE' })
}
