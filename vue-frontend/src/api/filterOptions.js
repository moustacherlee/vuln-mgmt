import { apiRequest } from './client'

export function fetchFilterOptions(params) {
  return apiRequest(`/api/filter-options?${params}`)
}

export function fetchSystemFilterOptions(slug, column, params) {
  return apiRequest(`/api/systems/${slug}/filter-options?column=${column}&${params}`)
}

export function fetchStatusOptions(slug) {
  return apiRequest(`/api/systems/${slug}/status-options`)
}

export function fetchGlobalStatusOptions() {
  return apiRequest('/api/status-options')
}
