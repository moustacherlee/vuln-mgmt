import { apiRequest } from './client'

export function fetchStats() {
  return apiRequest('/api/stats')
}

export function fetchReconcile() {
  return apiRequest('/api/reconcile')
}

export function fetchSystemStats(slug) {
  return apiRequest(`/api/systems/${slug}/stats`)
}

export function fetchSystemReconcile(slug) {
  return apiRequest(`/api/systems/${slug}/reconcile`)
}
