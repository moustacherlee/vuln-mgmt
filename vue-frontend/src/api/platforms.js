import { apiRequest } from './client'

export function fetchPlatforms() {
  return apiRequest('/api/platforms')
}
