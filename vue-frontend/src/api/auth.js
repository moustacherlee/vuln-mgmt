import { apiRequest } from './client'

export function login(username, password) {
  return apiRequest('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
}

export function me() {
  return apiRequest('/api/auth/me')
}
