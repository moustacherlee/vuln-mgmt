const BASE = ''

function getToken() {
  return localStorage.getItem('token') || ''
}

function handle401() {
  localStorage.clear()
  // Use location.replace to avoid keeping the SPA route in history
  location.replace('/login')
}

export async function apiRequest(path, options = {}) {
  const headers = {
    Authorization: `Bearer ${getToken()}`,
    ...options.headers,
  }

  // Don't set Content-Type for FormData (browser sets with boundary)
  if (options.body instanceof FormData) {
    delete headers['Content-Type']
  }

  const res = await fetch(`${BASE}${path}`, { ...options, headers })

  if (res.status === 401) {
    handle401()
    throw new Error('登录已过期，请重新登录')
  }

  if (!res.ok) {
    let msg = res.statusText
    try {
      const err = await res.json()
      msg = err.detail || JSON.stringify(err)
    } catch (_) {}
    throw new Error(msg)
  }

  if (res.status === 204) return null
  return res.json()
}

export async function apiRequestBlob(path, options = {}) {
  const headers = {
    Authorization: `Bearer ${getToken()}`,
    ...options.headers,
  }

  if (options.body instanceof FormData) {
    delete headers['Content-Type']
  }

  const res = await fetch(`${BASE}${path}`, { ...options, headers })

  if (res.status === 401) {
    handle401()
    throw new Error('登录已过期，请重新登录')
  }

  if (!res.ok) {
    let msg = res.statusText
    try {
      const err = await res.json()
      msg = err.detail || JSON.stringify(err)
    } catch (_) {}
    throw new Error(msg)
  }

  const blob = await res.blob()
  return { blob, headers: res.headers }
}
