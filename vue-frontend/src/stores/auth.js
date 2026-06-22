import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { login as apiLogin } from '@/api/auth'

export const useAuthStore = defineStore('auth', () => {
  const token = ref(localStorage.getItem('token') || '')
  const username = ref(localStorage.getItem('username') || '')
  const role = ref(localStorage.getItem('role') || 'viewer')

  const isAuthenticated = computed(() => !!token.value)
  const canEdit = computed(() => ['admin', 'editor'].includes(role.value))
  const canDelete = computed(() => role.value === 'admin')

  function checkAuth() {
    token.value = localStorage.getItem('token') || ''
    username.value = localStorage.getItem('username') || ''
    role.value = localStorage.getItem('role') || 'viewer'
  }

  async function login(usernameInput, password) {
    const data = await apiLogin(usernameInput, password)
    token.value = data.access_token
    username.value = data.username
    role.value = data.role
    localStorage.setItem('token', data.access_token)
    localStorage.setItem('username', data.username)
    localStorage.setItem('role', data.role)
  }

  function logout() {
    token.value = ''
    username.value = ''
    role.value = 'viewer'
    localStorage.clear()
  }

  return { token, username, role, isAuthenticated, canEdit, canDelete, checkAuth, login, logout }
})
