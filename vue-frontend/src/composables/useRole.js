import { computed } from 'vue'
import { useAuthStore } from '@/stores/auth'

export function useRole() {
  const auth = useAuthStore()
  return {
    canEdit: computed(() => ['admin', 'editor'].includes(auth.role)),
    canDelete: computed(() => auth.role === 'admin'),
    role: computed(() => auth.role),
  }
}
