<template>
  <div class="sidebar-inner">
    <div class="sidebar-header">
      <h2 class="sidebar-logo">漏洞管理系统</h2>
      <button
        v-if="canEdit"
        class="btn primary sm sidebar-init-btn"
        @click="ui.openDialog('initSystem')"
      >
        + 初始化新系统
      </button>
    </div>

    <div class="sidebar-systems" v-if="systems.list.length">
      <div
        v-for="group in systems.groupedSystems"
        :key="group.platform_slug || '__generic__'"
        class="platform-group"
      >
        <div class="platform-group-head" @click="toggleGroup(group.platform_slug || '__generic__')">
          <span class="platform-icon">{{ group.icon }}</span>
          <span class="platform-name">{{ group.platform_name }}</span>
          <span class="platform-count">{{ group.systems.length }} 个</span>
          <span class="platform-arrow" :class="{ collapsed: isCollapsed(group.platform_slug || '__generic__') }">▼</span>
        </div>
        <div v-if="!isCollapsed(group.platform_slug || '__generic__')" class="platform-group-body">
          <div
            v-for="sys in group.systems"
            :key="sys.slug"
            class="system-card"
            :class="{ active: sys.slug === systems.currentSlug }"
            @click="systems.selectSystem(sys.slug)"
          >
            <div class="system-card-name">{{ sys.display_name }}</div>
            <div class="system-card-meta">
              <span>{{ (sys.row_count || 0).toLocaleString() }} 条</span>
              <span>{{ sys.init_filename || '-' }}</span>
            </div>
            <code class="system-card-table">{{ sys.physical_table }}</code>
          </div>
        </div>
      </div>
    </div>

    <div v-else class="sidebar-empty">
      <p>暂无系统</p>
      <p class="muted text-sm">点击上方按钮导入</p>
    </div>

    <div class="sidebar-footer">
      <div class="sidebar-user">
        <span class="user-avatar">{{ auth.username?.charAt(0)?.toUpperCase() }}</span>
        <div>
          <div class="user-name">{{ auth.username }}</div>
          <div class="user-role">{{ auth.role }}</div>
        </div>
      </div>
      <button class="btn ghost sm" @click="handleLogout">退出</button>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { useSystemsStore } from '@/stores/systems'
import { useUiStore } from '@/stores/ui'
import { useRole } from '@/composables/useRole'

const router = useRouter()
const auth = useAuthStore()
const systems = useSystemsStore()
const ui = useUiStore()
const { canEdit } = useRole()

const collapsedGroups = ref({})

function toggleGroup(key) {
  collapsedGroups.value[key] = !collapsedGroups.value[key]
}

function isCollapsed(key) {
  return !!collapsedGroups.value[key]
}

function handleLogout() {
  auth.logout()
  router.push('/login')
}

onMounted(async () => {
  await systems.fetchAll()
  const prevSlug = systems.current?.slug || localStorage.getItem('currentSystemSlug') || ''
  if (prevSlug && systems.list.some((s) => s.slug === prevSlug)) {
    await systems.selectSystem(prevSlug)
  } else if (systems.list.length === 1) {
    await systems.selectSystem(systems.list[0].slug)
  }
})
</script>

<style scoped>
.sidebar-inner {
  display: flex;
  flex-direction: column;
  height: 100%;
}

.sidebar-header {
  padding: 20px 16px 16px;
  border-bottom: 1px solid var(--border);
}

.sidebar-logo {
  margin: 0 0 12px;
  font-size: 1.15rem;
  font-weight: 700;
  color: var(--text);
}

.sidebar-init-btn {
  width: 100%;
  justify-content: center;
}

.sidebar-systems {
  flex: 1;
  overflow-y: auto;
  padding: 8px 0;
}

.sidebar-empty {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  color: var(--muted);
  padding: 24px;
  text-align: center;
}

.sidebar-empty p { margin: 4px 0; }

.platform-group { margin-bottom: 2px; }

.platform-group-head {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 16px;
  cursor: pointer;
  user-select: none;
  font-size: 0.82rem;
  color: var(--muted);
  transition: background 0.15s;
}

.platform-group-head:hover { background: var(--surface2); }

.platform-icon { font-size: 1rem; width: 20px; text-align: center; flex-shrink: 0; }
.platform-name { font-weight: 600; flex: 1; color: var(--text-secondary); }
.platform-count { font-size: 0.75rem; }

.platform-arrow {
  font-size: 0.65rem;
  transition: transform 0.2s;
}

.platform-arrow.collapsed { transform: rotate(-90deg); }

.platform-group-body {
  padding: 4px 8px;
}

.system-card {
  padding: 10px 12px;
  margin-bottom: 4px;
  border-radius: 8px;
  cursor: pointer;
  transition: background 0.15s, box-shadow 0.1s;
  border: 1px solid transparent;
}

.system-card:hover {
  background: var(--surface2);
  border-color: var(--border);
}

.system-card.active {
  background: var(--primary-light);
  border-color: var(--primary);
  box-shadow: 0 0 0 1px rgba(37, 99, 235, 0.2);
}

.system-card-name {
  font-size: 0.88rem;
  font-weight: 600;
  color: var(--text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-bottom: 4px;
}

.system-card-meta {
  display: flex;
  gap: 10px;
  font-size: 0.73rem;
  color: var(--muted);
  margin-bottom: 4px;
}

.system-card-table {
  font-size: 0.7rem;
  padding: 2px 6px;
  background: var(--bg);
  border-radius: 4px;
}

.sidebar-footer {
  padding: 14px 16px;
  border-top: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.sidebar-user {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.user-avatar {
  width: 34px;
  height: 34px;
  border-radius: 50%;
  background: var(--primary);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 600;
  font-size: 0.9rem;
  flex-shrink: 0;
}

.user-name { font-size: 0.85rem; font-weight: 500; color: var(--text); }
.user-role { font-size: 0.75rem; color: var(--muted); }
</style>
