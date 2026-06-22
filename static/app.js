const state = {
  page: 0,
  limit: 20,
  total: 0,
  scope: "active",
  statusOptions: [],
  customFields: [],
  editingId: null,
  filters: {},
  filterOptions: {},
  filterReloadTimer: null,
  role: localStorage.getItem("role") || "viewer",
  mode: "system",
  systems: [],
  currentSystem: null,
  sysPage: 0,
  sysTotal: 0,
  sysFilters: {},
  sysFilterOptions: {},
  sysFilterReloadTimer: null,
  sysEditingId: null,
  sysScope: "active",
  exportColumns: [],
  exportTemplates: [],
  sysStatusOptions: [],
  exportUseScope: "active",
  filterOrderDraft: [],
  filterOrderDragKey: null,
  exportFieldOrder: [],
  exportFieldOrderDragKey: null,
};

const SCOPE_LABELS = { active: "仍关注", history: "历史留存", all: "全部" };

const EXPORT_TEMPLATES_STORAGE = "vulnExportTemplates"; // 仅用于一次性迁移到服务端

const FILTER_CONFIG = [
  { key: "source_vuln_id", label: "漏洞ID" },
  { key: "cve_base", label: "CVE" },
  { key: "container_name", label: "容器名称" },
  { key: "software", label: "软件" },
  { key: "image_name", label: "镜像" },
  { key: "status", label: "状态" },
  { key: "asset_ip", label: "资产IP" },
  { key: "cluster_name", label: "集群" },
  { key: "namespace", label: "命名空间" },
  { key: "assignee", label: "负责人" },
  { key: "priority", label: "优先级" },
  { key: "vuln_name", label: "漏洞名称" },
  { key: "remark", label: "备注" },
];

const BASE_TABLE_COLS = [
  { key: "source_vuln_id", label: "漏洞ID", filterKey: "source_vuln_id" },
  { key: "cve_base", label: "CVE", filterKey: "cve_base", ellipsis: true },
  { key: "container_name", label: "容器", filterKey: "container_name" },
  { key: "software", label: "软件", filterKey: "software", ellipsis: true },
  { key: "image_name", label: "镜像", filterKey: "image_name", ellipsis: true },
  { key: "status", label: "状态", filterKey: "status", badge: true },
  { key: "assignee", label: "负责人" },
  { key: "priority", label: "优先级" },
  { key: "last_seen_at", label: "最近扫描" },
  { key: "remark", label: "备注", ellipsis: true },
];

const SCAN_INFO_FIELDS = [
  { key: "source_vuln_id", label: "漏洞ID" },
  { key: "cve_base", label: "CVE" },
  { key: "cve_number", label: "CVE编号" },
  { key: "vuln_name", label: "漏洞名称" },
  { key: "container_name", label: "容器名称" },
  { key: "software", label: "软件" },
  { key: "image_name", label: "镜像" },
  { key: "asset_ip", label: "资产IP" },
  { key: "cluster_name", label: "集群" },
  { key: "namespace", label: "命名空间" },
  { key: "last_seen_at", label: "最近扫描" },
  { key: "first_seen_at", label: "首次发现" },
];

const $ = (sel) => document.querySelector(sel);

function authHeaders(extra = {}) {
  const token = localStorage.getItem("token");
  return { Authorization: `Bearer ${token}`, ...extra };
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { ...authHeaders(), ...(options.headers || {}) },
  });
  if (res.status === 401) {
    localStorage.clear();
    location.href = "/login";
    throw new Error("登录已过期，请重新登录");
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const err = await res.json();
      msg = err.detail || JSON.stringify(err);
    } catch (_) {}
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return res.json();
}

function showToast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 2800);
}

function badgeClass(status) {
  if (status === "新增的" || status === "新开漏洞") return "new";
  if (status === "Closed") return "closed";
  if (["例外的", "已忽略"].includes(status)) return "fixed";
  return "open";
}

function esc(s) {
  if (s == null) return "";
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function isHistoricalStatus(status) {
  return ["Closed", "例外的", "已忽略"].includes(status);
}

function canEdit() {
  return ["admin", "editor"].includes(state.role);
}

function canDelete() {
  return state.role === "admin";
}

function getFilterConfig() {
  const custom = state.customFields
    .filter((f) => f.show_in_filter)
    .map((f) => ({
      key: `cf_${f.field_key}`,
      label: f.label,
    }));
  return FILTER_CONFIG.concat(custom);
}

function getTableColumns() {
  const cols = BASE_TABLE_COLS.slice();
  state.customFields
    .filter((f) => f.show_in_table)
    .forEach((f) => {
      cols.push({
        key: `cf_${f.field_key}`,
        label: f.label,
        custom: true,
        fieldKey: f.field_key,
        filterKey: `cf_${f.field_key}`,
        ellipsis: true,
      });
    });
  return cols;
}

function buildFilterParams() {
  const params = new URLSearchParams();
  params.set("scope", state.scope);
  Object.entries(state.filters).forEach(([k, v]) => {
    if (v && String(v).trim()) params.set(k, String(v).trim());
  });
  return params;
}

function getFilterLabel(key) {
  return getFilterConfig().find((f) => f.key === key)?.label || key;
}

function renderTableHead() {
  const cols = getTableColumns();
  const actionCol = canEdit() || canDelete() ? "<th>操作</th>" : "";
  $("#tableHead").innerHTML = `<tr>${cols.map((c) => `<th>${esc(c.label)}</th>`).join("")}${actionCol}</tr>`;
}

function filterOptionsForKey(key, query) {
  const opts = state.filterOptions[key] || [];
  const q = (query || "").trim().toLowerCase();
  if (!q) return opts;
  return opts.filter((o) => String(o).toLowerCase().includes(q));
}

function renderFilterGrid() {
  const grid = $("#filterGrid");
  const focusedKey = document.activeElement?.dataset?.key;
  const selStart = document.activeElement?.selectionStart;
  const selEnd = document.activeElement?.selectionEnd;

  grid.innerHTML = getFilterConfig()
    .map((cfg) => {
      const val = state.filters[cfg.key] || "";
      return `<div class="filter-item filter-combobox" data-key="${esc(cfg.key)}">
        <label>${esc(cfg.label)}</label>
        <div class="combobox-wrap">
          <input type="text" class="combobox-input" data-key="${esc(cfg.key)}" value="${esc(val)}" placeholder="输入或选择" autocomplete="off" />
          <button type="button" class="combobox-toggle" tabindex="-1" aria-label="展开选项">▾</button>
          <ul class="combobox-dropdown hidden"></ul>
        </div>
      </div>`;
    })
    .join("");

  initFilterComboboxEvents();

  if (focusedKey) {
    const inp = grid.querySelector(`.combobox-input[data-key="${CSS.escape(focusedKey)}"]`);
    if (inp) {
      inp.focus();
      if (selStart != null && selEnd != null) inp.setSelectionRange(selStart, selEnd);
    }
  }
}

function updateComboboxDropdown(key, input, dropdown) {
  const items = filterOptionsForKey(key, input.value);
  dropdown.innerHTML = items.length
    ? items
        .map(
          (o) =>
            `<li class="combobox-option" data-value="${esc(o)}">${esc(o)}</li>`
        )
        .join("")
    : '<li class="combobox-empty">无匹配项</li>';
}

function closeAllComboboxDropdowns(except) {
  document.querySelectorAll(".combobox-dropdown").forEach((el) => {
    if (el !== except) el.classList.add("hidden");
  });
}

function applyComboboxFilter(key, val) {
  const trimmed = val.trim();
  if (trimmed) state.filters[key] = trimmed;
  else delete state.filters[key];
  state.page = 0;
  refreshFiltersAndTable();
}

function initFilterComboboxEvents() {
  if (state.filterComboboxBound) return;
  state.filterComboboxBound = true;
  const grid = $("#filterGrid");

  document.addEventListener("click", (e) => {
    if (!e.target.closest(".filter-combobox")) closeAllComboboxDropdowns();
  });

  grid.addEventListener("click", (e) => {
    const toggle = e.target.closest(".combobox-toggle");
    if (!toggle) return;
    e.stopPropagation();
    const box = toggle.closest(".filter-combobox");
    const dropdown = box.querySelector(".combobox-dropdown");
    const input = box.querySelector(".combobox-input");
    if (dropdown.classList.contains("hidden")) {
      updateComboboxDropdown(box.dataset.key, input, dropdown);
      closeAllComboboxDropdowns(dropdown);
      dropdown.classList.remove("hidden");
    } else {
      dropdown.classList.add("hidden");
    }
  });

  grid.addEventListener("mousedown", (e) => {
    const opt = e.target.closest(".combobox-option");
    if (!opt) return;
    e.preventDefault();
    const box = opt.closest(".filter-combobox");
    const input = box.querySelector(".combobox-input");
    input.value = opt.dataset.value;
    box.querySelector(".combobox-dropdown").classList.add("hidden");
    applyComboboxFilter(box.dataset.key, opt.dataset.value);
  });

  grid.addEventListener("focusin", (e) => {
    if (!e.target.classList.contains("combobox-input")) return;
    const box = e.target.closest(".filter-combobox");
    const dropdown = box.querySelector(".combobox-dropdown");
    updateComboboxDropdown(box.dataset.key, e.target, dropdown);
    closeAllComboboxDropdowns(dropdown);
    dropdown.classList.remove("hidden");
  });

  grid.addEventListener("input", (e) => {
    if (!e.target.classList.contains("combobox-input")) return;
    const box = e.target.closest(".filter-combobox");
    const key = box.dataset.key;
    const dropdown = box.querySelector(".combobox-dropdown");
    updateComboboxDropdown(key, e.target, dropdown);
    closeAllComboboxDropdowns(dropdown);
    dropdown.classList.remove("hidden");
    clearTimeout(state.filterReloadTimer);
    state.filterReloadTimer = setTimeout(() => {
      const val = e.target.value.trim();
      if (val) state.filters[key] = val;
      else delete state.filters[key];
      state.page = 0;
      refreshFiltersAndTable();
    }, 400);
  });

  grid.addEventListener("keydown", (e) => {
    if (!e.target.classList.contains("combobox-input")) return;
    const box = e.target.closest(".filter-combobox");
    const key = box.dataset.key;
    const dropdown = box.querySelector(".combobox-dropdown");
    if (e.key === "Escape") dropdown.classList.add("hidden");
    if (e.key === "Enter") {
      e.preventDefault();
      dropdown.classList.add("hidden");
      clearTimeout(state.filterReloadTimer);
      applyComboboxFilter(key, e.target.value);
    }
  });
}

function renderActiveTags() {
  const box = $("#activeFilterTags");
  const entries = Object.entries(state.filters).filter(([, v]) => v && String(v).trim());
  box.innerHTML = entries.length
    ? entries.map(([k, v]) => `<span class="filter-tag">${esc(getFilterLabel(k))}: ${esc(v)} <button type="button" data-remove="${k}">×</button></span>`).join("")
    : "";
  box.querySelectorAll("[data-remove]").forEach((btn) => {
    btn.addEventListener("click", () => {
      delete state.filters[btn.dataset.remove];
      state.page = 0;
      refreshFiltersAndTable();
    });
  });
}

function setFilter(key, value) {
  if (value == null || value === "" || value === "-") return;
  state.filters[key] = String(value).trim();
  state.page = 0;
  refreshFiltersAndTable();
}

function clearFilters() {
  state.filters = {};
  state.page = 0;
  refreshFiltersAndTable();
}

function setScope(scope) {
  state.scope = scope;
  state.page = 0;
  $("#scopeHint").textContent = SCOPE_LABELS[scope];
  document.querySelectorAll(".scope-tab").forEach((tab) => {
    tab.classList.toggle("active", tab.dataset.scope === scope);
  });
  refreshFiltersAndTable();
}

async function loadCustomFields() {
  state.customFields = await api("/api/custom-fields");
  renderTableHead();
}

async function loadFilterOptions() {
  const params = buildFilterParams();
  const data = await api(`/api/filter-options?${params}`);
  state.filterOptions = data.options || {};
}

async function refreshFiltersAndTable() {
  await loadFilterOptions();
  renderFilterGrid();
  renderActiveTags();
  await loadTable();
}

async function loadStatusOptions() {
  const data = await api("/api/status-options");
  state.statusOptions = data.options;
  const dl = $("#statusDatalist");
  dl.innerHTML = data.options.map((opt) => `<option value="${esc(opt)}"></option>`).join("");
}

async function loadStats() {
  const [data, recon] = await Promise.all([api("/api/stats"), api("/api/reconcile")]);
  const grid = $("#statsGrid");
  const cards = [];

  if (recon.platform_count_a != null) {
    cards.push({
      label: recon.reconcile_ok ? "对账 A=B ✓" : "对账 A≠B ✗",
      value: `A ${recon.platform_count_a} · B ${recon.ledger_count_b}`,
      title: recon.reconcile_message,
      highlight: true,
      reconcileFail: recon.reconcile_ok === false,
    });
  } else {
    cards.push({
      label: "台账 B（待对账）",
      value: recon.ledger_count_b,
      title: recon.reconcile_message,
      highlight: true,
    });
  }

  cards.push(
    { label: "仍关注", value: data.active_total, scope: "active", highlight: true },
    { label: "新增的", value: data.new_count, filter: { status: "新增的" }, highlight: true },
    { label: "人工标注", value: data.open_count, scope: "active" },
    { label: "历史留存", value: data.history_total, scope: "history" },
    { label: "全库总计", value: data.total, scope: "all" }
  );

  grid.innerHTML = cards
    .map(
      (c) => `
    <div class="stat-card ${c.highlight ? "highlight" : ""} ${c.reconcileFail ? "reconcile-fail" : ""}" data-scope="${c.scope || ""}" data-filter="${c.filter ? esc(JSON.stringify(c.filter)) : ""}" title="${esc(c.title || "")}">
      <div class="label">${esc(c.label)}</div>
      <div class="value">${esc(String(c.value))}</div>
    </div>`
    )
    .join("");
  grid.querySelectorAll(".stat-card").forEach((card) => {
    card.style.cursor = "pointer";
    card.addEventListener("click", () => {
      if (card.dataset.scope) setScope(card.dataset.scope);
      if (card.dataset.filter) {
        state.filters = JSON.parse(card.dataset.filter);
        state.page = 0;
        refreshFiltersAndTable();
      }
    });
  });
}

function renderCellValue(row, col) {
  let val;
  if (col.custom) {
    val = (row.custom_fields && row.custom_fields[col.fieldKey]) || "-";
  } else {
    val = row[col.key];
    if (val == null || val === "") val = "-";
  }

  if (col.badge && col.key === "status") {
    return `<span class="clickable-cell badge ${badgeClass(row.status)}" data-f="${col.filterKey}" data-v="${esc(row.status)}">${esc(row.status)}</span>`;
  }
  if (col.filterKey && val !== "-") {
    const cls = col.ellipsis ? "clickable-cell cell-ellipsis" : "clickable-cell";
    const title = col.ellipsis ? ` title="${esc(val)}"` : "";
    return `<span class="${cls}" data-f="${col.filterKey}" data-v="${esc(val)}"${title}>${esc(val)}</span>`;
  }
  if (col.ellipsis) {
    return `<span class="cell-ellipsis" title="${esc(val)}">${esc(val)}</span>`;
  }
  return esc(val);
}

async function loadTable() {
  const params = buildFilterParams();
  params.set("skip", state.page * state.limit);
  params.set("limit", state.limit);

  const data = await api(`/api/vulnerabilities?${params}`);
  state.total = data.total;
  $("#resultCount").textContent = `${SCOPE_LABELS[state.scope]} · 匹配 ${data.total} 条`;
  const tbody = $("#tableBody");
  const cols = getTableColumns();
  const colCount = cols.length + (canEdit() || canDelete() ? 1 : 0);

  if (!data.items.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="${colCount}">暂无匹配数据</td></tr>`;
  } else {
    tbody.innerHTML = data.items
      .map((row) => {
        const cells = cols.map((col) => `<td>${renderCellValue(row, col)}</td>`).join("");
        const actions =
          canEdit() || canDelete()
            ? `<td class="actions">
          ${canEdit() && !isHistoricalStatus(row.status) ? `<button class="btn" data-edit="${row.id}">编辑</button>` : ""}
          ${canDelete() && !isHistoricalStatus(row.status) ? `<button class="btn danger" data-del="${row.id}">删除</button>` : ""}
          ${isHistoricalStatus(row.status) ? `<span class="muted-text">历史</span>` : ""}
        </td>`
            : "";
        return `<tr>${cells}${actions}</tr>`;
      })
      .join("");
  }

  tbody.querySelectorAll(".clickable-cell[data-f]").forEach((el) => {
    el.addEventListener("click", () => setFilter(el.dataset.f, el.dataset.v));
  });
  tbody.querySelectorAll("[data-edit]").forEach((btn) => {
    btn.addEventListener("click", () => openEdit(Number(btn.dataset.edit)));
  });
  tbody.querySelectorAll("[data-del]").forEach((btn) => {
    btn.addEventListener("click", () => deleteRow(Number(btn.dataset.del)));
  });
  renderPagination();
}

function renderPagination() {
  const pages = Math.max(1, Math.ceil(state.total / state.limit));
  $("#pagination").innerHTML = `
    <button class="btn" id="prevPage" ${state.page <= 0 ? "disabled" : ""}>上一页</button>
    <span>第 ${state.page + 1} / ${pages} 页，共 ${state.total} 条</span>
    <button class="btn" id="nextPage" ${state.page >= pages - 1 ? "disabled" : ""}>下一页</button>`;
  $("#prevPage")?.addEventListener("click", () => { state.page -= 1; loadTable(); });
  $("#nextPage")?.addEventListener("click", () => { state.page += 1; loadTable(); });
}

function renderScanInfo(row) {
  $("#scanInfo").innerHTML = `
    <p class="scan-info-title">扫描数据（只读，由导入产生）</p>
    <dl class="scan-info-grid">
      ${SCAN_INFO_FIELDS.map((f) => `<dt>${esc(f.label)}</dt><dd>${esc(row[f.key] || "-")}</dd>`).join("")}
    </dl>`;
}

function renderCustomFieldInputs(values = {}) {
  const box = $("#customFieldsEdit");
  if (!state.customFields.length) {
    box.innerHTML = "";
    return;
  }
  box.innerHTML = `<p class="custom-fields-title">自定义字段</p><div class="form-grid">${state.customFields
    .map((f) => {
      const name = `cf_${f.field_key}`;
      const val = values[f.field_key] || "";
      if (f.field_type === "select") {
        const opts = ['<option value="">-</option>'].concat(
          (f.options || []).map((o) => `<option value="${esc(o)}" ${o === val ? "selected" : ""}>${esc(o)}</option>`)
        );
        return `<label>${esc(f.label)}<select name="${name}">${opts.join("")}</select></label>`;
      }
      const inputType = f.field_type === "number" ? "number" : f.field_type === "date" ? "date" : "text";
      return `<label>${esc(f.label)}<input name="${name}" type="${inputType}" value="${esc(val)}" /></label>`;
    })
    .join("")}</div>`;
}

async function openEdit(id) {
  if (!id) return;
  const row = await api(`/api/vulnerabilities/${id}`);
  if (isHistoricalStatus(row.status)) {
    return showToast("历史记录（Closed / 例外的）不可编辑");
  }
  state.editingId = id;
  const form = $("#editForm");
  form.reset();
  renderScanInfo(row);
  form.elements.status.value = row.status || "新增的";
  form.elements.assignee.value = row.assignee || "";
  form.elements.priority.value = row.priority || "";
  form.elements.remark.value = row.remark || "";
  renderCustomFieldInputs(row.custom_fields || {});
  $("#editDialog").showModal();
}

async function saveForm(e) {
  e.preventDefault();
  if (!state.editingId) return;
  const form = $("#editForm");
  const custom_fields = {};
  state.customFields.forEach((f) => {
    const el = form.elements.namedItem(`cf_${f.field_key}`);
    if (el) custom_fields[f.field_key] = el.value.trim();
  });
  const payload = {
    status: form.elements.status.value,
    assignee: form.elements.assignee.value.trim() || null,
    priority: form.elements.priority.value || null,
    remark: form.elements.remark.value.trim() || null,
    custom_fields,
  };
  try {
    await api(`/api/vulnerabilities/${state.editingId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    showToast("保存成功");
    $("#editDialog").close();
    await loadStats();
    await refreshFiltersAndTable();
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteRow(id) {
  if (!confirm("确定删除？")) return;
  try {
    await api(`/api/vulnerabilities/${id}`, { method: "DELETE" });
    showToast("已删除");
    await loadStats();
    await refreshFiltersAndTable();
  } catch (err) {
    showToast(err.message);
  }
}

function renderFieldList() {
  const box = $("#fieldList");
  if (!state.customFields.length) {
    box.innerHTML = '<p class="hint-text">尚未添加自定义字段</p>';
    return;
  }
  box.innerHTML = state.customFields
    .map(
      (f) => `
    <div class="field-item" data-id="${f.id}">
      <div class="field-item-main">
        <strong>${esc(f.label)}</strong>
        <span class="field-meta">${esc(f.field_type)} · ${f.show_in_table ? "列表" : ""}${f.show_in_table && f.show_in_filter ? " / " : ""}${f.show_in_filter ? "筛选" : ""}</span>
        ${f.field_type === "select" && f.options?.length ? `<span class="field-meta">选项: ${esc(f.options.join(", "))}</span>` : ""}
      </div>
      ${canEdit() ? `<button type="button" class="btn danger" data-del-field="${f.id}">停用</button>` : ""}
    </div>`
    )
    .join("");
  box.querySelectorAll("[data-del-field]").forEach((btn) => {
    btn.addEventListener("click", () => deleteCustomField(Number(btn.dataset.delField)));
  });
}

async function openFieldManage() {
  await loadCustomFields();
  renderFieldList();
  $("#fieldManageDialog").showModal();
}

async function addCustomField(e) {
  e.preventDefault();
  const form = e.target;
  const label = form.elements.label.value.trim();
  const field_type = form.elements.field_type.value;
  const optionsRaw = form.elements.options.value.trim();
  const options = optionsRaw ? optionsRaw.split(/[,，]/).map((s) => s.trim()).filter(Boolean) : [];
  const payload = {
    label,
    field_type,
    options: field_type === "select" ? options : null,
    show_in_table: form.elements.show_in_table.checked,
    show_in_filter: form.elements.show_in_filter.checked,
  };
  try {
    await api("/api/custom-fields", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    showToast("字段已添加");
    form.reset();
    form.elements.show_in_table.checked = true;
    form.elements.show_in_filter.checked = true;
    await loadCustomFields();
    renderFieldList();
    await refreshFiltersAndTable();
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteCustomField(id) {
  if (!confirm("停用后该字段不再显示，已有数据保留。确定？")) return;
  try {
    await api(`/api/custom-fields/${id}`, { method: "DELETE" });
    showToast("字段已停用");
    await loadCustomFields();
    renderFieldList();
    await refreshFiltersAndTable();
  } catch (err) {
    showToast(err.message);
  }
}

async function pollImport(batchId) {
  const box = $("#importResult");
  box.classList.remove("hidden");
  const timer = setInterval(async () => {
    try {
      const r = await api(`/api/import/${batchId}`);
      if (r.status === "running" || r.status === "pending") {
        box.innerHTML = `<strong>导入进行中...</strong> 文件 ${r.total_in_file} 行`;
        return;
      }
      clearInterval(timer);
      if (r.status === "failed") {
        box.innerHTML = `<strong>导入失败</strong><br>${esc(r.error_message)}`;
        return;
      }
      box.innerHTML = `
        <strong>比对完成</strong> · 目标表 <code>${esc(state.currentSystem?.physical_table || "")}</code><br>
        本次新增：<span class="emph-new">${r.new_added}</span> ·
        本次关闭：<span class="emph-closed">${r.closed}</span> ·
        仍开着不变：<span class="emph-ok">${r.unchanged}</span> ·
        扫描字段有变已写库：${r.updated ?? 0} ·
        关后又出现→新记录：${r.reopened}<br>
        平台导出 A：<strong>${r.total_in_file}</strong> ·
        库内台账 B：<strong>${r.still_active}</strong>
        ${r.reconcile_ok === true ? ' · <span class="reconcile-pass">对账 A=B ✓</span>' : ""}
        ${r.reconcile_ok === false ? ` · <span class="reconcile-fail-text">对账 A≠B（差 ${r.reconcile_diff > 0 ? "+" : ""}${r.reconcile_diff}）</span>` : ""}
        ${r.reconcile_message ? `<br><span class="reconcile-detail">${esc(r.reconcile_message)}</span>` : ""}`;
      await loadSystemStats();
      await refreshSystemTable();
    } catch (err) {
      clearInterval(timer);
      box.innerHTML = esc(err.message);
    }
  }, 1500);
}

async function doImport() {
  if (!canEdit()) return showToast("无导入权限");
  if (!state.currentSystem) return showToast("请先在上方选择要比对的系统（库内表）");
  const fileInput = $("#importFile");
  if (!fileInput.files.length) return showToast("请选择 Excel 文件");
  const fd = new FormData();
  fd.append("file", fileInput.files[0]);
  $("#importBtn").disabled = true;
  try {
    const res = await fetch(`/api/systems/${state.currentSystem.slug}/import`, {
      method: "POST",
      headers: authHeaders(),
      body: fd,
    });
    if (res.status === 401) return (location.href = "/login");
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || res.statusText);
    }
    const result = await res.json();
    showToast(`已开始导入至 ${state.currentSystem.physical_table}`);
    fileInput.value = "";
    pollImport(result.batch_id);
  } catch (err) {
    showToast(err.message);
  } finally {
    $("#importBtn").disabled = false;
  }
}

function bindEvents() {
  const on = (sel, evt, fn) => { const el = $(sel); if (el) el.addEventListener(evt, fn); };
  on("#importBtn", "click", doImport);
  on("#logoutBtn", "click", () => { localStorage.clear(); location.href = "/login"; });
  document.querySelectorAll(".scope-tab").forEach((tab) => {
    tab.addEventListener("click", () => setSysScope(tab.dataset.scope));
  });
  document.querySelectorAll(".main-tab").forEach((tab) => {
    tab.addEventListener("click", () => setMainMode(tab.dataset.mode));
  });
  on("#initSystemBtn", "click", openInitSystemDialog);
  on("#initSystemBtn2", "click", openInitSystemDialog);
  on("#initSystemForm", "submit", submitInitSystem);
  on("#closeInitDialog", "click", () => $("#initSystemDialog")?.close());
  on("#cancelInitBtn", "click", () => $("#initSystemDialog")?.close());
  on("#addRecordBtn", "click", () => openSysRecord(null));
  on("#addColumnBtn", "click", openAddColumnDialog);
  on("#addColumnForm", "submit", submitAddColumn);
  on("#closeAddColumnDialog", "click", () => $("#addColumnDialog")?.close());
  on("#cancelAddColumnBtn", "click", () => $("#addColumnDialog")?.close());
  on("#sysRecordForm", "submit", saveSysRecord);
  on("#closeSysRecordDialog", "click", () => $("#sysRecordDialog")?.close());
  on("#cancelSysRecordBtn", "click", () => $("#sysRecordDialog")?.close());
  on("#sysRefreshBtn", "click", () => { loadSystemStats(); refreshSystemTable(); });
  on("#sysClearFiltersBtn", "click", clearSysFilters);
  on("#sysFilterOrderBtn", "click", openFilterOrderDialog);
  on("#filterOrderForm", "submit", (e) => { e.preventDefault(); saveFilterOrder(); });
  on("#closeFilterOrderDialog", "click", () => $("#filterOrderDialog")?.close());
  on("#cancelFilterOrderBtn", "click", () => $("#filterOrderDialog")?.close());
  on("#resetFilterOrderBtn", "click", resetFilterOrderDraft);
  initFilterOrderDragEvents();
  on("#exportReportBtn", "click", openExportDialog);
  on("#exportReportForm", "submit", submitExport);
  on("#closeExportDialog", "click", () => $("#exportReportDialog")?.close());
  on("#cancelExportBtn", "click", () => $("#exportReportDialog")?.close());
  on("#exportSelectAllBtn", "click", () => setExportFieldChecks(true));
  on("#exportSelectNoneBtn", "click", () => setExportFieldChecks(false));
  on("#exportTemplateSelect", "change", onExportTemplateChange);
  on("#exportSaveTemplateBtn", "click", saveCurrentExportTemplate);
  on("#exportDeleteTemplateBtn", "click", deleteSelectedExportTemplate);
  on("#reportImportFile", "change", doReportImport);
  on("#deleteSystemBtn", "click", deleteCurrentSystem);
  if (!canEdit()) {
    $("#sysFilterOrderBtn")?.classList.add("hidden");
    $("#importBtn")?.classList.add("hidden");
    $("#importFile")?.classList.add("hidden");
    $("#initSystemBtn")?.classList.add("hidden");
    $("#initSystemBtn2")?.classList.add("hidden");
    $("#addRecordBtn")?.classList.add("hidden");
    $("#addColumnBtn")?.classList.add("hidden");
    $("#exportReportBtn")?.classList.add("hidden");
    $("#exportSaveTemplateBtn")?.classList.add("hidden");
    $("#exportDeleteTemplateBtn")?.classList.add("hidden");
    const rib = $("#reportImportFile");
    if (rib) rib.closest(".file-btn")?.classList.add("hidden");
    $("#deleteSystemBtn")?.classList.add("hidden");
  }
}

// ── 多系统台账 ─────────────────────────────────────────────

function setMainMode(mode) {
  state.mode = mode;
  document.querySelectorAll(".main-tab").forEach((t) => {
    t.classList.toggle("active", t.dataset.mode === mode);
  });
  $("#scannerImportPanel").classList.toggle("hidden", mode !== "scanner");
  $("#systemModeActions").classList.toggle("hidden", mode !== "system");
  if (state.currentSystem) {
    loadSystemStats();
    renderSysFilterGrid();
    refreshSystemTable();
  }
}

function setSysScope(scope) {
  state.sysScope = scope;
  state.sysPage = 0;
  $("#scopeHint").textContent = SCOPE_LABELS[scope];
  document.querySelectorAll(".scope-tab").forEach((tab) => {
    tab.classList.toggle("active", tab.dataset.scope === scope);
  });
  refreshSystemTable();
}

function renderSystemStatCards(stats, recon, mode) {
  const cards = [];
  const closedCount = stats.closed_count ?? stats.by_status?.Closed ?? 0;

  if (mode === "scanner") {
    if (recon.platform_count_a != null) {
      cards.push({
        label: recon.reconcile_ok ? "对账 A=B ✓" : "对账 A≠B ✗",
        value: `新表 ${recon.platform_count_a} · 库表 ${recon.ledger_count_b}`,
        title: recon.reconcile_message,
        highlight: true,
        reconcileFail: recon.reconcile_ok === false,
      });
    } else {
      cards.push({
        label: "对账（待导入）",
        value: `库表仍关注 ${recon.ledger_count_b}`,
        title: recon.reconcile_message,
        highlight: true,
      });
    }
  }

  cards.push(
    { label: "仍需关注", value: stats.active_total, scope: "active", highlight: true },
    { label: "新增", value: stats.new_count, scope: "active", filterKey: "_status", filterVal: "新增的" },
    { label: "关闭", value: closedCount, scope: "history" },
    { label: "总数", value: stats.total, scope: "all", highlight: true }
  );
  return cards;
}

function bindSystemStatCardClicks(grid) {
  grid.querySelectorAll(".stat-card[data-scope]").forEach((card) => {
    if (!card.dataset.scope) return;
    card.style.cursor = "pointer";
    card.addEventListener("click", () => setSysScope(card.dataset.scope));
  });
  grid.querySelectorAll(".stat-card[data-filter-key]").forEach((card) => {
    card.style.cursor = "pointer";
    card.addEventListener("click", () => {
      state.sysFilters = { [card.dataset.filterKey]: card.dataset.filterVal };
      state.sysPage = 0;
      setSysScope(card.dataset.scope || "all");
    });
  });
}

async function loadSystemStats() {
  const grid = $("#statsGrid");
  if (!state.currentSystem) {
    grid.innerHTML = "";
    return;
  }
  const [stats, recon] = await Promise.all([
    api(`/api/systems/${state.currentSystem.slug}/stats`),
    api(`/api/systems/${state.currentSystem.slug}/reconcile`),
  ]);
  const cards = renderSystemStatCards(stats, recon, state.mode);
  grid.innerHTML = cards
    .map(
      (c) => `
    <div class="stat-card ${c.highlight ? "highlight" : ""} ${c.reconcileFail ? "reconcile-fail" : ""}"
      data-scope="${c.scope || ""}"
      data-filter-key="${c.filterKey || ""}"
      data-filter-val="${c.filterVal || ""}"
      title="${esc(c.title || "")}">
      <div class="label">${esc(c.label)}</div>
      <div class="value">${esc(String(c.value))}</div>
    </div>`
    )
    .join("");
  bindSystemStatCardClicks(grid);
}

// ── 平台面板渲染 ────────────────────────────────────────────

const PLATFORM_ICONS = {
  "wiz_findings": "🔮",
  "aliyun_security_center": "🛡️",
};

function groupSystemsByPlatform() {
  const groups = {};
  for (const s of state.systems) {
    const key = s.platform_slug || "__generic__";
    if (!groups[key]) groups[key] = { platform_slug: s.platform_slug, platform_name: s.platform_name || "通用（未绑定平台）", systems: [] };
    groups[key].systems.push(s);
  }
  // 排序：有平台的优先，按名称排
  return Object.values(groups).sort((a, b) => {
    if (!a.platform_slug && b.platform_slug) return 1;
    if (a.platform_slug && !b.platform_slug) return -1;
    return (a.platform_name || "").localeCompare(b.platform_name || "");
  });
}

function renderPlatformPanels() {
  const body = $("#platformPanelsBody");
  if (!state.systems.length) {
    body.innerHTML = '<p class="hint-text">暂无系统，点击「初始化新系统」导入第一个业务系统。</p>';
    return;
  }
  const groups = groupSystemsByPlatform();
  const currentSlug = state.currentSystem?.slug || "";
  let html = "";
  for (const g of groups) {
    const icon = PLATFORM_ICONS[g.platform_slug || ""] || "📋";
    html += `<div class="platform-group">
      <div class="platform-group-head" data-toggle-platform="${esc(g.platform_slug || '__generic__')}">
        <span class="platform-group-icon">${icon}</span>
        <span class="platform-group-name">${esc(g.platform_name)}</span>
        <span class="platform-group-count">${g.systems.length} 个系统</span>
        <span class="platform-group-arrow">▼</span>
      </div>
      <div class="platform-group-body">`;
    for (const sys of g.systems) {
      const active = sys.slug === currentSlug ? " active" : "";
      html += `<div class="system-card${active}" data-system-slug="${esc(sys.slug)}" title="${esc(sys.display_name)}">
        <div class="system-card-name">${esc(sys.display_name)}</div>
        <div class="system-card-meta">
          <span>📊 ${(sys.row_count || 0).toLocaleString()} 条</span>
          <span>📄 ${esc(sys.init_filename || "-")}</span>
        </div>
        <div class="system-card-table">${esc(sys.physical_table)}</div>
      </div>`;
    }
    html += `</div></div>`;
  }
  body.innerHTML = html;

  // 绑定展开/折叠
  body.querySelectorAll(".platform-group-head").forEach((head) => {
    head.addEventListener("click", () => {
      head.closest(".platform-group").classList.toggle("collapsed");
    });
  });

  // 绑定系统卡片点击
  body.querySelectorAll(".system-card").forEach((card) => {
    card.addEventListener("click", () => selectSystem(card.dataset.systemSlug));
  });
}

async function selectSystem(slug) {
  if (!slug) return;
  state.currentSystem = await api(`/api/systems/${slug}`);
  localStorage.setItem("currentSystemSlug", slug);
  state.sysPage = 0;
  state.sysFilters = {};

  // 更新当前系统操作栏
  $("#systemActiveName").textContent = state.currentSystem.display_name;
  $("#systemActiveTable").textContent = state.currentSystem.physical_table;
  const platEl = $("#systemActivePlatform");
  if (state.currentSystem.platform_name) {
    const icon = PLATFORM_ICONS[state.currentSystem.platform_slug || ""] || "";
    platEl.textContent = `${icon} ${state.currentSystem.platform_name}`;
    platEl.classList.remove("hidden");
  } else {
    platEl.classList.add("hidden");
  }

  $("#systemActiveBar").classList.remove("hidden");
  $("#systemTableTitle").textContent = state.currentSystem.display_name;
  $("#scannerTargetTable").textContent = state.currentSystem.physical_table;

  updateSystemPanelVisibility();
  renderPlatformPanels(); // 刷新高亮
  await loadSysStatusOptions();
  await loadSystemStats();
  await refreshSystemTable();
}

function updateSystemPanelVisibility() {
  const has = !!state.currentSystem;
  $("#systemDataPanel").classList.toggle("hidden", !has);
  $("#emptySystemPanel").classList.toggle("hidden", has || state.systems.length > 0);
  $("#statsGrid").classList.toggle("hidden", !has);
  $("#systemActiveBar").classList.toggle("hidden", !has);
  if (canEdit()) {
    $("#deleteSystemBtn").classList.toggle("hidden", !has);
  }
}

async function loadSystems() {
  state.systems = await api("/api/systems");
  renderPlatformPanels();
  const prevSlug = state.currentSystem?.slug || localStorage.getItem("currentSystemSlug") || "";
  if (prevSlug && state.systems.some((s) => s.slug === prevSlug)) {
    await selectSystem(prevSlug);
  } else if (state.systems.length === 1) {
    await selectSystem(state.systems[0].slug);
  } else {
    updateSystemPanelVisibility();
  }
}

// 兼容旧调用链（initSystem / deleteSystem 之后）
async function onSystemChange() {
  // 由 loadSystems 或 selectSystem 处理
  await loadSystems();
}

async function loadSysStatusOptions() {
  if (!state.currentSystem) {
    state.sysStatusOptions = [];
    return;
  }
  try {
    const data = await api(`/api/systems/${state.currentSystem.slug}/status-options`);
    state.sysStatusOptions = data.options || [];
  } catch (_) {
    state.sysStatusOptions = ["Open", "新增的", "Closed", "例外的"];
  }
}

function statusSelectHtml(name, current) {
  const cur = (current || "Open").trim();
  const opts = [...new Set([...(state.sysStatusOptions || []), cur].filter(Boolean))];
  return `<label class="full">台账状态<select name="${esc(name)}">${opts
    .map((o) => `<option value="${esc(o)}"${o === cur ? " selected" : ""}>${esc(o)}</option>`)
    .join("")}</select></label>`;
}

async function openInitSystemDialog() {
  if (!canEdit()) return showToast("无权限");
  $("#initSystemForm").reset();
  // 加载平台列表
  try {
    const platforms = await api("/api/platforms");
    const sel = $("#initPlatformSelect");
    sel.innerHTML = '<option value="">— 通用（不绑定平台） —</option>' +
      platforms.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("");
  } catch (_) {
    // 平台列表加载失败不阻塞对话框
  }
  $("#initSystemDialog").showModal();
}

async function submitInitSystem(e) {
  e.preventDefault();
  if (!canEdit()) return;
  const form = e.target;
  const display_name = form.elements.display_name.value.trim();
  const table_name = form.elements.table_name.value.trim().toLowerCase();
  const platform_slug = form.elements.platform_slug?.value?.trim() || "";
  const fileInput = form.elements.file;
  if (!fileInput.files.length) return showToast("请选择 Excel 文件");
  const fd = new FormData();
  fd.append("file", fileInput.files[0]);
  const params = new URLSearchParams({ display_name, table_name });
  if (platform_slug) params.set("platform_slug", platform_slug);
  const btn = form.querySelector('[type="submit"]');
  btn.disabled = true;
  try {
    const res = await fetch(`/api/systems/init?${params}`, {
      method: "POST",
      headers: authHeaders(),
      body: fd,
    });
    if (res.status === 401) return (location.href = "/login");
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || res.statusText);
    }
    const data = await res.json();
    showToast(`已创建系统，导入 ${data.imported_rows} 行`);
    $("#initSystemDialog").close();
    // 先更新 localStorage，避免 loadSystems 读到旧 slug 触发竞态请求
    localStorage.setItem("currentSystemSlug", data.system.slug);
    await loadSystems();
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
  }
}

function getSysColumns() {
  if (!state.currentSystem) return [];
  const cols = state.currentSystem.all_columns || state.currentSystem.columns || [];
  return cols.map((c) => ({
    key: c.key,
    label: c.label,
    filterKey: `f_${c.key}`,
    ellipsis: true,
    meta: !!c.meta,
    readonly: !!c.readonly,
  }));
}

function getSysFilterOrderKeys() {
  const fo = state.currentSystem?.filter_order || {};
  const mode = state.mode === "scanner" ? "scanner" : "system";
  return Array.isArray(fo[mode]) ? fo[mode] : [];
}

function applySysColumnOrder(cols, orderKeys) {
  if (!orderKeys?.length) return cols;
  const rank = Object.fromEntries(orderKeys.map((k, i) => [k, i]));
  return cols
    .map((c, i) => ({ c, i }))
    .sort((a, b) => {
      const ra = rank[a.c.key];
      const rb = rank[b.c.key];
      if (ra != null && rb != null) return ra - rb;
      if (ra != null) return -1;
      if (rb != null) return 1;
      return a.i - b.i;
    })
    .map(({ c }) => c);
}

function getSysFilterColumns() {
  return applySysColumnOrder(getSysColumns(), getSysFilterOrderKeys());
}

function filterOrderModeLabel() {
  return state.mode === "scanner" ? "扫描对账" : "系统台账";
}

function openFilterOrderDialog() {
  if (!state.currentSystem) return showToast("请先选择系统");
  state.filterOrderDraft = getSysFilterColumns().map((c) => c.key);
  renderFilterOrderList();
  $("#filterOrderDialogTitle").textContent = `筛选字段顺序 · ${filterOrderModeLabel()}`;
  $("#filterOrderHint").textContent = `拖动左侧 ⠿ 手柄，或直接改序号（当前为「${filterOrderModeLabel()}」）；与另一 Tab 独立保存，随库迁移。`;
  $("#filterOrderDialog").showModal();
}

function renderFilterOrderList() {
  const list = $("#filterOrderList");
  const cols = getSysColumns();
  const labelMap = Object.fromEntries(cols.map((c) => [c.key, c.label]));
  const total = state.filterOrderDraft.length;
  list.innerHTML = state.filterOrderDraft
    .map((key, idx) => {
      const label = labelMap[key] || key;
      return `<li data-key="${esc(key)}">
        <span class="sort-drag-handle" title="拖动排序" aria-label="拖动排序">⠿</span>
        <label class="sort-rank-input-wrap" title="输入序号">
          <span class="sort-rank-label">序</span>
          <input type="number" class="sort-rank-input" data-key="${esc(key)}" min="1" max="${total}" value="${idx + 1}" />
        </label>
        <span class="sort-label">${esc(label)}</span>
      </li>`;
    })
    .join("");
}

function reorderFilterOrderItem(dragKey, dropKey) {
  if (!dragKey || !dropKey || dragKey === dropKey) return;
  const draft = state.filterOrderDraft.filter((k) => k !== dragKey);
  const to = draft.indexOf(dropKey);
  if (to < 0) return;
  draft.splice(to, 0, dragKey);
  state.filterOrderDraft = draft;
  renderFilterOrderList();
}

function setFilterOrderRank(key, rankVal) {
  const n = state.filterOrderDraft.length;
  const pos = parseInt(String(rankVal).trim(), 10);
  if (Number.isNaN(pos)) {
    renderFilterOrderList();
    return;
  }
  const clamped = Math.max(1, Math.min(n, pos));
  const draft = state.filterOrderDraft.filter((k) => k !== key);
  draft.splice(clamped - 1, 0, key);
  state.filterOrderDraft = draft;
  renderFilterOrderList();
}

function clearFilterOrderDragState() {
  state.filterOrderDragKey = null;
  const list = $("#filterOrderList");
  if (!list) return;
  list.querySelectorAll(".sort-dragging, .sort-drag-over").forEach((el) => {
    el.classList.remove("sort-dragging", "sort-drag-over");
  });
}

function findFilterOrderRowAt(x, y) {
  const el = document.elementFromPoint(x, y);
  return el?.closest("#filterOrderList li[data-key]") || null;
}

function initFilterOrderDragEvents() {
  const list = $("#filterOrderList");
  if (!list || list.dataset.dragBound) return;
  list.dataset.dragBound = "1";

  let draggingKey = null;
  let activeTouchId = null;

  function highlightDropRow(x, y) {
    const row = findFilterOrderRowAt(x, y);
    list.querySelectorAll(".sort-drag-over").forEach((el) => el.classList.remove("sort-drag-over"));
    if (row && row.dataset.key !== draggingKey) row.classList.add("sort-drag-over");
    return row;
  }

  function finishPointerDrag(x, y) {
    if (!draggingKey) return;
    const row = findFilterOrderRowAt(x, y);
    if (row && row.dataset.key !== draggingKey) {
      reorderFilterOrderItem(draggingKey, row.dataset.key);
    } else {
      clearFilterOrderDragState();
    }
    draggingKey = null;
    activeTouchId = null;
    state.filterOrderDragKey = null;
  }

  function onMouseMove(e) {
    if (!draggingKey) return;
    highlightDropRow(e.clientX, e.clientY);
  }

  function onMouseUp(e) {
    if (!draggingKey) return;
    finishPointerDrag(e.clientX, e.clientY);
    document.removeEventListener("mousemove", onMouseMove);
    document.removeEventListener("mouseup", onMouseUp);
  }

  function onTouchMove(e) {
    if (activeTouchId == null) return;
    const touch = [...e.changedTouches].find((t) => t.identifier === activeTouchId);
    if (!touch) return;
    e.preventDefault();
    highlightDropRow(touch.clientX, touch.clientY);
  }

  function onTouchEnd(e) {
    if (activeTouchId == null) return;
    const touch = [...e.changedTouches].find((t) => t.identifier === activeTouchId);
    if (touch) finishPointerDrag(touch.clientX, touch.clientY);
    document.removeEventListener("touchmove", onTouchMove);
    document.removeEventListener("touchend", onTouchEnd);
    document.removeEventListener("touchcancel", onTouchEnd);
  }

  function startPointerDrag(li, key) {
    draggingKey = key;
    state.filterOrderDragKey = key;
    li.classList.add("sort-dragging");
  }

  list.addEventListener("mousedown", (e) => {
    const handle = e.target.closest(".sort-drag-handle");
    if (!handle) return;
    const li = handle.closest("li[data-key]");
    if (!li) return;
    e.preventDefault();
    startPointerDrag(li, li.dataset.key);
    document.addEventListener("mousemove", onMouseMove);
    document.addEventListener("mouseup", onMouseUp);
  });

  list.addEventListener(
    "touchstart",
    (e) => {
      const handle = e.target.closest(".sort-drag-handle");
      if (!handle) return;
      const li = handle.closest("li[data-key]");
      if (!li || e.touches.length !== 1) return;
      e.preventDefault();
      activeTouchId = e.touches[0].identifier;
      startPointerDrag(li, li.dataset.key);
      document.addEventListener("touchmove", onTouchMove, { passive: false });
      document.addEventListener("touchend", onTouchEnd);
      document.addEventListener("touchcancel", onTouchEnd);
    },
    { passive: false }
  );

  list.addEventListener("change", (e) => {
    if (!e.target.classList.contains("sort-rank-input")) return;
    setFilterOrderRank(e.target.dataset.key, e.target.value);
  });

  list.addEventListener("keydown", (e) => {
    if (!e.target.classList.contains("sort-rank-input")) return;
    if (e.key === "Enter") {
      e.preventDefault();
      setFilterOrderRank(e.target.dataset.key, e.target.value);
      e.target.blur();
    }
  });
}

function resetFilterOrderDraft() {
  state.filterOrderDraft = getSysColumns().map((c) => c.key);
  renderFilterOrderList();
}

async function saveFilterOrder() {
  if (!state.currentSystem) return;
  const mode = state.mode === "scanner" ? "scanner" : "system";
  try {
    const order = await api(`/api/systems/${state.currentSystem.slug}/filter-order`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify({ mode, order: state.filterOrderDraft }),
    });
    state.currentSystem.filter_order = order;
    $("#filterOrderDialog").close();
    renderSysFilterGrid();
    showToast("筛选顺序已保存");
  } catch (err) {
    showToast(err.message);
  }
}

function buildSysFilterParams() {
  const params = new URLSearchParams();
  params.set("scope", state.sysScope);
  Object.entries(state.sysFilters).forEach(([k, v]) => {
    if (v && String(v).trim()) params.set(`f_${k}`, String(v).trim());
  });
  return params;
}

function setSysFilter(key, value) {
  if (value == null || value === "" || value === "-") return;
  state.sysFilters[key] = String(value).trim();
  state.sysPage = 0;
  refreshSystemTable();
}

function applySysFilter(key, val) {
  const trimmed = (val || "").trim();
  if (trimmed && trimmed !== "-") state.sysFilters[key] = trimmed;
  else delete state.sysFilters[key];
  state.sysPage = 0;
  refreshSystemTable();
}

function renderSysFilterGrid() {
  const grid = $("#sysFilterGrid");
  const cols = getSysFilterColumns();
  grid.innerHTML = cols
    .map((cfg) => {
      const val = state.sysFilters[cfg.key] || "";
      return `<div class="filter-item filter-combobox" data-key="${esc(cfg.key)}">
        <label>${esc(cfg.label)}</label>
        <div class="combobox-wrap">
          <input type="text" class="combobox-input sys-combobox" data-key="${esc(cfg.key)}" value="${esc(val)}" placeholder="输入或选择" autocomplete="off" />
          <button type="button" class="combobox-toggle" tabindex="-1">▾</button>
          <ul class="combobox-dropdown hidden"></ul>
        </div>
      </div>`;
    })
    .join("");
  initSysFilterComboboxEvents();
}

function initSysFilterComboboxEvents() {
  const grid = $("#sysFilterGrid");
  if (grid.dataset.bound) return;
  grid.dataset.bound = "1";

  document.addEventListener("click", (e) => {
    if (!e.target.closest("#sysFilterGrid .filter-combobox")) closeAllComboboxDropdowns();
  });

  grid.addEventListener("click", (e) => {
    const toggle = e.target.closest(".combobox-toggle");
    if (!toggle) return;
    e.stopPropagation();
    const box = toggle.closest(".filter-combobox");
    const dropdown = box.querySelector(".combobox-dropdown");
    const input = box.querySelector(".combobox-input");
    if (dropdown.classList.contains("hidden")) {
      updateSysComboboxDropdown(box.dataset.key, input, dropdown);
      closeAllComboboxDropdowns(dropdown);
      dropdown.classList.remove("hidden");
    } else {
      dropdown.classList.add("hidden");
    }
  });

  grid.addEventListener("mousedown", (e) => {
    const opt = e.target.closest(".combobox-option");
    if (!opt) return;
    e.preventDefault();
    const box = opt.closest(".filter-combobox");
    const input = box.querySelector(".combobox-input");
    input.value = opt.dataset.value;
    box.querySelector(".combobox-dropdown").classList.add("hidden");
    applySysFilter(box.dataset.key, opt.dataset.value);
  });

  grid.addEventListener("focusin", (e) => {
    if (!e.target.classList.contains("sys-combobox")) return;
    const box = e.target.closest(".filter-combobox");
    const dropdown = box.querySelector(".combobox-dropdown");
    updateSysComboboxDropdown(box.dataset.key, e.target, dropdown);
    closeAllComboboxDropdowns(dropdown);
    dropdown.classList.remove("hidden");
  });

  grid.addEventListener("input", (e) => {
    if (!e.target.classList.contains("sys-combobox")) return;
    const box = e.target.closest(".filter-combobox");
    const key = box.dataset.key;
    const dropdown = box.querySelector(".combobox-dropdown");
    updateSysComboboxDropdown(key, e.target, dropdown);
    closeAllComboboxDropdowns(dropdown);
    dropdown.classList.remove("hidden");
    clearTimeout(state.sysFilterReloadTimer);
    state.sysFilterReloadTimer = setTimeout(() => applySysFilter(key, e.target.value), 400);
  });

  grid.addEventListener("keydown", (e) => {
    if (!e.target.classList.contains("sys-combobox")) return;
    const box = e.target.closest(".filter-combobox");
    const key = box.dataset.key;
    const dropdown = box.querySelector(".combobox-dropdown");
    if (e.key === "Escape") dropdown.classList.add("hidden");
    if (e.key === "Enter") {
      e.preventDefault();
      dropdown.classList.add("hidden");
      clearTimeout(state.sysFilterReloadTimer);
      applySysFilter(key, e.target.value);
    }
  });
}

async function updateSysComboboxDropdown(key, input, dropdown) {
  if (!state.currentSystem) return;
  const params = buildSysFilterParams();
  params.set("column", key);
  const data = await api(`/api/systems/${state.currentSystem.slug}/filter-options?${params}`);
  let items = data.options || [];
  items = items.filter((o) =>
    !input.value.trim() || String(o).toLowerCase().includes(input.value.trim().toLowerCase())
  );
  dropdown.innerHTML = items.length
    ? items.map((o) => `<li class="combobox-option" data-value="${esc(o)}">${esc(o)}</li>`).join("")
    : '<li class="combobox-empty">无匹配项</li>';
}

function renderSysTableHead() {
  const cols = getSysColumns();
  const actionCol = canEdit() ? "<th>操作</th>" : "";
  $("#sysTableHead").innerHTML = `<tr>${cols.map((c) => `<th>${esc(c.label)}</th>`).join("")}${actionCol}</tr>`;
}

async function refreshSystemTable() {
  if (!state.currentSystem) return;
  await loadSysFilterOptions();
  renderSysFilterGrid();
  renderSysActiveTags();
  renderSysTableHead();
  await loadSysTable();
}

async function loadSysFilterOptions() {
  if (!state.currentSystem) return;
  state.sysFilterOptions = {};
  const cols = getSysFilterColumns();
  const params = buildSysFilterParams();
  await Promise.all(
    cols.map(async (c) => {
      const p = new URLSearchParams(params);
      p.set("column", c.key);
      try {
        const data = await api(`/api/systems/${state.currentSystem.slug}/filter-options?${p}`);
        state.sysFilterOptions[c.key] = data.options || [];
      } catch (_) {
        state.sysFilterOptions[c.key] = [];
      }
    })
  );
}

function renderSysActiveTags() {
  const box = $("#sysFilterTags");
  const cols = getSysFilterColumns();
  const entries = Object.entries(state.sysFilters).filter(([, v]) => v && String(v).trim());
  box.innerHTML = entries.length
    ? entries
        .map(([k, v]) => {
          const label = cols.find((c) => c.key === k)?.label || k;
          return `<span class="filter-tag">${esc(label)}: ${esc(v)} <button type="button" data-remove="${k}">×</button></span>`;
        })
        .join("")
    : "";
  box.querySelectorAll("[data-remove]").forEach((btn) => {
    btn.addEventListener("click", () => {
      delete state.sysFilters[btn.dataset.remove];
      state.sysPage = 0;
      refreshSystemTable();
    });
  });
}

function clearSysFilters() {
  state.sysFilters = {};
  state.sysPage = 0;
  refreshSystemTable();
}

async function loadSysTable() {
  if (!state.currentSystem) return;
  const params = buildSysFilterParams();
  params.set("skip", state.sysPage * state.limit);
  params.set("limit", state.limit);
  const data = await api(`/api/systems/${state.currentSystem.slug}/records?${params}`);
  state.sysTotal = data.total;
  $("#sysResultCount").textContent = `${SCOPE_LABELS[state.sysScope]} · 匹配 ${data.total} 条`;
  const cols = getSysColumns();
  const tbody = $("#sysTableBody");
  const colCount = cols.length + (canEdit() ? 1 : 0);
  if (!data.items.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="${colCount}">暂无数据</td></tr>`;
  } else {
    tbody.innerHTML = data.items
      .map((row) => {
        const cells = cols
          .map((col) => {
            const val = row.data[col.key];
            const display = val == null || val === "" ? "-" : val;
            const clickable =
              display !== "-"
                ? ` class="clickable-cell cell-ellipsis" data-f="${esc(col.key)}" data-v="${esc(display)}"`
                : ' class="cell-ellipsis"';
            return `<td><span${clickable} title="${esc(display)}">${esc(display)}</span></td>`;
          })
          .join("");
        const actions = canEdit()
          ? `<td class="actions">
          <button class="btn" data-sys-edit="${row.id}">编辑</button>
          <button class="btn danger" data-sys-del="${row.id}">删除</button>
        </td>`
          : "";
        return `<tr>${cells}${actions}</tr>`;
      })
      .join("");
  }
  tbody.querySelectorAll(".clickable-cell[data-f]").forEach((el) => {
    el.addEventListener("click", () => setSysFilter(el.dataset.f, el.dataset.v));
  });
  tbody.querySelectorAll("[data-sys-edit]").forEach((btn) => {
    btn.addEventListener("click", () => openSysRecord(Number(btn.dataset.sysEdit)));
  });
  tbody.querySelectorAll("[data-sys-del]").forEach((btn) => {
    btn.addEventListener("click", () => deleteSysRecord(Number(btn.dataset.sysDel)));
  });
  renderSysPagination();
}

function renderSysPagination() {
  const pages = Math.max(1, Math.ceil(state.sysTotal / state.limit));
  $("#sysPagination").innerHTML = `
    <button class="btn" id="sysPrevPage" ${state.sysPage <= 0 ? "disabled" : ""}>上一页</button>
    <span>第 ${state.sysPage + 1} / ${pages} 页，共 ${state.sysTotal} 条</span>
    <button class="btn" id="sysNextPage" ${state.sysPage >= pages - 1 ? "disabled" : ""}>下一页</button>`;
  $("#sysPrevPage")?.addEventListener("click", () => {
    state.sysPage -= 1;
    loadSysTable();
  });
  $("#sysNextPage")?.addEventListener("click", () => {
    state.sysPage += 1;
    loadSysTable();
  });
}

function renderSysRecordFields(values = {}) {
  const box = $("#sysRecordFields");
  const cols = (state.currentSystem?.columns || []).filter((c) => !c.meta);
  let html = cols
    .map((c) => {
      const val = values[c.key] || "";
      return `<label class="full">${esc(c.label)}<input name="${esc(c.key)}" value="${esc(val)}" /></label>`;
    })
    .join("");
  const editableMeta = getSysColumns().filter((c) => c.meta && !c.readonly);
  if (editableMeta.length) {
    html += '<p class="hint-text">台账元数据</p>';
    html += editableMeta
      .map((c) => {
        if (c.key === "_status") {
          return statusSelectHtml(c.key, values[c.key] || "Open");
        }
        const val = values[c.key] || "";
        return `<label class="full">${esc(c.label)}<input name="${esc(c.key)}" value="${esc(val)}" /></label>`;
      })
      .join("");
  }
  box.innerHTML = html;
  const metaCols = getSysColumns().filter((c) => c.meta && c.readonly);
  if (metaCols.length && state.sysEditingId) {
    box.innerHTML +=
      '<p class="hint-text">系统字段（只读）</p>' +
      metaCols
        .map((c) => {
          const val = values[c.key] || "-";
          return `<label class="full">${esc(c.label)}<input value="${esc(val)}" readonly disabled /></label>`;
        })
        .join("");
  }
}

async function openSysRecord(id) {
  if (!canEdit() || !state.currentSystem) return;
  state.sysEditingId = id;
  $("#sysRecordDialogTitle").textContent = id ? "编辑记录" : "新增记录";
  await loadSysStatusOptions();
  let values = {};
  if (id) {
    const row = await api(`/api/systems/${state.currentSystem.slug}/records/${id}`);
    values = row.data || {};
  }
  renderSysRecordFields(values);
  $("#sysRecordDialog").showModal();
}

async function saveSysRecord(e) {
  e.preventDefault();
  if (!state.currentSystem) return;
  const form = $("#sysRecordForm");
  const data = {};
  (state.currentSystem.columns || []).forEach((c) => {
    const el = form.elements.namedItem(c.key);
    if (el) data[c.key] = el.value;
  });
  const statusEl = form.elements.namedItem("_status");
  if (statusEl) data._status = statusEl.value;
  try {
    if (state.sysEditingId) {
      await api(`/api/systems/${state.currentSystem.slug}/records/${state.sysEditingId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ data }),
      });
    } else {
      await api(`/api/systems/${state.currentSystem.slug}/records`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ data }),
      });
    }
    showToast("保存成功");
    $("#sysRecordDialog").close();
    state.currentSystem = await api(`/api/systems/${state.currentSystem.slug}`);
    $("#systemActiveTable").textContent = state.currentSystem.physical_table;
    await loadSystems();
    await refreshSystemTable();
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteSysRecord(id) {
  if (!confirm("确定删除该记录？")) return;
  try {
    await api(`/api/systems/${state.currentSystem.slug}/records/${id}`, { method: "DELETE" });
    showToast("已删除");
    state.currentSystem = await api(`/api/systems/${state.currentSystem.slug}`);
    await loadSystems();
    await refreshSystemTable();
  } catch (err) {
    showToast(err.message);
  }
}

function openAddColumnDialog() {
  if (!canEdit() || !state.currentSystem) return showToast("请先选择系统");
  $("#addColumnForm").reset();
  $("#addColumnDialog").showModal();
}

function getCheckedExportFieldKeys() {
  // 按用户排序返回勾选的字段 key
  const checked = new Set(
    [...$("#exportFieldList").querySelectorAll('input[name="export_field"]:checked')].map((el) => el.value)
  );
  return state.exportFieldOrder.filter((k) => checked.has(k));
}

function _buildExportFieldOrder(columns) {
  // 合并已有顺序与新列（新增列追加到末尾）
  const existing = new Set(state.exportFieldOrder);
  const merged = state.exportFieldOrder.filter((k) => columns.some((c) => c.key === k));
  for (const c of columns) {
    if (!existing.has(c.key)) merged.push(c.key);
  }
  return merged;
}

function _renderExportFieldItem(c, idx, total) {
  const ck = c.key;
  const defaultChecked = state._exportDefaultChecked || [];
  const checked = defaultChecked.includes(ck) ? "checked" : "";
  return `<li data-key="${esc(ck)}">
    <span class="sort-drag-handle" title="拖动排序" aria-label="拖动排序">⠿</span>
    <label class="sort-rank-input-wrap" title="输入序号">
      <span class="sort-rank-label">序</span>
      <input type="number" class="sort-rank-input" data-key="${esc(ck)}" min="1" max="${total}" value="${idx + 1}" />
    </label>
    <label class="export-field-label">
      <input type="checkbox" name="export_field" value="${esc(ck)}" ${checked} />
      <span>${esc(c.label)}${c.meta ? ' <span class="muted-text">(系统)</span>' : ""}</span>
    </label>
  </li>`;
}

function renderExportFieldList(columns, checkedKeys = null) {
  const box = $("#exportFieldList");
  state._exportColumns = columns;
  state.exportFieldOrder = _buildExportFieldOrder(columns);
  state._exportDefaultChecked = checkedKeys || columns.map((c) => c.key);
  const total = state.exportFieldOrder.length;
  const keyToCol = Object.fromEntries(columns.map((c) => [c.key, c]));
  box.innerHTML = state.exportFieldOrder
    .map((key, idx) => _renderExportFieldItem(keyToCol[key] || { key, label: key }, idx, total))
    .join("");
  initExportFieldListDragEvents(box);
}

function _refreshExportFieldListOrder() {
  // 保持勾选状态不变，仅更新 DOM 中序号和顺序
  const checkedMap = {};
  $("#exportFieldList").querySelectorAll('input[name="export_field"]').forEach((el) => {
    checkedMap[el.value] = el.checked;
  });
  const columns = state._exportColumns || [];
  const keyToCol = Object.fromEntries(columns.map((c) => [c.key, c]));
  const total = state.exportFieldOrder.length;
  $("#exportFieldList").innerHTML = state.exportFieldOrder
    .map((key, idx) => {
      const c = keyToCol[key] || { key, label: key };
      const checked = checkedMap[key] ? "checked" : "";
      return `<li data-key="${esc(key)}">
    <span class="sort-drag-handle" title="拖动排序" aria-label="拖动排序">⠿</span>
    <label class="sort-rank-input-wrap" title="输入序号">
      <span class="sort-rank-label">序</span>
      <input type="number" class="sort-rank-input" data-key="${esc(key)}" min="1" max="${total}" value="${idx + 1}" />
    </label>
    <label class="export-field-label">
      <input type="checkbox" name="export_field" value="${esc(key)}" ${checked} />
      <span>${esc(c.label)}${c.meta ? ' <span class="muted-text">(系统)</span>' : ""}</span>
    </label>
  </li>`;
    })
    .join("");
}

function _reorderExportFieldItem(dragKey, dropKey) {
  if (!dragKey || !dropKey || dragKey === dropKey) return;
  const draft = state.exportFieldOrder.filter((k) => k !== dragKey);
  const to = draft.indexOf(dropKey);
  if (to < 0) { state.exportFieldOrder = state.exportFieldOrder.includes(dragKey) ? state.exportFieldOrder : [...state.exportFieldOrder, dragKey]; return; }
  draft.splice(to, 0, dragKey);
  state.exportFieldOrder = draft;
  _refreshExportFieldListOrder();
}

function _setExportFieldRank(key, rankVal) {
  const n = state.exportFieldOrder.length;
  const pos = parseInt(String(rankVal).trim(), 10);
  if (Number.isNaN(pos)) { _refreshExportFieldListOrder(); return; }
  const clamped = Math.max(1, Math.min(n, pos));
  const draft = state.exportFieldOrder.filter((k) => k !== key);
  draft.splice(clamped - 1, 0, key);
  state.exportFieldOrder = draft;
  _refreshExportFieldListOrder();
}

function _clearExportFieldDragState(list) {
  state.exportFieldOrderDragKey = null;
  list.querySelectorAll(".sort-dragging, .sort-drag-over").forEach((el) => {
    el.classList.remove("sort-dragging", "sort-drag-over");
  });
}

function _findExportFieldRowAt(list, x, y) {
  const el = document.elementFromPoint(x, y);
  return el?.closest("#exportFieldList li[data-key]") || null;
}

function initExportFieldListDragEvents(list) {
  if (list.dataset.dragBound) return;
  list.dataset.dragBound = "1";
  let draggingKey = null;
  let activeTouchId = null;

  function highlightDropRow(x, y) {
    const row = _findExportFieldRowAt(list, x, y);
    list.querySelectorAll(".sort-drag-over").forEach((el) => el.classList.remove("sort-drag-over"));
    if (row && row.dataset.key !== draggingKey) row.classList.add("sort-drag-over");
    return row;
  }

  function finishPointerDrag(x, y) {
    if (!draggingKey) return;
    const row = _findExportFieldRowAt(list, x, y);
    if (row && row.dataset.key !== draggingKey) {
      _reorderExportFieldItem(draggingKey, row.dataset.key);
    } else {
      _clearExportFieldDragState(list);
    }
    draggingKey = null;
    activeTouchId = null;
    state.exportFieldOrderDragKey = null;
  }

  function startPointerDrag(li, key) {
    draggingKey = key;
    state.exportFieldOrderDragKey = key;
    li.classList.add("sort-dragging");
  }

  list.addEventListener("mousedown", (e) => {
    const handle = e.target.closest(".sort-drag-handle");
    if (!handle) return;
    const li = handle.closest("li[data-key]");
    if (!li) return;
    e.preventDefault();
    startPointerDrag(li, li.dataset.key);
    const onMove = (ev) => { if (draggingKey) highlightDropRow(ev.clientX, ev.clientY); };
    const onUp = (ev) => { finishPointerDrag(ev.clientX, ev.clientY); document.removeEventListener("mousemove", onMove); document.removeEventListener("mouseup", onUp); };
    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  });

  list.addEventListener("touchstart", (e) => {
    const handle = e.target.closest(".sort-drag-handle");
    if (!handle) return;
    const li = handle.closest("li[data-key]");
    if (!li || e.touches.length !== 1) return;
    e.preventDefault();
    activeTouchId = e.touches[0].identifier;
    startPointerDrag(li, li.dataset.key);
    const onMove = (ev) => {
      if (activeTouchId == null) return;
      const touch = [...ev.changedTouches].find((t) => t.identifier === activeTouchId);
      if (!touch) return;
      ev.preventDefault();
      highlightDropRow(touch.clientX, touch.clientY);
    };
    const onEnd = (ev) => {
      if (activeTouchId == null) return;
      const touch = [...ev.changedTouches].find((t) => t.identifier === activeTouchId);
      if (touch) finishPointerDrag(touch.clientX, touch.clientY);
      document.removeEventListener("touchmove", onMove);
      document.removeEventListener("touchend", onEnd);
      document.removeEventListener("touchcancel", onEnd);
    };
    document.addEventListener("touchmove", onMove, { passive: false });
    document.addEventListener("touchend", onEnd);
    document.addEventListener("touchcancel", onEnd);
  }, { passive: false });

  list.addEventListener("change", (e) => {
    if (!e.target.classList.contains("sort-rank-input")) return;
    _setExportFieldRank(e.target.dataset.key, e.target.value);
  });

  list.addEventListener("keydown", (e) => {
    if (!e.target.classList.contains("sort-rank-input")) return;
    if (e.key === "Enter") {
      e.preventDefault();
      _setExportFieldRank(e.target.dataset.key, e.target.value);
      e.target.blur();
    }
  });
}

function setExportFieldChecks(checked) {
  $("#exportFieldList").querySelectorAll('input[name="export_field"]').forEach((el) => {
    el.checked = checked;
  });
}

function setExportFieldKeys(keys) {
  const keySet = new Set(keys || []);
  state.exportFieldOrder = keys && keys.length ? [...keys] : state.exportFieldOrder;
  $("#exportFieldList").querySelectorAll('input[name="export_field"]').forEach((el) => {
    el.checked = keySet.has(el.value);
  });
}

function getDefaultExportTemplate() {
  return state.exportTemplates.find((t) => t.is_default) || state.exportTemplates[0] || null;
}

function refreshExportTemplateSelect(selectedId = "") {
  const sel = $("#exportTemplateSelect");
  if (!sel) return;
  const templates = state.exportTemplates || [];
  sel.innerHTML =
    '<option value="">— 手动选择字段 —</option>' +
    templates
      .map((t) => `<option value="${esc(t.id)}">${esc(t.name)}${t.is_default ? " ★" : ""}</option>`)
      .join("");
  const pick = selectedId || getDefaultExportTemplate()?.id || "";
  if (pick && templates.some((t) => t.id === pick)) {
    sel.value = pick;
  }
}

async function loadExportTemplates() {
  if (!state.currentSystem) {
    state.exportTemplates = [];
    return;
  }
  state.exportTemplates = await api(`/api/systems/${state.currentSystem.slug}/export-templates`);
  await migrateLocalExportTemplatesIfNeeded();
}

async function migrateLocalExportTemplatesIfNeeded() {
  if (!state.currentSystem || !canEdit()) return;
  if (state.exportTemplates.length) return;
  let store;
  try {
    store = JSON.parse(localStorage.getItem(EXPORT_TEMPLATES_STORAGE) || "{}");
  } catch (_) {
    return;
  }
  const local = store[state.currentSystem.slug];
  if (!Array.isArray(local) || !local.length) return;
  for (const t of local) {
    if (!t?.name || !Array.isArray(t.fields) || !t.fields.length) continue;
    try {
      await api(`/api/systems/${state.currentSystem.slug}/export-templates`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: t.name,
          fields: t.fields,
          scope: t.scope || "active",
          overwrite: true,
        }),
      });
    } catch (_) {}
  }
  delete store[state.currentSystem.slug];
  localStorage.setItem(EXPORT_TEMPLATES_STORAGE, JSON.stringify(store));
  state.exportTemplates = await api(`/api/systems/${state.currentSystem.slug}/export-templates`);
  if (state.exportTemplates.length) showToast("已将浏览器中的导出模板迁移到数据库");
}

function applyExportTemplate(template, { silent = false } = {}) {
  if (!template || !state.exportColumns.length) return;
  const available = new Set(state.exportColumns.map((c) => c.key));
  const fields = (template.fields || []).filter((k) => available.has(k));
  if (!fields.length) {
    if (!silent) showToast("模板中的字段在当前系统不可用");
    return;
  }
  setExportFieldKeys(fields);
  state.exportUseScope = template.scope && SCOPE_LABELS[template.scope] ? template.scope : state.sysScope;
  $("#exportScopeHint").textContent = SCOPE_LABELS[state.exportUseScope] || state.exportUseScope;
  if (!silent) showToast(`已应用模板「${template.name}」`);
}

async function onExportTemplateChange() {
  const id = $("#exportTemplateSelect").value;
  if (!id) {
    state.exportUseScope = state.exportUseScope || state.sysScope;
    $("#exportScopeHint").textContent = SCOPE_LABELS[state.exportUseScope] || state.exportUseScope;
    return;
  }
  const template = state.exportTemplates.find((t) => t.id === id);
  if (!template) return;
  applyExportTemplate(template);
  if (canEdit()) {
    try {
      const updated = await api(
        `/api/systems/${state.currentSystem.slug}/export-templates/${id}/default`,
        { method: "POST" }
      );
      state.exportTemplates = state.exportTemplates.map((t) => ({
        ...t,
        is_default: t.id === updated.id,
      }));
      refreshExportTemplateSelect(id);
    } catch (_) {}
  }
}

async function saveCurrentExportTemplate() {
  if (!canEdit() || !state.currentSystem) return;
  const fields = getCheckedExportFieldKeys();
  if (!fields.length) return showToast("请至少勾选一个字段再存为模板");
  const name = prompt("模板名称（保存到数据库，随系统迁移）", "");
  if (!name || !name.trim()) return;
  const trimmed = name.trim();
  const overwrite = state.exportTemplates.some((t) => t.name === trimmed)
    ? confirm(`已存在「${trimmed}」，是否覆盖？`)
    : false;
  if (state.exportTemplates.some((t) => t.name === trimmed) && !overwrite) return;
  try {
    const saved = await api(`/api/systems/${state.currentSystem.slug}/export-templates`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: trimmed,
        fields,
        scope: state.exportUseScope || state.sysScope,
        overwrite,
        is_default: true,
      }),
    });
    const others = state.exportTemplates.filter((t) => t.name !== trimmed);
    state.exportTemplates = others.map((t) => ({ ...t, is_default: false })).concat([saved]);
    refreshExportTemplateSelect(saved.id);
    showToast(`模板「${trimmed}」已保存`);
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteSelectedExportTemplate() {
  if (!canEdit() || !state.currentSystem) return;
  const id = $("#exportTemplateSelect").value;
  if (!id) return showToast("请先选择要删除的模板");
  const target = state.exportTemplates.find((t) => t.id === id);
  if (!target) return;
  if (!confirm(`删除模板「${target.name}」？`)) return;
  try {
    await api(`/api/systems/${state.currentSystem.slug}/export-templates/${id}`, { method: "DELETE" });
    state.exportTemplates = state.exportTemplates.filter((t) => t.id !== id);
    refreshExportTemplateSelect();
    showToast("模板已删除");
  } catch (err) {
    showToast(err.message);
  }
}

async function fetchExportCount() {
  if (!state.currentSystem) return;
  const params = buildSysFilterParams();
  params.set("scope", state.exportUseScope || state.sysScope);
  try {
    const data = await api(`/api/systems/${state.currentSystem.slug}/export-count?${params}`);
    state.exportTotalCount = data.total;
    state.exportMaxRows = data.max_export_rows;
    return data;
  } catch (_) {
    state.exportTotalCount = null;
    state.exportMaxRows = null;
    return null;
  }
}

function renderExportCountHint(data) {
  const el = $("#exportCountHint");
  if (!el) return;
  if (!data || data.total == null) {
    el.innerHTML = '⚠️ 无法获取匹配行数，请缩小筛选范围后重试';
    el.className = 'export-count-warn';
    return;
  }
  const total = data.total;
  const max = data.max_export_rows;
  const scopeLabel = SCOPE_LABELS[state.exportUseScope] || state.exportUseScope;
  let html = `当前「${scopeLabel}」范围匹配 <strong>${total.toLocaleString()} 条</strong>`;
  if (max && total > max) {
    html += ` · <span class="export-count-error">⚠️ 超出上限 ${max.toLocaleString()} 条！请缩小筛选范围</span>`;
    el.className = 'export-count-error';
  } else if (total >= 10000) {
    html += ` · <span class="export-count-warn">数据量较大，建议缩小范围或耐心等待</span>`;
    el.className = 'export-count-warn';
  } else {
    html += ' · ✅ 可以导出';
    el.className = 'export-count-ok';
  }
  el.innerHTML = html;
}

function showExportProgress(show) {
  const progress = $("#exportProgress");
  if (!progress) return;
  progress.classList.toggle("hidden", !show);
  if (show) {
    progress.querySelector(".export-progress-fill").style.width = "0%";
    progress.querySelector(".export-progress-text").textContent = "正在生成 Excel 文件…";
    // 模拟进度动画（后端流式暂无法获取实际进度，做视觉反馈）
    let width = 0;
    state._exportProgressTimer = setInterval(() => {
      width = Math.min(width + Math.random() * 15, 90);
      const fill = progress.querySelector(".export-progress-fill");
      if (fill) fill.style.width = width + "%";
    }, 400);
  } else {
    clearInterval(state._exportProgressTimer);
    state._exportProgressTimer = null;
  }
}

async function openExportDialog() {
  if (!state.currentSystem) return showToast("请先选择系统");
  state.exportUseScope = state.sysScope;
  $("#exportScopeHint").textContent = SCOPE_LABELS[state.sysScope] || state.sysScope;
  $("#exportCountHint").textContent = "正在查询匹配行数…";
  try {
    const colData = await api(`/api/systems/${state.currentSystem.slug}/export-columns`);
    await loadExportTemplates();
    state.exportColumns = colData.columns || [];
    const defaultTpl = getDefaultExportTemplate();
    refreshExportTemplateSelect(defaultTpl?.id);
    renderExportFieldList(state.exportColumns, defaultTpl ? defaultTpl.fields : null);
    if (defaultTpl) {
      state.exportUseScope =
        defaultTpl.scope && SCOPE_LABELS[defaultTpl.scope] ? defaultTpl.scope : state.sysScope;
      $("#exportScopeHint").textContent = SCOPE_LABELS[state.exportUseScope] || state.exportUseScope;
    }
    // 异步查询导出行数
    const countData = await fetchExportCount();
    renderExportCountHint(countData);
    $("#exportReportDialog").showModal();
  } catch (err) {
    showToast(err.message);
  }
}

function parseExportFilename(contentDisposition) {
  if (!contentDisposition) return "报表.xlsx";
  const utf = /filename\*=UTF-8''([^;]+)/i.exec(contentDisposition);
  if (utf) {
    try {
      return decodeURIComponent(utf[1].trim());
    } catch (_) {
      return utf[1];
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(contentDisposition);
  return plain ? plain[1] : "报表.xlsx";
}

async function submitExport(e) {
  e.preventDefault();
  if (!state.currentSystem) return;
  const fields = getCheckedExportFieldKeys();
  if (!fields.length) return showToast("请至少选择一个导出字段");

  // 超过上限则阻止
  if (state.exportMaxRows && state.exportTotalCount > state.exportMaxRows) {
    return showToast(
      `匹配 ${state.exportTotalCount.toLocaleString()} 条，超出上限 ${state.exportMaxRows.toLocaleString()} 条，请缩小筛选范围`
    );
  }

  // 数据量较大时确认
  if (state.exportTotalCount >= 10000) {
    if (
      !confirm(
        `即将导出 ${state.exportTotalCount.toLocaleString()} 条记录，数据量较大可能需要一些时间。\n\n确定继续？`
      )
    )
      return;
  }

  const params = buildSysFilterParams();
  params.set("scope", state.exportUseScope || state.sysScope);
  const btn = $("#exportSubmitBtn");
  btn.disabled = true;
  btn.textContent = "生成中…";
  showExportProgress(true);
  try {
    const res = await fetch(`/api/systems/${state.currentSystem.slug}/export?${params}`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ fields }),
    });
    if (res.status === 401) return (location.href = "/login");
    if (!res.ok) {
      let msg = res.statusText;
      try {
        const err = await res.json();
        msg = err.detail || JSON.stringify(err);
      } catch (_) {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const rows = res.headers.get("X-Export-Rows") || "?";
    const filename = parseExportFilename(res.headers.get("Content-Disposition"));
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    $("#exportReportDialog").close();
    showToast(`已导出 ${Number(rows).toLocaleString()} 行：${filename}`);
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "下载 Excel";
    showExportProgress(false);
  }
}

async function doReportImport() {
  if (!canEdit()) return showToast("无权限");
  if (!state.currentSystem) return showToast("请先选择系统");
  const fileInput = $("#reportImportFile");
  if (!fileInput.files.length) return;
  const file = fileInput.files[0];
  const fd = new FormData();
  fd.append("file", file);
  const box = $("#reportImportResult");
  box.classList.remove("hidden");
  box.innerHTML = "<strong>正在导入报表...</strong>";
  try {
    const res = await fetch(`/api/systems/${state.currentSystem.slug}/report-import`, {
      method: "POST",
      headers: authHeaders(),
      body: fd,
    });
    if (res.status === 401) return (location.href = "/login");
    if (!res.ok) {
      let msg = res.statusText;
      try {
        const err = await res.json();
        msg = err.detail || JSON.stringify(err);
      } catch (_) {}
      throw new Error(msg);
    }
    const r = await res.json();
    box.innerHTML = `
      <strong>报表导回完成</strong><br>
      ${esc(r.message)}<br>
      更新：<span class="emph-ok">${r.updated}</span>
      ${r.columns_added?.length ? `<br>新增列：${esc(r.columns_added.join("、"))}` : ""}
      ${r.missing_ids ? `<br>未包含的库内记录：${r.missing_ids}（未修改）` : ""}
      <br>表内仍为 ${r.row_count} 行`;
    showToast("报表已导回");
    fileInput.value = "";
    state.currentSystem = await api(`/api/systems/${state.currentSystem.slug}`);
    await loadSystems();
    await loadSystemStats();
    await refreshSystemTable();
  } catch (err) {
    box.innerHTML = `<strong>导入失败</strong><br>${esc(err.message)}`;
    showToast(err.message);
  }
}

async function submitAddColumn(e) {
  e.preventDefault();
  if (!state.currentSystem) return;
  const label = e.target.elements.label.value.trim();
  if (!label) return showToast("请填写列名");
  const btn = e.target.querySelector('[type="submit"]');
  btn.disabled = true;
  try {
    await api(`/api/systems/${state.currentSystem.slug}/columns`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label }),
    });
    showToast(`已添加列「${label}」`);
    $("#addColumnDialog").close();
    state.currentSystem = await api(`/api/systems/${state.currentSystem.slug}`);
    await loadSystems();
    await refreshSystemTable();
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
  }
}

async function deleteCurrentSystem() {
  if (!canEdit() || !state.currentSystem) return;
  const name = state.currentSystem.display_name;
  const table = state.currentSystem.physical_table;
  if (!confirm(`确定删除系统「${name}」？\n\n将永久删除数据库表 ${table} 及全部 ${state.currentSystem.row_count} 条数据，不可恢复。`)) return;
  try {
    await api(`/api/systems/${state.currentSystem.slug}`, { method: "DELETE" });
    showToast("系统已删除");
    state.currentSystem = null;
    localStorage.removeItem("currentSystemSlug");
    await loadSystems();
  } catch (err) {
    showToast(err.message);
  }
}

async function init() {
  if (!localStorage.getItem("token")) return (location.href = "/login");
  state.role = localStorage.getItem("role") || "viewer";
  $("#userInfo").textContent = `${localStorage.getItem("username")} (${state.role})`;
  try {
    bindEvents();
    await loadSystems();
    setMainMode(state.mode);
  } catch (err) {
    console.error(err);
    showToast(err.message || "页面初始化失败");
  }
}

init();
