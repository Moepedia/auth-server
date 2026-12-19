(() => {
  const TOKEN_KEY = "growlite_admin_token";

  const state = {
    token: localStorage.getItem(TOKEN_KEY) || "",
    statusFilter: "all",
    search: "",
    resetTargetId: null,
    searchTimer: null,
  };

  const els = {
    loginView: document.getElementById("login-view"),
    dashboardView: document.getElementById("dashboard-view"),
    loginForm: document.getElementById("login-form"),
    loginBtn: document.getElementById("login-btn"),
    loginError: document.getElementById("login-error"),
    adminPassword: document.getElementById("admin-password"),
    dbProvider: document.getElementById("db-provider-label"),
    statTotal: document.getElementById("stat-total"),
    statActive: document.getElementById("stat-active"),
    statBanned: document.getElementById("stat-banned"),
    searchInput: document.getElementById("search-input"),
    chips: Array.from(document.querySelectorAll(".chip")),
    tbody: document.getElementById("accounts-tbody"),
    refreshBtn: document.getElementById("refresh-btn"),
    logoutBtn: document.getElementById("logout-btn"),
    resetModal: document.getElementById("reset-modal"),
    resetForm: document.getElementById("reset-form"),
    resetTargetLabel: document.getElementById("reset-target-label"),
    resetNewPassword: document.getElementById("reset-new-password"),
    resetCancelBtn: document.getElementById("reset-cancel-btn"),
    toast: document.getElementById("toast"),
  };

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 2800);
  }

  function showLogin(errorMsg = "") {
    els.loginView.classList.remove("hidden");
    els.dashboardView.classList.add("hidden");
    if (errorMsg) {
      els.loginError.textContent = errorMsg;
      els.loginError.classList.remove("hidden");
    } else {
      els.loginError.classList.add("hidden");
    }
  }

  function showDashboard() {
    els.loginView.classList.add("hidden");
    els.dashboardView.classList.remove("hidden");
  }

  function formatDate(ms) {
    if (!ms) return "-";
    try {
      return new Date(Number(ms)).toLocaleString("id-ID", {
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return "-";
    }
  }

  function escapeHtml(text) {
    return String(text || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function api(path, options = {}) {
    const headers = {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    };
    if (state.token) {
      headers.Authorization = `Bearer ${state.token}`;
    }
    const res = await fetch(path, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && path !== "/api/admin/login") {
      state.token = "";
      localStorage.removeItem(TOKEN_KEY);
      showLogin(data.message || "Sesi admin berakhir.");
      throw new Error(data.message || "Unauthorized");
    }
    if (!res.ok || data.ok === false) {
      throw new Error(data.message || `HTTP ${res.status}`);
    }
    return data;
  }

  async function loadDashboard() {
    try {
      const qs = new URLSearchParams({
        status: state.statusFilter,
        search: state.search,
        limit: "200",
      });
      const [statsRes, accRes] = await Promise.all([
        api("/api/admin/stats"),
        api(`/api/admin/accounts?${qs.toString()}`),
      ]);

      els.dbProvider.textContent = `Database: ${String(statsRes.provider || "unknown").toUpperCase()}`;
      els.statTotal.textContent = statsRes.stats.total;
      els.statActive.textContent = statsRes.stats.active;
      els.statBanned.textContent = statsRes.stats.banned;

      renderAccounts(accRes.accounts || []);
    } catch (err) {
      if (state.token) {
        showToast(err.message || "Gagal memuat data");
      }
    }
  }

  function renderAccounts(accounts) {
    if (!accounts.length) {
      els.tbody.innerHTML = `<tr><td colspan="6" class="empty">Tidak ada akun yang cocok.</td></tr>`;
      return;
    }

    els.tbody.innerHTML = accounts
      .map((acc) => {
        const displayName = acc.username || acc.discordTag || "(tanpa username)";
        const isActive = acc.status === "active";
        const toggleLabel = isActive ? "Ban" : "Aktifkan";
        const toggleClass = isActive ? "danger" : "ok";
        const nextStatus = isActive ? "banned" : "active";
        return `
          <tr>
            <td>
              <div class="acc-primary">${escapeHtml(displayName)}</div>
              <div class="acc-sub">${escapeHtml(acc.discordTag || "")}</div>
            </td>
            <td class="mono">${escapeHtml(acc.discordId)}</td>
            <td><span class="pill ${isActive ? "active" : "banned"}">${isActive ? "AKTIF" : "BANNED"}</span></td>
            <td>${escapeHtml(formatDate(acc.createdAt))}</td>
            <td>${escapeHtml(formatDate(acc.lastLoginAt))}</td>
            <td class="right">
              <div class="row-actions">
                <button class="btn xs secondary" data-action="reset" data-id="${escapeHtml(acc.discordId)}" data-name="${escapeHtml(displayName)}">Reset PW</button>
                <button class="btn xs ${toggleClass}" data-action="status" data-id="${escapeHtml(acc.discordId)}" data-next="${nextStatus}">${toggleLabel}</button>
                <button class="btn xs ghost" data-action="delete" data-id="${escapeHtml(acc.discordId)}" data-name="${escapeHtml(displayName)}">Hapus</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  els.loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const password = els.adminPassword.value;
    els.loginBtn.disabled = true;
    els.loginError.classList.add("hidden");
    try {
      const data = await api("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({ password }),
      });
      state.token = data.token;
      localStorage.setItem(TOKEN_KEY, state.token);
      els.adminPassword.value = "";
      showDashboard();
      await loadDashboard();
    } catch (err) {
      els.loginError.textContent = err.message || "Gagal login";
      els.loginError.classList.remove("hidden");
    } finally {
      els.loginBtn.disabled = false;
    }
  });

  els.logoutBtn.addEventListener("click", () => {
    state.token = "";
    localStorage.removeItem(TOKEN_KEY);
    showLogin();
  });

  els.refreshBtn.addEventListener("click", () => {
    loadDashboard();
    showToast("Data diperbarui");
  });

  els.searchInput.addEventListener("input", () => {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(() => {
      state.search = els.searchInput.value.trim();
      loadDashboard();
    }, 220);
  });

  els.chips.forEach((chip) => {
    chip.addEventListener("click", () => {
      els.chips.forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      state.statusFilter = chip.dataset.status || "all";
      loadDashboard();
    });
  });

  els.tbody.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;

    if (action === "status") {
      const next = btn.dataset.next;
      try {
        await api(`/api/admin/accounts/${encodeURIComponent(id)}/status`, {
          method: "PATCH",
          body: JSON.stringify({ status: next }),
        });
        showToast(next === "banned" ? "Akun dibanned" : "Akun diaktifkan");
        loadDashboard();
      } catch (err) {
        showToast(err.message);
      }
    }

    if (action === "reset") {
      state.resetTargetId = id;
      els.resetTargetLabel.textContent = `${btn.dataset.name} (${id})`;
      els.resetNewPassword.value = "";
      els.resetModal.classList.remove("hidden");
      els.resetNewPassword.focus();
    }

    if (action === "delete") {
      const ok = window.confirm(`Hapus permanen akun ${btn.dataset.name} (${id})?`);
      if (!ok) return;
      try {
        await api(`/api/admin/accounts/${encodeURIComponent(id)}`, { method: "DELETE" });
        showToast("Akun dihapus");
        loadDashboard();
      } catch (err) {
        showToast(err.message);
      }
    }
  });

  els.resetCancelBtn.addEventListener("click", () => {
    els.resetModal.classList.add("hidden");
    state.resetTargetId = null;
  });

  els.resetForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.resetTargetId) return;
    const newPassword = els.resetNewPassword.value;
    try {
      await api(`/api/admin/accounts/${encodeURIComponent(state.resetTargetId)}/reset-password`, {
        method: "POST",
        body: JSON.stringify({ newPassword }),
      });
      els.resetModal.classList.add("hidden");
      state.resetTargetId = null;
      showToast("Password berhasil direset");
    } catch (err) {
      showToast(err.message);
    }
  });

  if (state.token) {
    showDashboard();
    loadDashboard();
  } else {
    showLogin();
  }
})();
