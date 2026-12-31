(() => {
  "use strict";

  const state = {
    authenticated: false,
    username: "",
    csrfToken: "",
    readOnly: false,
    allowReadOnlyToggle: true,
    tabs: [],
    tabJobs: [],
    activeTabId: null,
    activePollTimer: null,
    activeRunningJobId: null,
    currentDir: "",
    currentFile: null,
    editingFile: false,
  };

  const $ = (id) => document.getElementById(id);

  function apiUrl(path) {
    // Subpath-safe relative resolution (works at / or /ops-xxxx/shell/)
    const clean = path.startsWith("/") ? path.slice(1) : path;
    const base = window.location.pathname.endsWith("/")
      ? window.location.pathname
      : `${window.location.pathname}/`;
    return `${base}${clean}`;
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (state.csrfToken && options.method && options.method !== "GET") {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    const resp = await fetch(apiUrl(path), {
      credentials: "same-origin",
      ...options,
      headers,
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/me") {
      showLogin();
      throw new Error("Session expired. Please sign in again.");
    }
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let idx = 0;
    let val = bytes;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function formatUptime(sec) {
    if (sec == null) return "n/a";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // --------------------------------------------------------------- Auth & Shell

  function showLogin() {
    state.authenticated = false;
    state.csrfToken = "";
    stopPolling();
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    $("login-password").value = "";
  }

  function updateReadOnlyUi() {
    const btn = $("readonly-toggle");
    const banner = $("readonly-banner");
    const runBtn = $("run-btn");
    const editBtn = $("viewer-edit-btn");
    const uploadBtn = $("files-upload-btn");
    if (state.readOnly) {
      btn.textContent = "READ-ONLY";
      btn.className = "pill pill-ro";
      banner.classList.remove("hidden");
      runBtn.disabled = true;
      editBtn.disabled = true;
      if (uploadBtn) uploadBtn.disabled = true;
    } else {
      btn.textContent = "READ-WRITE";
      btn.className = "pill pill-rw";
      banner.classList.add("hidden");
      runBtn.disabled = false;
      editBtn.disabled = false;
      if (uploadBtn) uploadBtn.disabled = false;
    }
    btn.disabled = !state.allowReadOnlyToggle;
  }

  async function enterApp(info) {
    state.authenticated = true;
    state.username = info.username;
    state.csrfToken = info.csrf_token;
    state.readOnly = Boolean(info.read_only);
    state.allowReadOnlyToggle = Boolean(info.allow_read_only_toggle);
    $("user-badge").textContent = state.username;
    updateReadOnlyUi();
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    await Promise.all([loadTabs(), loadSystemOverview()]);
  }

  async function checkSession() {
    try {
      const me = await apiFetch("/api/auth/me");
      if (me.version) $("login-version").textContent = `v${me.version}`;
      if (me.authenticated) {
        await enterApp(me);
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }

  // --------------------------------------------------------------- Terminal Tabs

  function stopPolling() {
    if (state.activePollTimer) {
      clearTimeout(state.activePollTimer);
      state.activePollTimer = null;
    }
  }

  async function loadTabs() {
    const data = await apiFetch("/api/tabs");
    state.tabs = data.tabs || [];
    if (!state.activeTabId || !state.tabs.some((t) => t.tab_id === state.activeTabId)) {
      state.activeTabId = state.tabs[0]?.tab_id || null;
    }
    renderTabs();
    if (state.activeTabId) {
      await loadTabJobs(state.activeTabId);
    }
  }

  function renderTabs() {
    const container = $("terminal-tabs");
    container.innerHTML = "";
    for (const tab of state.tabs) {
      const btn = document.createElement("div");
      btn.className = `term-tab${tab.tab_id === state.activeTabId ? " active" : ""}`;
      btn.setAttribute("role", "tab");
      btn.setAttribute("data-testid", `term-tab-${tab.tab_id}`);

      const label = document.createElement("span");
      label.textContent = tab.running_job_id ? `${tab.name} (running)` : tab.name;
      btn.appendChild(label);

      btn.addEventListener("click", async () => {
        state.activeTabId = tab.tab_id;
        renderTabs();
        await loadTabJobs(tab.tab_id);
      });

      if (state.tabs.length > 1) {
        const close = document.createElement("button");
        close.type = "button";
        close.className = "term-tab-close";
        close.textContent = "×";
        close.title = "Close tab";
        close.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          try {
            await apiFetch(`/api/tabs/${tab.tab_id}`, { method: "DELETE" });
            await loadTabs();
          } catch (err) {
            showToast(err.message);
          }
        });
        btn.appendChild(close);
      }
      container.appendChild(btn);
    }

    const active = state.tabs.find((t) => t.tab_id === state.activeTabId);
    if (active) {
      $("cwd-input").value = active.cwd;
      if (!state.currentDir) state.currentDir = active.cwd;
    }
  }

  async function loadTabJobs(tabId) {
    stopPolling();
    const data = await apiFetch(`/api/tabs/${tabId}/jobs?limit=30`);
    const jobs = data.jobs || [];
    state.tabJobs = jobs;
    renderJobs(jobs);
    const running = jobs.find((j) => j.status === "running");
    setRunningState(running ? running.job_id : null);
    if (running) {
      pollJob(running.job_id);
    }
  }

  function setRunningState(jobId) {
    state.activeRunningJobId = jobId;
    if (jobId) {
      $("stop-btn").classList.remove("hidden");
      $("run-btn").disabled = true;
    } else {
      $("stop-btn").classList.add("hidden");
      $("run-btn").disabled = state.readOnly;
    }
  }

  function pollJob(jobId) {
    stopPolling();
    state.activePollTimer = setTimeout(async () => {
      try {
        const job = await apiFetch(`/api/jobs/${jobId}`);
        if (state.activeTabId !== job.tab_id) {
          return;
        }
        const idx = state.tabJobs.findIndex((j) => j.job_id === job.job_id);
        if (idx >= 0) {
          state.tabJobs[idx] = job;
        } else {
          state.tabJobs.push(job);
        }
        renderJobs(state.tabJobs);
        if (job.status === "running") {
          setRunningState(job.job_id);
          pollJob(job.job_id);
        } else {
          setRunningState(null);
          const tab = state.tabs.find((t) => t.tab_id === job.tab_id);
          if (tab) {
            tab.cwd = job.cwd_after;
            tab.running_job_id = null;
            $("cwd-input").value = job.cwd_after;
            renderTabs();
          }
        }
      } catch (err) {
        showToast(err.message);
        setRunningState(null);
      }
    }, 450);
  }

  function renderJobs(jobs) {
    const feed = $("job-feed");
    if (!jobs.length) {
      feed.innerHTML = `<div class="metric-card muted">No commands executed in this tab yet. Enter a command above or click a preset.</div>`;
      return;
    }
    feed.innerHTML = "";
    const ordered = [...jobs].reverse();
    for (const job of ordered) {
      const card = document.createElement("article");
      card.className = "job-card";
      card.setAttribute("data-testid", `job-card-${job.job_id}`);

      let pillClass = "pill-ok";
      let pillText = `EXIT ${job.exit_code ?? 0}`;
      if (job.status === "running") {
        pillClass = "pill-run";
        pillText = "RUNNING";
      } else if (job.status === "killed") {
        pillClass = "pill-err";
        pillText = "KILLED";
      } else if (job.status === "timed_out") {
        pillClass = "pill-err";
        pillText = "TIMEOUT";
      } else if (job.exit_code !== 0) {
        pillClass = "pill-err";
      }

      const head = document.createElement("div");
      head.className = "job-head";
      head.innerHTML = `
        <div class="job-cmd">$ ${escapeHtml(job.command)}</div>
        <div class="job-meta">
          <span title="Working directory">${escapeHtml(job.cwd_before)}</span>
          <span class="pill ${pillClass}">${pillText}</span>
          <span>${job.duration_ms}ms</span>
        </div>
      `;

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-ghost btn-sm";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => {
        const combined = [job.stdout, job.stderr].filter(Boolean).join("\n");
        navigator.clipboard?.writeText(combined).then(() => showToast("Output copied"));
      });
      head.querySelector(".job-meta").appendChild(copyBtn);
      card.appendChild(head);

      const outPre = document.createElement("pre");
      outPre.className = "job-output";
      outPre.setAttribute("data-testid", "job-stdout");
      outPre.textContent = job.stdout || (job.status === "running" ? "(running...)" : "(no stdout)");
      card.appendChild(outPre);

      if (job.stderr) {
        const errPre = document.createElement("pre");
        errPre.className = "job-output job-stderr";
        errPre.setAttribute("data-testid", "job-stderr");
        errPre.textContent = job.stderr;
        card.appendChild(errPre);
      }

      if (job.truncated) {
        const warn = document.createElement("div");
        warn.className = "viewer-meta";
        warn.textContent = "Output truncated to server max_output_bytes limit.";
        card.appendChild(warn);
      }
      feed.appendChild(card);
    }
  }

  async function runCommand() {
    if (!state.activeTabId || state.readOnly) return;
    const cmd = $("cmd-input").value.trim();
    if (!cmd) return;
    const timeout = parseInt($("timeout-select").value, 10) || 60;
    try {
      const job = await apiFetch(`/api/tabs/${state.activeTabId}/exec`, {
        method: "POST",
        body: JSON.stringify({ command: cmd, timeout_seconds: timeout, wait_ms: 1200 }),
      });
      $("cmd-input").value = "";
      const tab = state.tabs.find((t) => t.tab_id === state.activeTabId);
      if (tab && job.cwd_after) {
        tab.cwd = job.cwd_after;
        $("cwd-input").value = job.cwd_after;
      }
      await loadTabJobs(state.activeTabId);
    } catch (err) {
      showToast(err.message);
    }
  }

  // --------------------------------------------------------------- Files

  async function loadDir(path) {
    try {
      const q = path ? `?path=${encodeURIComponent(path)}` : "";
      const data = await apiFetch(`/api/files/list${q}`);
      state.currentDir = data.path;
      $("files-path-input").value = data.path;
      $("files-list-title").textContent = data.path;
      $("files-list-count").textContent = String(data.count);
      $("files-up-btn").disabled = !data.parent;
      $("files-up-btn").dataset.parent = data.parent || "";

      const list = $("files-list");
      list.innerHTML = "";
      for (const entry of data.entries) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = `file-row${entry.is_dir ? " file-row-dir" : ""}${entry.is_secret ? " file-row-secret" : ""}`;
        const badge = entry.is_dir
          ? "DIR"
          : entry.is_secret
            ? "SECRET"
            : formatBytes(entry.size);
        row.innerHTML = `<span>${entry.is_dir ? "📁 " : "📄 "}${escapeHtml(entry.name)}</span><span class="muted">${badge}</span>`;
        row.addEventListener("click", () => {
          if (entry.is_dir) {
            loadDir(entry.path);
          } else {
            loadFile(entry.path, 1, 250);
          }
        });
        list.appendChild(row);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadFile(path, startLine = 1, endLine = 250) {
    try {
      const data = await apiFetch(
        `/api/files/read?path=${encodeURIComponent(path)}&start=${startLine}&end=${endLine}`
      );
      state.currentFile = data;
      state.editingFile = false;
      $("viewer-path").textContent = data.path;
      $("viewer-start").value = String(data.start_line || 1);
      $("viewer-end").value = String(data.end_line || endLine);
      $("viewer-meta").textContent =
        `${formatBytes(data.size)} · ${data.total_lines} lines · showing ${data.start_line}-${data.end_line} · sha256:${data.sha256.slice(0, 12)}`;
      const lines = data.content ? data.content.split("\n") : [];
      const numbered = lines
        .map((line, i) => `${String(data.start_line + i).padStart(4, " ")} | ${line}`)
        .join("\n");
      $("viewer-content").textContent = numbered || "(empty file)";
      $("viewer-content").classList.remove("hidden");
      $("viewer-editor").classList.add("hidden");
      $("viewer-save-btn").classList.add("hidden");
      $("viewer-edit-btn").textContent = "Edit";
    } catch (err) {
      showToast(err.message);
    }
  }

  async function searchFiles() {
    const q = $("files-search-input").value.trim();
    if (!q) return;
    try {
      const data = await apiFetch(
        `/api/files/search?path=${encodeURIComponent(state.currentDir)}&q=${encodeURIComponent(q)}`
      );
      $("viewer-path").textContent = `Search "${data.query}" in ${data.root}`;
      $("viewer-meta").textContent =
        `${data.count} match(es) across ${data.files_scanned} scanned files${data.truncated ? " (truncated)" : ""}`;
      $("viewer-content").textContent = data.matches.length
        ? data.matches.map((m) => `${m.path}:${m.line}: ${m.text}`).join("\n")
        : "No matches found.";
      $("viewer-content").classList.remove("hidden");
      $("viewer-editor").classList.add("hidden");
      $("viewer-save-btn").classList.add("hidden");
    } catch (err) {
      showToast(err.message);
    }
  }

  // --------------------------------------------------------------- System & Services

  async function loadSystemOverview() {
    try {
      const [sys, procs, ports] = await Promise.all([
        apiFetch("/api/system/overview"),
        apiFetch("/api/system/processes?limit=40"),
        apiFetch("/api/system/ports"),
      ]);
      $("host-badge").textContent = sys.hostname || "VDS";

      $("metrics-grid").innerHTML = `
        <div class="metric-card">
          <div class="metric-label">Host &amp; Kernel</div>
          <div class="metric-value">${escapeHtml(sys.hostname)}</div>
          <div class="metric-sub">${escapeHtml(sys.os)} (${escapeHtml(sys.arch)}) · up ${formatUptime(sys.uptime_seconds)}</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Load Average (${sys.cpu_count} cores)</div>
          <div class="metric-value">${sys.load_avg.join(" / ")}</div>
          <div class="metric-sub">User: ${escapeHtml(sys.user)} (uid ${sys.uid}) · Python ${escapeHtml(sys.python)}</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Memory</div>
          <div class="metric-value">${sys.memory.used_percent}%</div>
          <div class="metric-sub">${formatBytes(sys.memory.used_bytes)} / ${formatBytes(sys.memory.total_bytes)}</div>
          <progress class="bar-progress" max="100" value="${Math.min(100, Number(sys.memory.used_percent) || 0)}"></progress>
        </div>
        <div class="metric-card">
          <div class="metric-label">Root Disk (/)</div>
          <div class="metric-value">${sys.disk_root.used_percent}%</div>
          <div class="metric-sub">${formatBytes(sys.disk_root.used_bytes)} / ${formatBytes(sys.disk_root.total_bytes)}</div>
          <progress class="bar-progress" max="100" value="${Math.min(100, Number(sys.disk_root.used_percent) || 0)}"></progress>
        </div>
      `;

      $("proc-count").textContent = String(procs.count || 0);
      $("proc-tbody").innerHTML = (procs.processes || [])
        .map(
          (p) =>
            `<tr><td>${escapeHtml(p.pid)}</td><td>${escapeHtml(p.user)}</td><td>${escapeHtml(p.cpu)}</td><td>${escapeHtml(p.mem)}</td><td>${escapeHtml(p.etime)}</td><td>${escapeHtml(p.args.slice(0, 120))}</td></tr>`
        )
        .join("") || `<tr><td colspan="6" class="muted">${escapeHtml(procs.error || "No data")}</td></tr>`;

      $("ports-count").textContent = String(ports.count || 0);
      $("ports-tbody").innerHTML = (ports.ports || [])
        .map(
          (p) =>
            `<tr><td>${escapeHtml(p.proto)}</td><td>${escapeHtml(p.state)}</td><td>${escapeHtml(p.local)}</td><td>${escapeHtml(p.process)}</td></tr>`
        )
        .join("") || `<tr><td colspan="4" class="muted">${escapeHtml(ports.error || "No listening ports")}</td></tr>`;
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadServices() {
    try {
      const flt = $("svc-filter-input").value.trim();
      const data = await apiFetch(`/api/system/services?filter=${encodeURIComponent(flt)}`);
      $("svc-count").textContent = String(data.count || 0);
      const tbody = $("svc-tbody");
      tbody.innerHTML = "";
      if (!data.available) {
        tbody.innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(data.error || "systemd unavailable")}</td></tr>`;
        return;
      }
      for (const s of data.services) {
        const tr = document.createElement("tr");
        tr.className = "clickable";
        const pill = s.active === "active" ? "pill-ok" : "pill-err";
        tr.innerHTML = `<td>${escapeHtml(s.unit)}</td><td><span class="pill ${pill}">${escapeHtml(s.active)}</span></td><td>${escapeHtml(s.sub)}</td><td>${escapeHtml(s.description)}</td>`;
        tr.addEventListener("click", () => {
          $("journal-unit-input").value = s.unit;
          loadJournal();
        });
        tbody.appendChild(tr);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadJournal() {
    try {
      const unit = $("journal-unit-input").value.trim();
      const lines = $("journal-lines-select").value;
      const data = await apiFetch(
        `/api/system/journal?unit=${encodeURIComponent(unit)}&lines=${encodeURIComponent(lines)}`
      );
      $("journal-title").textContent = unit ? `Journald: ${unit}` : "Journald Logs (system)";
      $("journal-output").textContent = data.available
        ? data.content || "(no log entries)"
        : data.error || "journalctl unavailable";
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadAudit() {
    try {
      const data = await apiFetch("/api/audit?limit=150");
      $("audit-tbody").innerHTML = (data.events || [])
        .map(
          (e) =>
            `<tr><td>${escapeHtml(e.ts)}</td><td>${escapeHtml(e.event)}</td><td>${escapeHtml(e.actor)}</td><td>${escapeHtml(e.ip)}</td><td><span class="pill ${e.ok ? "pill-ok" : "pill-err"}">${e.ok ? "OK" : "FAIL"}</span></td><td>${escapeHtml(JSON.stringify(e.detail || {}))}</td></tr>`
        )
        .join("") || `<tr><td colspan="6" class="muted">No audit events yet.</td></tr>`;
    } catch (err) {
      showToast(err.message);
    }
  }

  // --------------------------------------------------------------- Wire Events

  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    $("login-submit").disabled = true;
    try {
      const info = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("login-username").value.trim(),
          password: $("login-password").value,
        }),
      });
      await enterApp(info);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      $("login-submit").disabled = false;
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST", body: "{}" });
    } catch {}
    showLogin();
  });

  $("readonly-toggle").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/settings/read-only", {
        method: "POST",
        body: JSON.stringify({ read_only: !state.readOnly }),
      });
      state.readOnly = Boolean(res.read_only);
      updateReadOnlyUi();
      showToast(state.readOnly ? "Read-Only mode enabled" : "Read-Write mode enabled");
    } catch (err) {
      showToast(err.message);
    }
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.section;
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel-section").forEach((s) => s.classList.remove("active"));
      btn.classList.add("active");
      $(`section-${target}`).classList.add("active");
      if (target === "files") loadDir(state.currentDir);
      if (target === "system") loadSystemOverview();
      if (target === "services") loadServices();
      if (target === "audit") loadAudit();
    });
  });

  $("new-tab-btn").addEventListener("click", async () => {
    try {
      const data = await apiFetch("/api/tabs", { method: "POST", body: "{}" });
      state.activeTabId = data.tab.tab_id;
      await loadTabs();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("set-cwd-btn").addEventListener("click", async () => {
    if (!state.activeTabId) return;
    try {
      const data = await apiFetch(`/api/tabs/${state.activeTabId}`, {
        method: "PATCH",
        body: JSON.stringify({ cwd: $("cwd-input").value.trim() }),
      });
      const tab = state.tabs.find((t) => t.tab_id === state.activeTabId);
      if (tab) tab.cwd = data.tab.cwd;
      $("cwd-input").value = data.tab.cwd;
      showToast(`CWD set to ${data.tab.cwd}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("cmd-input").value = chip.dataset.cmd;
      if (!state.readOnly) runCommand();
    });
  });

  $("run-btn").addEventListener("click", runCommand);
  $("cmd-input").addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
      ev.preventDefault();
      runCommand();
    }
  });

  $("stop-btn").addEventListener("click", async () => {
    if (!state.activeRunningJobId) return;
    try {
      await apiFetch(`/api/jobs/${state.activeRunningJobId}/kill`, { method: "POST", body: "{}" });
      showToast("Stop signal sent");
      if (state.activeTabId) await loadTabJobs(state.activeTabId);
    } catch (err) {
      showToast(err.message);
    }
  });

  $("files-go-btn").addEventListener("click", () => loadDir($("files-path-input").value.trim()));
  $("files-up-btn").addEventListener("click", () => {
    const parent = $("files-up-btn").dataset.parent;
    if (parent) loadDir(parent);
  });
  $("files-search-btn").addEventListener("click", searchFiles);
  $("files-upload-btn").addEventListener("click", () => {
    if (state.readOnly) return;
    $("files-upload-input").click();
  });
  $("files-upload-input").addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    const btn = $("files-upload-btn");
    btn.disabled = true;
    btn.textContent = "Uploading...";
    try {
      const targetDir = state.currentDir || $("files-path-input").value.trim();
      const qs = new URLSearchParams({ dir: targetDir, filename: file.name, overwrite: "1" });
      const resp = await fetch(apiUrl(`/api/files/upload?${qs.toString()}`), {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "X-CSRF-Token": state.csrfToken,
          "Content-Type": "application/octet-stream",
        },
        body: file,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
      showToast(`Uploaded ${data.filename} (${formatBytes(data.size)})`);
      await loadDir(targetDir);
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.textContent = "Upload";
      btn.disabled = state.readOnly;
    }
  });
  $("viewer-reload-btn").addEventListener("click", () => {
    if (!state.currentFile) return;
    loadFile(
      state.currentFile.path,
      parseInt($("viewer-start").value, 10) || 1,
      parseInt($("viewer-end").value, 10) || 250
    );
  });
  $("viewer-copy-btn").addEventListener("click", () => {
    const text = state.currentFile ? state.currentFile.content : $("viewer-content").textContent;
    navigator.clipboard?.writeText(text).then(() => showToast("Copied to clipboard"));
  });
  $("viewer-edit-btn").addEventListener("click", async () => {
    if (!state.currentFile || state.readOnly) return;
    if (!state.editingFile) {
      if (!state.currentFile.full_editable) {
        showToast("File is too large for inline editor (>1000 lines)");
        return;
      }
      // Reload full file from line 1 before editing
      const full = await apiFetch(
        `/api/files/read?path=${encodeURIComponent(state.currentFile.path)}&start=1&max_lines=1000`
      );
      state.currentFile = full;
      state.editingFile = true;
      $("viewer-editor").value = full.content;
      $("viewer-content").classList.add("hidden");
      $("viewer-editor").classList.remove("hidden");
      $("viewer-save-btn").classList.remove("hidden");
      $("viewer-edit-btn").textContent = "Cancel";
    } else {
      state.editingFile = false;
      $("viewer-editor").classList.add("hidden");
      $("viewer-content").classList.remove("hidden");
      $("viewer-save-btn").classList.add("hidden");
      $("viewer-edit-btn").textContent = "Edit";
    }
  });
  $("viewer-save-btn").addEventListener("click", async () => {
    if (!state.currentFile) return;
    try {
      await apiFetch("/api/files/write", {
        method: "POST",
        body: JSON.stringify({
          path: state.currentFile.path,
          content: $("viewer-editor").value,
          expected_sha256: state.currentFile.sha256,
        }),
      });
      showToast("File saved atomically");
      await loadFile(state.currentFile.path, 1, 250);
    } catch (err) {
      showToast(err.message);
    }
  });

  $("system-refresh-btn").addEventListener("click", loadSystemOverview);
  $("svc-refresh-btn").addEventListener("click", loadServices);
  $("journal-load-btn").addEventListener("click", loadJournal);
  $("journal-copy-btn").addEventListener("click", () => {
    navigator.clipboard?.writeText($("journal-output").textContent).then(() => showToast("Logs copied"));
  });
  $("audit-refresh-btn").addEventListener("click", loadAudit);

  checkSession();
})();
