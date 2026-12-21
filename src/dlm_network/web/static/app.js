(() => {
  "use strict";

  const state = {
    tab: "overview",
    profileOverride: "",
    selectedJobId: null,
    jobs: [],
    runs: [],
    reports: [],
    ws: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function riskPillClass(lvl) {
    const u = String(lvl || "").toUpperCase();
    if (u === "CRITICAL" || u === "HIGH") return "pill-sev";
    if (u === "MEDIUM") return "pill-warn";
    if (u === "LOW") return "pill-info";
    return "pill-up";
  }

  function statusPillClass(st) {
    const u = String(st || "").toUpperCase();
    if (u === "COMPLETED" || u === "OK" || u === "CONFIRMED") return "pill-up";
    if (u === "RUNNING" || u === "QUEUED" || u === "BENIGN_CONTEXT") return "pill-info";
    if (u === "CANCELLED" || u === "NEEDS_MANUAL_REVIEW" || u === "LIKELY_FALSE_POSITIVE") return "pill-warn";
    if (u === "FAILED" || u === "ERROR") return "pill-sev";
    return "pill-info";
  }

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
      showAuth();
      throw new Error("Nicht authentifiziert");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  }

  function profileQuery() {
    return state.profileOverride ? `?profile=${encodeURIComponent(state.profileOverride)}` : "";
  }

  function showAuth() {
    $("app-shell").classList.add("hidden");
    $("auth-gate").classList.remove("hidden");
    if (state.ws) {
      try { state.ws.close(); } catch (_) {}
      state.ws = null;
    }
  }

  function showApp() {
    $("auth-gate").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    connectWS();
    refreshAll();
  }

  function connectWS() {
    if (state.ws && state.ws.readyState <= 1) return;
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/events`);
    state.ws = ws;
    const pill = $("ws-indicator");

    ws.onopen = () => {
      pill.className = "ws-pill ws-on";
      pill.innerHTML = `<span class="ws-dot"></span> LIVE`;
    };
    ws.onclose = () => {
      pill.className = "ws-pill ws-off";
      pill.innerHTML = `<span class="ws-dot"></span> OFFLINE`;
      state.ws = null;
    };
    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === "job_log" && msg.job_id === state.selectedJobId) {
        const term = $("terminal-output");
        term.textContent += (term.textContent ? "\n" : "") + msg.line;
        term.scrollTop = term.scrollHeight;
      } else if (msg.type === "job_created" || msg.type === "job_status") {
        loadJobs();
        if (msg.job_id === state.selectedJobId && msg.status && msg.status !== "running") {
          $("cancel-job-btn").classList.add("hidden");
        }
      } else if (msg.type === "heartbeat") {
        updateActiveBadge(msg.active_jobs || 0);
      }
    };
  }

  function updateActiveBadge(n) {
    const b = $("nav-active-jobs");
    b.textContent = String(n);
    b.classList.toggle("hidden", !n);
  }

  const tabMeta = {
    overview: ["Übersicht", "Live-Status der modularen Suite, Hardware-Profil und aktuelle Kennzahlen"],
    modules: ["Module & Steuerung", "Auto-entdeckte Plugins mit dynamischer Hardware-Verfügbarkeit"],
    monitor: ["Live-Monitor & Jobs", "Echtzeit-WebSocket-Stream und Job-Kontrolle"],
    runs: ["Läufe & Findings", "Alle erfassten Durchläufe, Evidenz-Validierung und offene Ports"],
    reports: ["Reports & Artefakte", "Direkter Zugriff auf PDF-, Interactive-HTML-, HTML- und Markdown-Reports"],
  };

  function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    const [t, s] = tabMeta[tab] || ["dlm-network", ""];
    $("page-title").textContent = t;
    $("page-subtitle").textContent = s;
  }

  async function loadOverview() {
    const d = await api(`/api/overview${profileQuery()}`);
    const hw = d.hardware || {};
    const lr = d.latest_run;
    updateActiveBadge(d.active_jobs || 0);

    $("kpi-grid").innerHTML = [
      ["accent-emerald", hw.profile || "software-only", "Hardware-Profil", hw.forced_profile ? "Vorschau aktiv" : "Live erkannt"],
      ["accent-cyan", `${d.modules_ready}/${d.modules_total}`, "Module bereit", "Modular erweiterbar"],
      ["accent-violet", `${hw.suite_tools_ok || 0}/${hw.suite_tools_total || 0}`, "Suite-Tools", "Suricata · Zeek · Zui · CyberChef"],
      ["accent-emerald", d.runs_total, "Läufe gesamt", `${d.reports_total} Reports verfügbar`],
      ["accent-amber", d.active_jobs, "Aktive Jobs", "Echtzeit via WebSocket"],
      ["accent-cyan", lr ? `${lr.adjusted_risk_level} (${lr.adjusted_risk_score})` : "–", "Letztes Risiko", "Bereinigt (5.33)"],
    ]
      .map(([cls, val, lbl, sub]) => `
        <div class="kpi-card ${cls}">
          <div class="kpi-val">${esc(val)}</div>
          <div class="kpi-lbl">${esc(lbl)}</div>
          <div class="kpi-sub">${esc(sub)}</div>
        </div>`)
      .join("");

    $("hw-profile-badge").textContent = hw.profile || "–";
    $("hw-body").innerHTML = `
      <div class="kv-grid">
        <div class="kv"><div class="kv-k">Flipper Zero</div><div class="kv-v">${hw.flipper_connected ? "VERBUNDEN" : "nicht aktiv"}</div></div>
        <div class="kv"><div class="kv-k">ESP32 / Marauder</div><div class="kv-v">${hw.marauder_connected ? "VERBUNDEN" : "nicht aktiv"}</div></div>
        <div class="kv"><div class="kv-k">USB-Serial Ports</div><div class="kv-v">${(hw.serial_ports || []).length}</div></div>
        <div class="kv"><div class="kv-k">Netzwerk-IFs</div><div class="kv-v">${(hw.interfaces || []).map((i) => esc(i.name)).join(", ") || "–"}</div></div>
      </div>`;

    if (lr) {
      $("latest-run-badge").textContent = lr.run_id;
      $("latest-run-body").innerHTML = `
        <div class="kv-grid">
          <div class="kv"><div class="kv-k">Pakete / Hosts</div><div class="kv-v">${esc(lr.packets)} / ${esc(lr.hosts)}</div></div>
          <div class="kv"><div class="kv-k">H1 APs (hidden)</div><div class="kv-v">${esc(lr.h1_aps)} (${esc(lr.h1_hidden)})</div></div>
          <div class="kv"><div class="kv-k">H1 BLE / Zyklen</div><div class="kv-v">${esc(lr.h1_ble)} / ${esc(lr.h1_cycles)}</div></div>
          <div class="kv"><div class="kv-k">Suricata (B7)</div><div class="kv-v">${esc(lr.suricata_status)} (${esc(lr.suricata_alerts)})</div></div>
          <div class="kv"><div class="kv-k">Zeek Logs (B7)</div><div class="kv-v">${esc(lr.zeek_status)} (${esc(lr.zeek_logs)})</div></div>
          <div class="kv"><div class="kv-k">SHA-256</div><div class="kv-v">${lr.manifest_verified} OK / ${lr.manifest_failed} Fail</div></div>
        </div>`;
    } else {
      $("latest-run-badge").textContent = "keiner";
      $("latest-run-body").textContent = "Noch kein abgeschlossener Lauf unter data/runs/ vorhanden.";
    }

    const tools = hw.suite_tools || [];
    $("suite-tools-badge").textContent = `${hw.suite_tools_ok || 0}/${tools.length} OK`;
    $("suite-tools-grid").innerHTML = tools
      .map((t) => `
        <div class="tool-chip">
          <span class="tool-name">${esc(t.tool)}</span>
          <span class="pill ${t.installed ? "pill-up" : "pill-warn"}">${t.installed ? "OK" : "FEHLT"}</span>
        </div>`)
      .join("");
  }

  async function loadModules() {
    const d = await api(`/api/modules${profileQuery()}`);
    const grid = $("modules-grid");
    grid.innerHTML = (d.modules || [])
      .map((m) => {
        const actionsHtml = (m.actions || [])
          .map((a) => `
            <div class="action-row">
              <div>
                <div class="action-title">${esc(a.label)} <span class="pill ${a.safety_tier === "authorized-active" ? "pill-warn" : "pill-info"}">${esc(a.safety_tier)}</span></div>
                <div class="action-desc">${esc(a.description)}${a.available ? "" : " · " + esc(a.availability_reason)}</div>
              </div>
              <button class="btn btn-primary btn-sm act-trigger"
                data-mod="${esc(m.module_id)}"
                data-act="${esc(a.action_id)}"
                ${a.available ? "" : "disabled"}>Start</button>
            </div>`)
          .join("");
        return `
          <div class="mod-card ${m.available ? "" : "mod-dim"}">
            <div class="card-head" style="margin-bottom:0">
              <div>
                <h3>${esc(m.name)}</h3>
                <div class="muted" style="font-size:11.5px"><code>${esc(m.module_id)}</code> &middot; v${esc(m.version)} &middot; Req: <code>${esc(m.hardware_requirement)}</code></div>
              </div>
              <span class="pill ${m.available ? "pill-up" : "pill-warn"}">${m.available ? "BEREIT" : "OPTIONAL"}</span>
            </div>
            <p class="muted" style="margin:0;font-size:12.5px">${esc(m.description)}</p>
            <div class="mod-tags">${(m.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("")}</div>
            <div class="action-list">${actionsHtml}</div>
            <div class="safety-line">${esc(m.safety_note)}</div>
          </div>`;
      })
      .join("");

    grid.querySelectorAll(".act-trigger").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mod = (d.modules || []).find((x) => x.module_id === btn.dataset.mod);
        const act = mod && (mod.actions || []).find((x) => x.action_id === btn.dataset.act);
        if (mod && act) openActionModal(mod, act);
      });
    });
  }

  function openActionModal(mod, act) {
    $("modal-title").textContent = `${mod.name} · ${act.label}`;
    $("modal-desc").textContent = act.description;
    const form = $("modal-form");
    const fields = (act.params || []).map((p) => {
      if (p.type === "boolean") {
        return `<div class="form-group checkbox-row">
          <input type="checkbox" id="p-${esc(p.name)}" name="${esc(p.name)}" ${p.default ? "checked" : ""} />
          <label for="p-${esc(p.name)}" style="margin:0">${esc(p.label)}</label>
        </div>`;
      }
      if (p.type === "select") {
        const opts = (p.choices || []).map((c) => `<option value="${esc(c)}" ${c === p.default ? "selected" : ""}>${esc(c)}</option>`).join("");
        return `<div class="form-group">
          <label for="p-${esc(p.name)}">${esc(p.label)}</label>
          <select id="p-${esc(p.name)}" name="${esc(p.name)}">${opts}</select>
          <small>${esc(p.description)}</small>
        </div>`;
      }
      const itype = p.type === "integer" ? "number" : "text";
      const minAttr = p.min != null ? `min="${p.min}"` : "";
      const maxAttr = p.max != null ? `max="${p.max}"` : "";
      return `<div class="form-group">
        <label for="p-${esc(p.name)}">${esc(p.label)}</label>
        <input id="p-${esc(p.name)}" name="${esc(p.name)}" type="${itype}" value="${esc(p.default ?? "")}" ${minAttr} ${maxAttr} ${p.required ? "required" : ""} />
        <small>${esc(p.description)}</small>
      </div>`;
    });

    form.innerHTML = `${fields.join("")}
      <div id="modal-err" class="form-error hidden"></div>
      <div class="modal-actions">
        <button type="button" id="modal-cancel" class="btn btn-ghost">Abbrechen</button>
        <button type="submit" class="btn btn-primary">Aktion ausf&uuml;hren</button>
      </div>`;

    $("modal-cancel").onclick = () => $("action-modal").classList.add("hidden");
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const params = {};
      for (const p of act.params || []) {
        const el = form.elements[p.name];
        if (!el) continue;
        if (p.type === "boolean") params[p.name] = el.checked;
        else if (p.type === "integer") params[p.name] = parseInt(el.value, 10);
        else params[p.name] = el.value;
      }
      try {
        const res = await api(`/api/modules/${encodeURIComponent(mod.module_id)}/actions/${encodeURIComponent(act.action_id)}`, {
          method: "POST",
          body: JSON.stringify({ params }),
        });
        $("action-modal").classList.add("hidden");
        state.selectedJobId = res.job.job_id;
        switchTab("monitor");
        await loadJobs();
        await selectJob(res.job.job_id);
        toast(`Job gestartet: ${res.job.job_id}`);
      } catch (err) {
        const er = $("modal-err");
        er.textContent = err.message;
        er.classList.remove("hidden");
      }
    };
    $("action-modal").classList.remove("hidden");
  }

  async function loadJobs() {
    const d = await api("/api/jobs?limit=30");
    state.jobs = d.jobs || [];
    updateActiveBadge(state.jobs.filter((j) => j.status === "running" || j.status === "queued").length);
    const list = $("jobs-list");
    if (!state.jobs.length) {
      list.innerHTML = `<div class="muted">Noch keine Jobs gestartet.</div>`;
      return;
    }
    list.innerHTML = state.jobs
      .map((j) => `
        <div class="job-item ${j.job_id === state.selectedJobId ? "active" : ""}" data-jid="${esc(j.job_id)}">
          <div class="job-item-head">
            <strong style="font-size:12.5px">${esc(j.label)}</strong>
            <span class="pill ${statusPillClass(j.status)}">${esc(j.status)}</span>
          </div>
          <div class="muted mono" style="font-size:11px">${esc(j.job_id)} &middot; ${esc(j.duration_sec)}s</div>
        </div>`)
      .join("");
    list.querySelectorAll(".job-item").forEach((el) => {
      el.addEventListener("click", () => selectJob(el.dataset.jid));
    });
  }

  async function selectJob(jid) {
    state.selectedJobId = jid;
    document.querySelectorAll(".job-item").forEach((el) => el.classList.toggle("active", el.dataset.jid === jid));
    const d = await api(`/api/jobs/${encodeURIComponent(jid)}?tail=500`);
    const job = d.job;
    $("terminal-title").textContent = `${job.label} (${job.status})`;
    $("terminal-output").textContent = (job.logs || []).join("\n") || "(noch keine Ausgabe)";
    $("terminal-output").scrollTop = $("terminal-output").scrollHeight;
    const cancelBtn = $("cancel-job-btn");
    const active = job.status === "running" || job.status === "queued";
    cancelBtn.classList.toggle("hidden", !active);
    cancelBtn.onclick = async () => {
      await api(`/api/jobs/${encodeURIComponent(jid)}/cancel`, { method: "POST" });
      toast(`Job abgebrochen: ${jid}`);
      loadJobs();
    };
  }

  async function loadRuns() {
    const d = await api("/api/runs?limit=60");
    state.runs = d.runs || [];
    renderRunsTable();
  }

  function renderRunsTable() {
    const q = ($("runs-filter").value || "").toLowerCase();
    const rows = state.runs.filter((r) => !q || `${r.run_id} ${r.adjusted_risk_level} ${r.mode}`.toLowerCase().includes(q));
    $("runs-tbody").innerHTML = rows
      .map((r) => `
        <tr class="clickable" data-rid="${esc(r.run_id)}">
          <td class="mono"><strong>${esc(r.run_id)}</strong></td>
          <td>${esc(r.mode)}</td>
          <td class="mono">${esc(r.packets)}</td>
          <td class="mono">${esc(r.hosts)}</td>
          <td class="mono">${esc(r.h1_aps)} / ${esc(r.h1_ble)}</td>
          <td class="mono">${esc(r.suricata_status)}(${esc(r.suricata_alerts)}) / ${esc(r.zeek_status)}(${esc(r.zeek_logs)})</td>
          <td><span class="pill ${riskPillClass(r.adjusted_risk_level)}">${esc(r.adjusted_risk_level)} (${esc(r.adjusted_risk_score)})</span></td>
          <td><span class="pill ${r.self_validation_ok === true ? "pill-up" : r.self_validation_ok === false ? "pill-sev" : "pill-info"}">${r.self_validation_ok === true ? "OK" : r.self_validation_ok === false ? "FAIL" : "–"}</span></td>
        </tr>`)
      .join("") || `<tr><td colspan="8" class="muted">Keine passenden Läufe.</td></tr>`;

    document.querySelectorAll("#runs-tbody tr.clickable").forEach((tr) => {
      tr.addEventListener("click", () => openRunDetail(tr.dataset.rid));
    });
  }

  async function openRunDetail(rid) {
    const d = await api(`/api/runs/${encodeURIComponent(rid)}`);
    $("run-detail-title").textContent = `Run-Detail: ${rid}`;
    const fv = d.validated_findings || [];
    const findingsHtml = fv.length
      ? `<table class="data-table"><thead><tr><th>Urteil</th><th>Konf.</th><th>Severity</th><th>Finding</th><th>Begründung</th></tr></thead><tbody>` +
        fv.map((f) => `<tr>
          <td><span class="pill ${statusPillClass(f.verdict)}">${esc(f.verdict)}</span></td>
          <td class="mono">${esc(f.confidence_pct)}%</td>
          <td><span class="pill ${riskPillClass(f.severity)}">${esc(f.severity)}</span></td>
          <td><strong>${esc(f.title)}</strong><div class="muted mono" style="font-size:11px">${esc(f.target)}</div></td>
          <td style="font-size:12px">${esc(f.rationale)}</td>
        </tr>`).join("") + `</tbody></table>`
      : `<div class="muted">Keine Finding-Validation-Daten vorhanden.</div>`;

    const portsHtml = (d.open_ports || []).length
      ? (d.open_ports || []).map((p) => `<span class="tag">${esc(p.ip)}:${esc(p.port)}/${esc(p.service)}</span>`).join(" ")
      : `<span class="muted">keine offenen Ports</span>`;

    $("run-detail-body").innerHTML = `
      <div class="mod-tags" style="margin-bottom:12px">
        <span class="tag">RF-Bänder: ${esc(d.rf_spectrum_active)}/${esc(d.rf_spectrum_total)}</span>
        <span class="tag">Offene Ports: ${(d.open_ports || []).length}</span>
      </div>
      <div style="margin-bottom:14px">${portsHtml}</div>
      ${findingsHtml}`;
    $("run-detail-card").classList.remove("hidden");
  }

  async function loadReports() {
    const d = await api("/api/reports?limit=100");
    state.reports = d.reports || [];
    renderReportsTable();
  }

  function renderReportsTable() {
    const q = ($("reports-filter").value || "").toLowerCase();
    const rows = state.reports.filter((r) => !q || `${r.name} ${r.ext}`.toLowerCase().includes(q));
    $("reports-tbody").innerHTML = rows
      .map((r) => `
        <tr>
          <td class="mono">${esc(r.name)}</td>
          <td><span class="pill pill-info">${esc(r.ext.toUpperCase())}</span></td>
          <td class="mono">${esc(fmtBytes(r.size_bytes))}</td>
          <td><a class="btn btn-ghost btn-sm" href="${esc(r.url)}" target="_blank" rel="noopener">Öffnen</a></td>
        </tr>`)
      .join("") || `<tr><td colspan="4" class="muted">Keine Reports gefunden.</td></tr>`;
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadModules(), loadJobs(), loadRuns(), loadReports()]);
    } catch (err) {
      if (err.message !== "Nicht authentifiziert") toast(`Fehler: ${err.message}`);
    }
  }

  // Event bindings
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  $("refresh-btn").addEventListener("click", refreshAll);
  $("profile-select").addEventListener("change", (ev) => {
    state.profileOverride = ev.target.value;
    loadOverview();
    loadModules();
  });
  $("runs-filter").addEventListener("input", renderRunsTable);
  $("reports-filter").addEventListener("input", renderReportsTable);
  $("run-detail-close").addEventListener("click", () => $("run-detail-card").classList.add("hidden"));
  $("modal-close").addEventListener("click", () => $("action-modal").classList.add("hidden"));

  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const tok = $("token-input").value.trim();
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    try {
      await api("/api/auth/login", { method: "POST", body: JSON.stringify({ token: tok }) });
      $("token-input").value = "";
      showApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    showAuth();
  });

  // Boot
  (async () => {
    try {
      const st = await fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => r.json());
      if (st.authenticated) showApp();
      else showAuth();
    } catch (_) {
      showAuth();
    }
  })();
})();
