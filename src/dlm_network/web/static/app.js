(() => {
  "use strict";

  const LS_KEY = "dlm_suite_ui_state_v1";
  const VALID_TABS = new Set(["overview", "modules", "upload", "monitor", "runs", "diff", "rf", "schedules", "reports", "config", "audit"]);

  const state = {
    tab: "overview",
    role: "operator",
    profileOverride: "",
    selectedJobId: null,
    selectedRunId: null,
    selectedReport: null,
    selectedFile: null,
    jobs: [],
    runs: [],
    reports: [],
    ws: null,
  };

  function saveUiState() {
    const payload = {
      tab: state.tab,
      profileOverride: state.profileOverride,
      selectedRunId: state.selectedRunId,
      selectedJobId: state.selectedJobId,
      selectedReport: state.selectedReport,
      suiteEngine: $("suite-engine-sel") ? $("suite-engine-sel").value : "suricata",
      zeekFile: $("suite-zeek-file") ? $("suite-zeek-file").value : "conn.log",
      hideOffload: $("hide-offload-cb") ? $("hide-offload-cb").checked : true,
    };
    try { localStorage.setItem(LS_KEY, JSON.stringify(payload)); } catch (_) {}
    let hash = `#${state.tab}`;
    if (state.tab === "runs" && state.selectedRunId) hash += `/${encodeURIComponent(state.selectedRunId)}`;
    else if (state.tab === "monitor" && state.selectedJobId) hash += `/${encodeURIComponent(state.selectedJobId)}`;
    else if (state.tab === "reports" && state.selectedReport && state.selectedReport.name) hash += `/${encodeURIComponent(state.selectedReport.name)}`;
    if (location.hash !== hash) {
      try { history.replaceState(null, "", hash); } catch (_) { location.hash = hash; }
    }
  }

  function loadPersistedState() {
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(LS_KEY) || "{}") || {}; } catch (_) {}
    const h = (location.hash || "").replace(/^#/, "");
    if (h) {
      const [hTab, hSub] = h.split("/", 2);
      if (VALID_TABS.has(hTab)) saved.tab = hTab;
      if (hTab === "runs" && hSub) saved.selectedRunId = decodeURIComponent(hSub);
      if (hTab === "monitor" && hSub) saved.selectedJobId = decodeURIComponent(hSub);
      if (hTab === "reports" && hSub) saved.selectedReport = { name: decodeURIComponent(hSub) };
    }
    if (VALID_TABS.has(saved.tab)) state.tab = saved.tab;
    if (typeof saved.profileOverride === "string") state.profileOverride = saved.profileOverride;
    if (saved.selectedRunId) state.selectedRunId = saved.selectedRunId;
    if (saved.selectedJobId) state.selectedJobId = saved.selectedJobId;
    if (saved.selectedReport) state.selectedReport = saved.selectedReport;
    if ($("profile-select")) $("profile-select").value = state.profileOverride;
    if ($("suite-engine-sel") && saved.suiteEngine) $("suite-engine-sel").value = saved.suiteEngine;
    if ($("suite-zeek-file") && saved.zeekFile) $("suite-zeek-file").value = saved.zeekFile;
    if ($("hide-offload-cb") && typeof saved.hideOffload === "boolean") $("hide-offload-cb").checked = saved.hideOffload;
  }

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function riskPill(l) {
    const u = String(l || "").toUpperCase();
    return (u === "CRITICAL" || u === "HIGH") ? "pill-sev" : u === "MEDIUM" ? "pill-warn" : u === "LOW" ? "pill-info" : "pill-up";
  }

  function statusPill(s) {
    const u = String(s || "").toUpperCase();
    if (["COMPLETED", "OK", "CONFIRMED", "HEALTHY"].includes(u)) return "pill-up";
    if (["RUNNING", "QUEUED", "BENIGN_CONTEXT", "DETECTED"].includes(u)) return "pill-info";
    if (["CANCELLED", "NEEDS_MANUAL_REVIEW", "LIKELY_FALSE_POSITIVE"].includes(u)) return "pill-warn";
    if (["FAILED", "ERROR", "UNRESPONSIVE_ZERO_BYTES", "PERMISSION_DENIED", "PROBE_ERROR"].includes(u)) return "pill-sev";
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
    const isForm = opts.body instanceof FormData;
    const headers = isForm ? (opts.headers || {}) : { "Content-Type": "application/json", ...(opts.headers || {}) };
    const res = await fetch(path, { credentials: "same-origin", ...opts, headers });
    if (res.status === 401) { showAuth(); throw new Error("Nicht authentifiziert"); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  }

  const profileQuery = () => state.profileOverride ? `?profile=${encodeURIComponent(state.profileOverride)}` : "";

  let _qjobPollTimer = null;
  let _wsReconnectTimer = null;
  let _wsBackoffMs = 1500;
  let _authActive = false;
  let _jobReqSeq = 0;
  let _runReqSeq = 0;

  function showAuth() {
    _authActive = false;
    clearTimeout(_qjobPollTimer);
    clearTimeout(_wsReconnectTimer);
    $("app-shell").classList.add("hidden");
    $("auth-gate").classList.remove("hidden");
    if (state.ws) { try { state.ws.close(); } catch (_) {} state.ws = null; }
  }

  function showApp(role) {
    _authActive = true;
    _wsBackoffMs = 1500;
    state.role = role || "operator";
    $("role-badge").textContent = state.role;
    $("role-badge").className = `pill ${state.role === "operator" ? "pill-up" : "pill-info"}`;
    $("auth-gate").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    loadPersistedState();
    switchTab(state.tab, true);
    connectWS();
    refreshAll().then(() => restoreSubView());
  }

  async function restoreSubView() {
    try {
      if (state.tab === "runs" && state.selectedRunId) {
        await openRunDetail(state.selectedRunId);
      } else if (state.tab === "monitor" && state.selectedJobId) {
        await selectJob(state.selectedJobId);
      } else if (state.tab === "reports" && state.selectedReport && state.selectedReport.name) {
        const rep = state.reports.find((r) => r.name === state.selectedReport.name);
        if (rep) await openReportPreview(rep);
      }
    } catch (_) {}
  }

  function connectWS() {
    if (!_authActive) return;
    if (state.ws && state.ws.readyState <= 1) return;
    clearTimeout(_wsReconnectTimer);
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/events`);
    state.ws = ws;
    ws.onopen = () => {
      _wsBackoffMs = 1500;
      $("ws-indicator").className = "ws-pill ws-on";
      $("ws-indicator").innerHTML = `<span class="ws-dot"></span> LIVE`;
    };
    ws.onclose = () => {
      $("ws-indicator").className = "ws-pill ws-off";
      $("ws-indicator").innerHTML = `<span class="ws-dot"></span> OFFLINE`;
      state.ws = null;
      if (_authActive) {
        _wsReconnectTimer = setTimeout(connectWS, _wsBackoffMs);
        _wsBackoffMs = Math.min(15000, Math.round(_wsBackoffMs * 1.6));
      }
    };
    ws.onmessage = (ev) => {
      let msg; try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === "job_log" && msg.job_id === state.selectedJobId) {
        const term = $("terminal-output");
        if (term.textContent === "(keine Ausgabe)" || term.textContent.startsWith("(wartet auf suite-engine")) term.textContent = "";
        term.textContent += (term.textContent ? "\n" : "") + msg.line;
        term.scrollTop = term.scrollHeight;
      } else if (msg.type === "job_created" || msg.type === "job_status") {
        loadJobs();
        if (msg.type === "job_status" && msg.job_id === state.selectedJobId) {
          selectJob(state.selectedJobId);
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
    overview: ["Übersicht", "Live-Status, Hardware-Profil, Suite-Werkzeuge & KPIs"],
    modules: ["Module & Steuerung", "Auto-entdeckte Drop-in-Plugins (mit/ohne Flipper & Marauder)"],
    upload: ["Upload & Analyse", "PCAP/PCAPNG, Suricata eve.json & Marauder-/Zeek-Logs hochladen"],
    monitor: ["Live-Monitor & Jobs", "Echtzeit-WebSocket-Logs & isolierte Worker-Queue"],
    runs: ["Läufe, Topologie & Suite", "Run-Explorer, interaktiver Asset-Graph & Suricata/Zeek-Logs"],
    diff: ["Run-Diff & Drift", "Baseline-Vergleich, Jaccard-Stabilität & Risiko-Delta"],
    rf: ["RF/BLE & USB-Health", "USB-Hotplug-Wächter, ESP32-C5 Health & Kanal-/RSSI-Charts"],
    schedules: ["Schedules & Alerts", "Zeitgesteuerte Baseline-Läufe & optionale HTTP(S)-Webhooks"],
    reports: ["Reports & Viewer", "Direktvorschau für PDF/HTML/Markdown & Download"],
    config: ["Konfiguration", "target.yaml sicher im Browser prüfen, bearbeiten & sichern"],
    audit: ["Audit-Log & RBAC", "Revisionssicheres Aktionsprotokoll & Rollenmodell"],
  };

  function switchTab(tab, skipSave = false) {
    if (!VALID_TABS.has(tab)) tab = "overview";
    state.tab = tab;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    const [t, s] = tabMeta[tab] || ["dlm-network", ""];
    $("page-title").textContent = t;
    $("page-subtitle").textContent = s;
    if (tab === "monitor" && state.selectedJobId) selectJob(state.selectedJobId, true);
    if (tab !== "monitor") clearTimeout(_qjobPollTimer);
    if (tab === "rf") { loadUsbHealth(false); loadRfTelemetry(); }
    if (tab === "schedules") loadSchedules();
    if (tab === "config") loadConfig();
    if (tab === "audit") loadAudit();
    if (!skipSave) saveUiState();
  }

  async function loadOverview() {
    const d = await api(`/api/overview${profileQuery()}`);
    const hw = d.hardware || {}; const lr = d.latest_run;
    updateActiveBadge(d.active_jobs || 0);
    $("worker-mode-label").textContent = d.worker_mode || "local";
    const tools = hw.suite_tools || [];
    const restricted = Boolean(d.restricted_container);
    const isHostOnlyTool = (t) => Boolean(restricted && !t.container_supported && t.tool !== "cyberchef" && !t.installed);
    const hostOnlyCount = tools.filter(isHostOnlyTool).length;
    const containerTotal = tools.length - hostOnlyCount;
    const okCount = hw.suite_tools_ok || 0;
    const realMissingCount = Math.max(0, containerTotal - okCount);
    const suiteKpiVal = hostOnlyCount > 0 ? `${okCount}/${containerTotal} (+${hostOnlyCount})` : `${okCount}/${tools.length}`;
    const suiteKpiSub = hostOnlyCount > 0 ? `Container aktiv · ${hostOnlyCount} Host-GUI` : "Suricata · Zeek · Zui";
    $("kpi-grid").innerHTML = [
      ["accent-emerald", hw.profile || "software-only", "Hardware-Profil", hw.forced_profile ? "Vorschau" : "Live"],
      ["accent-cyan", `${d.modules_ready}/${d.modules_total}`, "Module bereit", "Drop-in erweiterbar"],
      ["accent-violet", suiteKpiVal, "Suite-Tools", suiteKpiSub],
      ["accent-emerald", d.runs_total, "Läufe gesamt", `${d.reports_total} Reports`],
      ["accent-amber", d.schedules_total || 0, "Schedules", `Worker: ${d.worker_mode}`],
      ["accent-cyan", lr ? `${lr.adjusted_risk_level} (${lr.adjusted_risk_score})` : "–", "Letztes Risiko", "Bereinigt (5.33)"],
    ].map(([c, v, l, s]) => `<div class="kpi-card ${c}"><div class="kpi-val">${esc(v)}</div><div class="kpi-lbl">${esc(l)}</div><div class="kpi-sub">${esc(s)}</div></div>`).join("");

    $("hw-profile-badge").textContent = hw.profile || "–";
    $("hw-body").innerHTML = `<div class="kv-grid">
      <div class="kv"><div class="kv-k">Flipper Zero</div><div class="kv-v">${hw.flipper_connected ? "VERBUNDEN" : "nicht aktiv"}</div></div>
      <div class="kv"><div class="kv-k">ESP32 / Marauder</div><div class="kv-v">${hw.marauder_connected ? "VERBUNDEN" : "nicht aktiv"}</div></div>
      <div class="kv"><div class="kv-k">USB-Serial Ports</div><div class="kv-v">${(hw.serial_ports || []).length}</div></div>
      <div class="kv"><div class="kv-k">Interfaces</div><div class="kv-v">${(hw.interfaces || []).map((i) => esc(i.name)).join(", ") || "–"}</div></div>
    </div>`;

    if (lr) {
      $("latest-run-badge").textContent = lr.run_id;
      $("latest-run-body").innerHTML = `<div class="kv-grid">
        <div class="kv"><div class="kv-k">Pakete / Hosts</div><div class="kv-v">${esc(lr.packets)} / ${esc(lr.hosts)}</div></div>
        <div class="kv"><div class="kv-k">H1 APs (hidden)</div><div class="kv-v">${esc(lr.h1_aps)} (${esc(lr.h1_hidden)})</div></div>
        <div class="kv"><div class="kv-k">H1 BLE / Zyklen</div><div class="kv-v">${esc(lr.h1_ble)} / ${esc(lr.h1_cycles)}</div></div>
        <div class="kv"><div class="kv-k">Suricata (B7)</div><div class="kv-v">${esc(lr.suricata_status)} (${esc(lr.suricata_alerts)})</div></div>
        <div class="kv"><div class="kv-k">Zeek Logs (B7)</div><div class="kv-v">${esc(lr.zeek_status)} (${esc(lr.zeek_logs)})</div></div>
        <div class="kv"><div class="kv-k">SHA-256</div><div class="kv-v">${lr.manifest_verified} OK / ${lr.manifest_failed} Fail</div></div>
      </div>`;
    } else {
      $("latest-run-badge").textContent = "–";
      $("latest-run-body").innerHTML = `<div class="muted">Noch kein abgeschlossener Lauf vorhanden.</div>`;
    }
    const toolsList = hw.suite_tools || [];
    const restrictedFlag = Boolean(d.restricted_container);
    const isHostOnly = (t) => Boolean(restrictedFlag && !t.container_supported && t.tool !== "cyberchef" && !t.installed);
    const hostCnt = toolsList.filter(isHostOnly).length;
    const contTotal = toolsList.length - hostCnt;
    const okCnt = hw.suite_tools_ok || 0;
    const missingCnt = Math.max(0, contTotal - okCnt);
    $("suite-tools-badge").textContent = hostCnt > 0
      ? `${okCnt}/${contTotal} Container · +${hostCnt} Host`
      : `${okCnt}/${toolsList.length} OK`;
    if ($("suite-install-btn")) {
      $("suite-install-btn").textContent = missingCnt > 0 ? `Fehlende installieren (${missingCnt})` : "Installationsplan";
      $("suite-install-btn").className = missingCnt > 0 ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
    }
    $("suite-tools-grid").innerHTML = toolsList.map((t) => {
      const kind = (t.kind || "cli").toUpperCase();
      const hostOnly = isHostOnly(t);
      const pillCls = t.installed ? "pill-up" : (hostOnly ? "pill-info" : "pill-warn");
      const pillTxt = t.installed ? (t.tool === "cyberchef" ? "ÖFFNEN" : "OK") : (hostOnly ? "HOST" : "FEHLT");
      const tip = t.installed
        ? `${t.role || t.tool} · ${t.path || "OK"}`
        : (hostOnly
          ? `${t.role || t.tool} · Desktop-/GUI-Tool (läuft auf dem Host – klicken für Befehl)`
          : `${t.role || t.tool} · Fehlt – klicken für Installation`);
      const cls = t.installed
        ? (t.tool === "cyberchef" ? "tool-chip tool-chip-open" : "tool-chip")
        : (hostOnly ? "tool-chip tool-chip-open" : "tool-chip tool-chip-missing");
      return `<button type="button" class="${cls}" data-tool="${esc(t.tool)}" data-host-only="${hostOnly ? "1" : "0"}" title="${esc(tip)}">
        <span class="tool-name">${esc(t.tool)} <small class="tool-kind">${esc(kind)}</small></span>
        <span class="pill ${pillCls}">${pillTxt}</span>
      </button>`;
    }).join("");
    document.querySelectorAll("#suite-tools-grid .tool-chip-missing, #suite-tools-grid [data-host-only='1']").forEach((el) => {
      el.onclick = () => openSuiteInstallModal();
    });
    document.querySelectorAll("#suite-tools-grid .tool-chip-open[data-tool='cyberchef']").forEach((el) => {
      el.onclick = () => window.open("/api/suite/cyberchef/index.html", "_blank", "noopener");
    });
  }

  async function copyToClipboard(text, btn) {
    const done = () => {
      if (!btn) return;
      const prev = btn.textContent;
      btn.textContent = "Kopiert!";
      setTimeout(() => btn.textContent = prev, 1200);
    };
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        done();
        return;
      }
    } catch (_) {}
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (_) {}
    ta.remove();
  }

  async function triggerSuiteInstall(target) {
    if (state.role !== "operator") {
      toast("Operator-Berechtigung erforderlich");
      return;
    }
    try {
      const res = await api("/api/suite/install", {
        method: "POST",
        body: JSON.stringify({ target }),
      });
      $("suite-install-modal").classList.add("hidden");
      toast(`Installations-Job gestartet: ${target}`);
      switchTab("monitor");
      await loadJobs();
      if (res.job && res.job.job_id) await selectJob(res.job.job_id);
    } catch (err) {
      toast(`Fehler: ${err.message}`);
    }
  }

  async function openSuiteInstallModal() {
    $("suite-install-modal").classList.remove("hidden");
    $("suite-install-tbody").innerHTML = `<tr><td colspan="5" class="muted">Lade Installationsplan …</td></tr>`;
    const isOp = state.role === "operator";
    if ($("suite-install-all-btn")) $("suite-install-all-btn").disabled = !isOp;
    if ($("suite-install-cli-btn")) $("suite-install-cli-btn").disabled = !isOp;
    try {
      const p = await api("/api/suite/install-plan");
      $("suite-install-note").textContent = p.container_note || "";
      $("suite-cmd-all").textContent = p.host_install_all_cmd || "sudo ./scripts/install_postcapture_tools.sh --all";
      $("suite-cmd-cli").textContent = p.host_install_cli_cmd || "sudo ./scripts/install_postcapture_tools.sh --cli-only";
      $("suite-cmd-check").textContent = p.host_check_cmd || "./scripts/install_postcapture_tools.sh --check";
      if (p.apt_install_cmd) {
        $("suite-cmd-apt").textContent = p.apt_install_cmd;
        $("suite-apt-row").classList.remove("hidden");
      } else {
        $("suite-apt-row").classList.add("hidden");
      }
      const rows = p.tools || [];
      $("suite-install-tbody").innerHTML = rows.map((t) => {
        const kind = (t.kind || "cli").toUpperCase();
        const cmd = t.installed ? (t.path || "OK") : (t.install_cmd || t.install_hint || "");
        const hostOnly = Boolean(p.restricted_container && !t.container_supported && t.tool !== "cyberchef" && !t.installed);
        const statusPill = t.installed
          ? `<span class="pill pill-up">OK</span>`
          : (hostOnly
            ? `<span class="pill pill-info" title="Optionales Desktop-/GUI-Tool – läuft auf dem Host statt im Headless-Container">HOST</span>`
            : `<span class="pill pill-warn">FEHLT</span>`);
        const actionCell = t.installed
          ? (t.web_url
            ? `<div class="suite-cmd-line"><code class="muted">${esc(cmd)}</code><a class="btn btn-primary btn-sm" href="${esc(t.web_url)}" target="_blank" rel="noopener">Öffnen</a></div>`
            : `<code class="muted">${esc(cmd)}</code>`)
          : hostOnly
            ? `<div class="suite-cmd-line"><code>${esc(cmd)}</code><div style="display:flex;gap:5px;flex-shrink:0"><button type="button" class="btn btn-ghost btn-sm suite-row-copy" data-cmd="${esc(cmd)}">Copy</button></div></div>`
            : `<div class="suite-cmd-line"><code>${esc(cmd)}</code><div style="display:flex;gap:5px;flex-shrink:0"><button type="button" class="btn btn-primary btn-sm suite-row-install" data-tool="${esc(t.tool)}" ${isOp ? "" : "disabled"}>Installieren</button><button type="button" class="btn btn-ghost btn-sm suite-row-copy" data-cmd="${esc(cmd)}">Copy</button></div></div>`;
        return `<tr>
          <td class="mono"><strong>${esc(t.tool)}</strong></td>
          <td><span class="pill ${kind === "CLI" ? "pill-info" : "pill-warn"}">${esc(kind)}</span></td>
          <td>${statusPill}</td>
          <td>${esc(t.role || "")}</td>
          <td>${actionCell}</td>
        </tr>`;
      }).join("");
      document.querySelectorAll(".suite-row-install").forEach((b) => {
        b.onclick = () => triggerSuiteInstall(b.dataset.tool || "all");
      });
      document.querySelectorAll(".suite-row-copy").forEach((b) => {
        b.onclick = () => copyToClipboard(b.dataset.cmd || "", b);
      });
    } catch (err) {
      $("suite-install-tbody").innerHTML = `<tr><td colspan="5" class="muted">Fehler: ${esc(err.message)}</td></tr>`;
    }
  }

  async function loadModules() {
    const d = await api(`/api/modules${profileQuery()}`);
    const isOp = state.role === "operator";
    $("modules-grid").innerHTML = (d.modules || []).map((m) => {
      const actionsHtml = (m.actions || []).map((a) => `
        <div class="action-row">
          <div>
            <div class="action-title">${esc(a.label)} <span class="pill ${a.safety_tier === "authorized-active" ? "pill-warn" : "pill-info"}">${esc(a.safety_tier)}</span></div>
            <div class="action-desc">${esc(a.description)}${a.available ? "" : " · " + esc(a.availability_reason)}</div>
          </div>
          <button class="btn btn-primary btn-sm act-trigger" data-mod="${esc(m.module_id)}" data-act="${esc(a.action_id)}" ${a.available && isOp ? "" : "disabled"}>Start</button>
        </div>`).join("");
      return `<div class="mod-card ${m.available ? "" : "mod-dim"}">
        <div class="card-head" style="margin-bottom:0">
          <div><h3>${esc(m.name)}</h3><div class="muted" style="font-size:11px"><code>${esc(m.module_id)}</code> · v${esc(m.version)} · Req: <code>${esc(m.hardware_requirement)}</code></div></div>
          <span class="pill ${m.available ? "pill-up" : "pill-warn"}">${m.available ? "BEREIT" : "OPTIONAL"}</span>
        </div>
        <p class="muted" style="margin:0;font-size:12px">${esc(m.description)}</p>
        <div class="mod-tags">${(m.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("")}</div>
        <div class="action-list">${actionsHtml}</div>
        <div class="safety-line">${esc(m.safety_note)}</div>
      </div>`;
    }).join("");
    document.querySelectorAll(".act-trigger").forEach((btn) => btn.addEventListener("click", () => {
      const mod = (d.modules || []).find((x) => x.module_id === btn.dataset.mod);
      const act = mod && (mod.actions || []).find((x) => x.action_id === btn.dataset.act);
      if (mod && act) openActionModal(mod, act);
    }));
  }

  function openActionModal(mod, act) {
    $("modal-title").textContent = `${mod.name} · ${act.label}`;
    $("modal-desc").textContent = act.description;
    const form = $("modal-form");
    form.innerHTML = (act.params || []).map((p) => {
      if (p.type === "boolean") return `<div class="form-group checkbox-row"><input type="checkbox" name="${esc(p.name)}" ${p.default ? "checked" : ""} /><label style="margin:0">${esc(p.label)}</label></div>`;
      if (p.type === "select") return `<div class="form-group"><label>${esc(p.label)}</label><select name="${esc(p.name)}">${(p.choices || []).map((c) => `<option value="${esc(c)}" ${c === p.default ? "selected" : ""}>${esc(c)}</option>`).join("")}</select><small>${esc(p.description)}</small></div>`;
      return `<div class="form-group"><label>${esc(p.label)}</label><input name="${esc(p.name)}" type="${p.type === "integer" ? "number" : "text"}" value="${esc(p.default ?? "")}" ${p.min != null ? `min="${p.min}"` : ""} ${p.max != null ? `max="${p.max}"` : ""} ${p.required ? "required" : ""} /><small>${esc(p.description)}</small></div>`;
    }).join("") + `<div id="modal-err" class="form-error hidden"></div><div class="modal-actions"><button type="button" id="modal-cancel" class="btn btn-ghost">Abbrechen</button><button type="submit" class="btn btn-primary">Ausführen</button></div>`;
    $("modal-cancel").onclick = () => $("action-modal").classList.add("hidden");
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const params = {};
      for (const p of act.params || []) {
        const el = form.elements[p.name]; if (!el) continue;
        params[p.name] = p.type === "boolean" ? el.checked : p.type === "integer" ? parseInt(el.value, 10) : el.value;
      }
      try {
        const res = await api(`/api/modules/${encodeURIComponent(mod.module_id)}/actions/${encodeURIComponent(act.action_id)}`, { method: "POST", body: JSON.stringify({ params }) });
        $("action-modal").classList.add("hidden");
        state.selectedJobId = res.job.job_id;
        switchTab("monitor");
        await loadJobs();
        await selectJob(res.job.job_id, true);
        toast(`Job gestartet: ${res.job.job_id}`);
      } catch (err) { $("modal-err").textContent = err.message; $("modal-err").classList.remove("hidden"); }
    };
    $("action-modal").classList.remove("hidden");
  }

  function syncActiveJobHighlight() {
    document.querySelectorAll("#jobs-list .job-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.jid === state.selectedJobId);
    });
  }

  function updateJobRowStatus(job) {
    if (!job || !job.job_id) return;
    const row = Array.from(document.querySelectorAll("#jobs-list .job-item")).find((el) => el.dataset.jid === job.job_id);
    if (!row) return;
    const pill = row.querySelector(".pill");
    if (pill) {
      pill.textContent = job.status;
      pill.className = `pill ${statusPill(job.status)}`;
    }
    const idx = state.jobs.findIndex((x) => x.job_id === job.job_id);
    if (idx >= 0) state.jobs[idx].status = job.status;
    updateActiveBadge(state.jobs.filter((j) => j.status === "running" || j.status === "queued").length);
    if ($("jobs-cleanup-bar")) $("jobs-cleanup-bar").classList.toggle("hidden", state.role !== "operator");
  }

  async function loadJobs() {
    const listEl = $("jobs-list");
    const prevScroll = listEl ? listEl.scrollTop : 0;
    const d = await api("/api/jobs?limit=30");
    state.jobs = [...(d.jobs || []), ...(d.queue_jobs || [])].sort((a, b) =>
      String(b.created_at || b.job_id || "").localeCompare(String(a.created_at || a.job_id || ""))
    );
    updateActiveBadge(state.jobs.filter((j) => j.status === "running" || j.status === "queued").length);
    if ($("jobs-cleanup-bar")) $("jobs-cleanup-bar").classList.toggle("hidden", state.role !== "operator");
    listEl.innerHTML = state.jobs.length ? state.jobs.map((j) => `
      <div class="job-item ${j.job_id === state.selectedJobId ? "active" : ""}" data-jid="${esc(j.job_id)}">
        <div class="job-item-head"><strong style="font-size:12px">${esc(j.label)}</strong><span class="pill ${statusPill(j.status)}">${esc(j.status)}</span></div>
        <div class="muted mono" style="font-size:10.5px">${esc(j.job_id)}${j.worker_id ? ` · ${esc(j.worker_id)}` : ""}</div>
      </div>`).join("") : `<div class="muted">Noch keine Jobs gestartet.</div>`;
    listEl.scrollTop = prevScroll;
    document.querySelectorAll("#jobs-list .job-item").forEach((el) => el.addEventListener("click", () => selectJob(el.dataset.jid)));
  }

  function scheduleQueuePoll(job) {
    clearTimeout(_qjobPollTimer);
    if (job && job.queued_for_worker && (job.status === "queued" || job.status === "running") && state.tab === "monitor") {
      _qjobPollTimer = setTimeout(() => {
        if (state.selectedJobId === job.job_id) { selectJob(job.job_id, true); }
      }, 1800);
    }
  }

  async function selectJob(jid, skipSave = false) {
    if (!jid) return;
    state.selectedJobId = jid;
    syncActiveJobHighlight();
    if (!skipSave) saveUiState();
    const seq = ++_jobReqSeq;
    try {
      const d = await api(`/api/jobs/${encodeURIComponent(jid)}?tail=500`);
      if (seq !== _jobReqSeq || state.selectedJobId !== jid) return;
      const job = d.job;
      const prevStatus = (state.jobs.find((x) => x.job_id === jid) || {}).status;
      updateJobRowStatus(job);
      $("terminal-title").textContent = `${job.label} (${job.status})`;
      const term = $("terminal-output");
      const atBottom = (term.scrollHeight - term.scrollTop - term.clientHeight) < 60;
      term.textContent = (job.logs || []).join("\n") || (job.status === "queued" ? "(wartet auf suite-engine Worker …)" : "(keine Ausgabe)");
      if (atBottom) term.scrollTop = term.scrollHeight;
      const isOp = state.role === "operator";
      const active = (job.status === "running" || job.status === "queued") && isOp;
      const deletable = !["running", "queued"].includes(job.status) && isOp;
      $("cancel-job-btn").classList.toggle("hidden", !active);
      $("delete-job-btn").classList.toggle("hidden", !deletable);
      $("cancel-job-btn").onclick = async () => {
        try {
          await api(`/api/jobs/${encodeURIComponent(jid)}/cancel`, { method: "POST" });
          toast(`Abgebrochen: ${jid}`);
          await loadJobs();
          await selectJob(jid, true);
        } catch (err) {
          toast(`Abbruch fehlgeschlagen: ${err.message}`);
        }
      };
      $("delete-job-btn").onclick = async () => {
        try {
          await api(`/api/jobs/${encodeURIComponent(jid)}`, { method: "DELETE" });
          toast(`Job gelöscht: ${jid}`);
          resetTerminalSelection();
          await loadJobs();
        } catch (err) {
          toast(`Löschen fehlgeschlagen: ${err.message}`);
        }
      };
      if (prevStatus && prevStatus !== job.status && !["queued", "running"].includes(job.status)) {
        loadJobs();
      }
      scheduleQueuePoll(job);
    } catch (err) {
      if (seq !== _jobReqSeq) return;
      $("terminal-title").textContent = `Job ${jid}`;
      $("terminal-output").textContent = `(Job konnte nicht geladen werden: ${err.message})`;
      $("cancel-job-btn").classList.add("hidden");
      $("delete-job-btn").classList.add("hidden");
    }
  }

  function resetTerminalSelection() {
    clearTimeout(_qjobPollTimer);
    state.selectedJobId = null;
    $("terminal-title").textContent = "Live-Ausgabe";
    $("terminal-output").textContent = "Wähle einen Job aus oder starte eine Modul-Aktion …";
    $("cancel-job-btn").classList.add("hidden");
    $("delete-job-btn").classList.add("hidden");
    saveUiState();
  }

  async function cleanupJobs() {
    if (state.role !== "operator") return;
    const scope = $("jobs-cleanup-scope").value || "finished";
    try {
      const res = await api("/api/jobs/cleanup", { method: "POST", body: JSON.stringify({ scope }) });
      toast(`${res.deleted_total} Job(s) entfernt`);
      await loadJobs();
      if (state.selectedJobId && !state.jobs.some((j) => j.job_id === state.selectedJobId)) {
        resetTerminalSelection();
      }
    } catch (err) {
      toast(`Aufräumen fehlgeschlagen: ${err.message}`);
    }
  }

  async function loadRuns() {
    const prevA = $("diff-a").value;
    const prevB = $("diff-b").value;
    const d = await api("/api/runs?limit=60");
    state.runs = d.runs || [];
    renderRunsTable();
    const opts = state.runs.map((r) => `<option value="${esc(r.run_id)}">${esc(r.run_id)} (${esc(r.adjusted_risk_level)})</option>`).join("");
    $("diff-a").innerHTML = opts;
    $("diff-b").innerHTML = opts;
    const ids = new Set(state.runs.map((r) => r.run_id));
    if (prevA && ids.has(prevA)) $("diff-a").value = prevA;
    else if (state.runs.length >= 2) $("diff-a").selectedIndex = 1;
    if (prevB && ids.has(prevB)) $("diff-b").value = prevB;
    else if (state.runs.length >= 1) $("diff-b").selectedIndex = 0;
  }

  function renderRunsTable() {
    const q = ($("runs-filter").value || "").toLowerCase();
    const rows = state.runs.filter((r) => !q || `${r.run_id} ${r.adjusted_risk_level} ${r.mode}`.toLowerCase().includes(q));
    $("runs-tbody").innerHTML = rows.map((r) => `
      <tr class="clickable ${r.run_id === state.selectedRunId ? "active" : ""}" data-rid="${esc(r.run_id)}">
        <td class="mono"><strong>${esc(r.run_id)}</strong></td><td>${esc(r.mode)}</td>
        <td class="mono">${esc(r.packets)}</td><td class="mono">${esc(r.hosts)}</td>
        <td class="mono">${esc(r.h1_aps)} / ${esc(r.h1_ble)}</td>
        <td class="mono">${esc(r.suricata_status)}(${esc(r.suricata_alerts)}) / ${esc(r.zeek_status)}(${esc(r.zeek_logs)})</td>
        <td><span class="pill ${riskPill(r.adjusted_risk_level)}">${esc(r.adjusted_risk_level)} (${esc(r.adjusted_risk_score)})</span></td>
        <td><span class="pill ${r.self_validation_ok === true ? "pill-up" : "pill-info"}">${r.self_validation_ok === true ? "OK" : "–"}</span></td>
        <td><a class="btn btn-ghost btn-sm zip-btn" href="/api/runs/${encodeURIComponent(r.run_id)}/bundle.zip">ZIP</a></td>
      </tr>`).join("") || `<tr><td colspan="9" class="muted">Keine passenden Läufe.</td></tr>`;
    document.querySelectorAll("#runs-tbody tr.clickable").forEach((tr) => tr.addEventListener("click", (e) => {
      if (e.target.closest(".zip-btn")) return;
      openRunDetail(tr.dataset.rid);
    }));
  }

  async function openRunDetail(rid) {
    state.selectedRunId = rid;
    document.querySelectorAll("#runs-tbody tr.clickable").forEach((tr) => tr.classList.toggle("active", tr.dataset.rid === rid));
    saveUiState();
    const seq = ++_runReqSeq;
    const d = await api(`/api/runs/${encodeURIComponent(rid)}`);
    if (seq !== _runReqSeq || state.selectedRunId !== rid) return;
    $("run-detail-title").textContent = `Run-Detail: ${rid}`;
    $("run-bundle-link").href = `/api/runs/${encodeURIComponent(rid)}/bundle.zip`;
    const fv = d.validated_findings || [];
    $("run-detail-body").innerHTML = fv.length
      ? `<table class="data-table"><thead><tr><th>Urteil</th><th>Konf.</th><th>Severity</th><th>Finding</th><th>Begründung</th></tr></thead><tbody>` +
        fv.map((f) => `<tr><td><span class="pill ${statusPill(f.verdict)}">${esc(f.verdict)}</span></td><td class="mono">${esc(f.confidence_pct)}%</td><td><span class="pill ${riskPill(f.severity)}">${esc(f.severity)}</span></td><td><strong>${esc(f.title)}</strong><div class="muted mono" style="font-size:10.5px">${esc(f.target)}</div></td><td style="font-size:11.5px">${esc(f.rationale)}</td></tr>`).join("") + `</tbody></table>`
      : `<div class="muted">Keine Findings vorhanden.</div>`;
    $("run-detail-card").classList.remove("hidden");
    loadTopology(rid);
    loadSuiteLogs();
  }

  async function loadTopology(rid) {
    const g = await api(`/api/runs/${encodeURIComponent(rid)}/topology`);
    $("topo-badge").textContent = `${g.counts.total_nodes} Knoten · ${g.counts.total_edges} Kanten`;
    const svg = $("topo-svg");
    const cx = 360, cy = 170;
    const pos = {};
    const gw = g.nodes.find((n) => n.type === "gateway") || g.nodes[0];
    if (gw) pos[gw.id] = [cx, cy];
    const aps = g.nodes.filter((n) => n.type === "ap");
    const others = g.nodes.filter((n) => n !== gw && n.type !== "ap");
    aps.forEach((n, i) => {
      const a = (i / Math.max(1, aps.length)) * Math.PI * 2;
      pos[n.id] = [cx + Math.cos(a) * 95, cy + Math.sin(a) * 78];
    });
    others.forEach((n, i) => {
      const a = (i / Math.max(1, others.length)) * Math.PI * 2;
      pos[n.id] = [cx + Math.cos(a) * 245, cy + Math.sin(a) * 138];
    });
    const colors = { gateway: "#10b981", sensor: "#38bdf8", dns: "#a78bfa", ap: "#f59e0b", iot: "#f43f5e", service: "#34d399", host: "#64748b" };
    const edgeSvg = g.edges.map((e) => {
      const p1 = pos[e.source], p2 = pos[e.target];
      if (!p1 || !p2) return "";
      const col = e.kind === "exact_mac" ? "#10b981" : e.kind === "rf_cluster" ? "#f59e0b" : "#1e2d45";
      return `<line x1="${p1[0]}" y1="${p1[1]}" x2="${p2[0]}" y2="${p2[1]}" stroke="${col}" stroke-opacity="0.65" stroke-width="${e.kind === "exact_mac" ? 1.8 : 1}" />`;
    }).join("");
    const nodeSvg = g.nodes.map((n) => {
      const p = pos[n.id] || [cx, cy];
      const r = n.type === "gateway" ? 13 : n.type === "ap" ? 8 : 5.5;
      return `<g class="topo-node" data-nid="${esc(n.id)}"><circle cx="${p[0]}" cy="${p[1]}" r="${r}" fill="${colors[n.type] || "#94a3b8"}" stroke="#0f172a" stroke-width="1.5" /><text x="${p[0]}" y="${p[1] - r - 3}" text-anchor="middle" fill="#cbd5e1" font-size="8.5" font-family="ui-monospace,monospace">${n.type === "gateway" || n.type === "dns" || n.type === "sensor" ? esc(n.label) : ""}</text></g>`;
    }).join("");
    svg.innerHTML = edgeSvg + nodeSvg;
    svg.querySelectorAll(".topo-node").forEach((el) => el.addEventListener("click", () => {
      const n = g.nodes.find((x) => x.id === el.dataset.nid);
      if (n) $("topo-info").textContent = `${n.type.toUpperCase()}: ${n.label} · ${JSON.stringify(n.meta)}`;
    }));
  }

  async function loadSuiteLogs() {
    if (!state.selectedRunId) return;
    const eng = $("suite-engine-sel").value;
    $("suite-zeek-file").classList.toggle("hidden", eng !== "zeek");
    $("offload-wrap").classList.toggle("hidden", eng !== "suricata");
    const zf = $("suite-zeek-file").value;
    const ho = $("hide-offload-cb").checked;
    const d = await api(`/api/runs/${encodeURIComponent(state.selectedRunId)}/suite-logs?engine=${eng}&file=${encodeURIComponent(zf)}&hide_offload=${ho}&limit=50`);
    if (!d.available) { $("suite-log-body").innerHTML = `<div class="muted">Keine ${esc(eng)}-Logs vorhanden.</div>`; return; }
    if (eng === "suricata") {
      $("suite-log-body").innerHTML = `<div class="muted" style="font-size:11px;margin-bottom:6px">Offload-Noise ausgeblendet: ${d.offload_hidden}</div>` +
        `<table class="data-table"><thead><tr><th>Zeit</th><th>SID</th><th>Signatur</th><th>Src &rarr; Dst</th></tr></thead><tbody>` +
        (d.rows || []).map((r) => `<tr><td class="mono">${esc(r.ts)}</td><td class="mono">${esc(r.sid)}</td><td>${esc(r.signature)}</td><td class="mono">${esc(r.src)} &rarr; ${esc(r.dst)}</td></tr>`).join("") + `</tbody></table>`;
    } else {
      $("suite-log-body").innerHTML = `<table class="data-table"><thead><tr>${(d.fields || []).map((f) => `<th>${esc(f)}</th>`).join("")}</tr></thead><tbody>` +
        (d.rows || []).map((row) => `<tr>${row.map((c) => `<td class="mono">${esc(c)}</td>`).join("")}</tr>`).join("") + `</tbody></table>`;
    }
  }

  async function runDiff() {
    const a = $("diff-a").value, b = $("diff-b").value;
    if (!a || !b) return;
    const d = await api(`/api/runs/diff?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
    $("diff-result").innerHTML = `<div class="kv-grid">
      <div class="kv"><div class="kv-k">Risiko A &rarr; B</div><div class="kv-v">${esc(d.risk_a)} &rarr; ${esc(d.risk_b)}</div></div>
      <div class="kv"><div class="kv-k">Risiko-Delta</div><div class="kv-v">${d.risk_delta > 0 ? "+" : ""}${d.risk_delta}</div></div>
      <div class="kv"><div class="kv-k">Jaccard APs / BLE</div><div class="kv-v">${esc(d.jaccard.aps ?? "–")} / ${esc(d.jaccard.ble ?? "–")}</div></div>
      <div class="kv"><div class="kv-k">Jaccard Hosts</div><div class="kv-v">${esc(d.jaccard.hosts ?? "–")}</div></div>
      <div class="kv"><div class="kv-k">APs + / &minus;</div><div class="kv-v">+${d.rf_delta.aps_added} / &minus;${d.rf_delta.aps_removed}</div></div>
      <div class="kv"><div class="kv-k">BLE + / &minus;</div><div class="kv-v">+${d.rf_delta.ble_added} / &minus;${d.rf_delta.ble_removed}</div></div>
    </div>`;
  }

  async function loadUsbHealth(probe) {
    const d = await api(`/api/hardware/health?probe=${probe ? "true" : "false"}`);
    if (probe) { loadOverview(); loadModules(); }
    $("usb-health-body").innerHTML = d.sensors.length
      ? d.sensors.map((s) => `<div class="action-row" style="margin-bottom:8px">
          <div><div class="action-title mono">${esc(s.device)} · ${esc(s.hint)} ${s.mode && s.mode !== "unknown" ? `<span class="pill pill-info">${esc(s.mode)}</span>` : ""} <span class="pill ${statusPill(s.status)}">${esc(s.status)}</span></div>
          <div class="action-desc">${esc(s.diagnosis)}${s.ram_free_bytes ? ` · RAM Free: ${s.ram_free_bytes} B` : ""}${s.firmware ? ` · FW: ${esc(s.firmware)}` : ""}</div></div>
        </div>`).join("")
      : `<div class="muted">Keine USB-Serial-Sensoren erkannt (software-only Betrieb aktiv).</div>`;
  }

  async function loadRfTelemetry() {
    const d = await api("/api/hardware/telemetry");
    $("rf-run-badge").textContent = d.run_id || "–";
    $("rf-delta-badge").textContent = d.has_baseline ? `Neu: +${d.new_aps_vs_baseline} AP / +${d.new_ble_vs_baseline} BLE` : "keine Baseline";
    const maxCh = Math.max(1, ...(d.channel_distribution || []).map((x) => x.count));
    $("rf-ch-chart").innerHTML = (d.channel_distribution || []).map((x) => `<div class="bar-row"><span>Ch ${esc(x.channel)}</span><div class="bar-track"><div class="bar-fill" style="width:${Math.round((x.count / maxCh) * 100)}%"></div></div><span>${x.count}</span></div>`).join("") || `<div class="muted">Keine Kanaldaten.</div>`;
    const maxR = Math.max(1, ...(d.rssi_histogram || []).map((x) => x.count));
    $("rf-rssi-chart").innerHTML = (d.rssi_histogram || []).map((x) => `<div class="bar-row"><span>${esc(x.bucket)}</span><div class="bar-track"><div class="bar-fill" style="width:${Math.round((x.count / maxR) * 100)}%"></div></div><span>${x.count}</span></div>`).join("") || `<div class="muted">Keine RSSI-Daten.</div>`;
  }

  async function loadSchedules() {
    const isOp = state.role === "operator";
    const d = await api("/api/schedules");
    const items = d.schedules || [];
    $("schedules-body").innerHTML = items.length ? `<table class="data-table"><thead><tr><th>Name</th><th>Aktion</th><th>Intervall</th><th>Letzter Lauf</th><th>Status</th><th></th></tr></thead><tbody>` +
      items.map((s) => `<tr><td><strong>${esc(s.name)}</strong></td><td class="mono">${esc(s.module_id)}:${esc(s.action_id)}</td><td class="mono">${s.interval_minutes} min</td><td class="mono">${esc(s.last_run_at || "nie")}</td><td><span class="pill ${s.enabled ? "pill-up" : "pill-warn"}">${s.enabled ? "AKTIV" : "PAUSE"}</span></td><td><button class="btn btn-ghost btn-sm sch-run" data-id="${esc(s.schedule_id)}" ${isOp ? "" : "disabled"}>Start</button> <button class="btn btn-danger btn-sm sch-del" data-id="${esc(s.schedule_id)}" ${isOp ? "" : "disabled"}>Del</button></td></tr>`).join("") + `</tbody></table>` : `<div class="muted">Noch keine Schedules angelegt.</div>`;
    document.querySelectorAll(".sch-run").forEach((b) => b.onclick = async () => {
      try { await api(`/api/schedules/${encodeURIComponent(b.dataset.id)}/run`, { method: "POST" }); toast("Schedule gestartet"); loadSchedules(); loadJobs(); }
      catch (err) { toast(`Fehler: ${err.message}`); }
    });
    document.querySelectorAll(".sch-del").forEach((b) => b.onclick = async () => {
      try { await api(`/api/schedules/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); toast("Schedule gelöscht"); loadSchedules(); }
      catch (err) { toast(`Fehler: ${err.message}`); }
    });
  }

  async function loadReports() {
    const d = await api("/api/reports?limit=120");
    state.reports = d.reports || [];
    renderReportsTable();
  }

  async function openReportPreview(r) {
    state.selectedReport = { name: r.name, ext: r.ext, url: r.url };
    document.querySelectorAll("#reports-tbody tr").forEach((tr) => tr.classList.toggle("active", tr.dataset.rep === r.name));
    saveUiState();
    $("viewer-title").textContent = r.name;
    if ($("viewer-open-tab")) $("viewer-open-tab").href = r.url;
    $("viewer-card").classList.remove("hidden");
    $("viewer-card").scrollIntoView({ behavior: "smooth", block: "start" });
    if (r.ext === "md" || r.ext === "json") {
      $("viewer-frame").classList.add("hidden");
      $("viewer-frame").removeAttribute("src");
      $("viewer-text").classList.remove("hidden");
      try {
        const resp = await fetch(r.url, { credentials: "same-origin" });
        if (resp.status === 401) { showAuth(); return; }
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        $("viewer-text").textContent = await resp.text();
      } catch (err) {
        $("viewer-text").textContent = `(Fehler beim Laden des Reports: ${err.message})`;
      }
    } else {
      $("viewer-text").classList.add("hidden");
      const frame = $("viewer-frame");
      // HTML-Reports laufen mit `allow-scripts` ohne Zugriff auf WebUI-Origin/Cookies.
      // PDF-Vorschau benötigt im Browser-Viewer `allow-same-origin`.
      frame.setAttribute("sandbox", r.ext === "html" ? "allow-scripts" : "allow-scripts allow-same-origin");
      frame.classList.remove("hidden");
      frame.src = r.url;
    }
  }

  function renderReportsTable() {
    const q = ($("reports-filter").value || "").toLowerCase();
    const selName = state.selectedReport && state.selectedReport.name;
    const rows = state.reports.filter((r) => !q || `${r.name} ${r.ext}`.toLowerCase().includes(q));
    $("reports-tbody").innerHTML = rows.map((r) => `<tr class="${r.name === selName ? "active" : ""}" data-rep="${esc(r.name)}">
      <td class="mono">${esc(r.name)}</td><td><span class="pill pill-info">${esc(r.ext.toUpperCase())}</span></td>
      <td class="mono">${esc(fmtBytes(r.size_bytes))}</td>
      <td><button class="btn btn-primary btn-sm rep-prev" data-name="${esc(r.name)}" data-ext="${esc(r.ext)}" data-url="${esc(r.url)}">Vorschau</button> <a class="btn btn-ghost btn-sm" href="${esc(r.url)}" target="_blank" rel="noopener">Tab</a></td>
    </tr>`).join("") || `<tr><td colspan="4" class="muted">Keine Reports gefunden.</td></tr>`;
    document.querySelectorAll(".rep-prev").forEach((b) => b.onclick = () => openReportPreview({ name: b.dataset.name, ext: b.dataset.ext, url: b.dataset.url }));
  }

  async function loadAudit() {
    const d = await api("/api/audit?limit=80");
    $("audit-body").innerHTML = (d.events || []).length
      ? `<table class="data-table"><thead><tr><th>Zeit</th><th>Aktion</th><th>Rolle</th><th>Ziel</th><th>Status</th></tr></thead><tbody>` +
        d.events.map((e) => `<tr><td class="mono">${esc(e.ts)}</td><td class="mono">${esc(e.action)}</td><td><span class="pill pill-info">${esc(e.role)}</span></td><td class="mono">${esc(e.target)}</td><td><span class="pill ${statusPill(e.status)}">${esc(e.status)}</span></td></tr>`).join("") + `</tbody></table>`
      : `<div class="muted">Noch keine Audit-Einträge.</div>`;
  }

  // Target Configuration (`config/target.yaml`) Editor
  const cfgState = { mode: "form", writable: false, hasPsk: false, backupExists: false, raw: {} };

  async function setCfgView(mode) {
    if (mode === cfgState.mode) return;
    if (mode === "yaml" && cfgState.mode === "form") {
      try {
        const res = await api("/api/config/validate", { method: "POST", body: JSON.stringify(buildCfgPayload()) });
        if (res.yaml_preview) $("cfg-yaml-editor").value = res.yaml_preview;
      } catch (_) {}
    }
    cfgState.mode = mode;
    $("cfg-form").classList.toggle("hidden", mode !== "form");
    $("cfg-yaml-wrap").classList.toggle("hidden", mode !== "yaml");
    $("cfg-view-form").className = `btn btn-sm ${mode === "form" ? "btn-primary" : "btn-ghost"}`;
    $("cfg-view-yaml").className = `btn btn-sm ${mode === "yaml" ? "btn-primary" : "btn-ghost"}`;
  }

  function showCfgFeedback(ok, errors = [], warnings = [], message = "") {
    const box = $("cfg-feedback");
    const lines = [];
    if (message) lines.push(`<div><strong>${esc(message)}</strong></div>`);
    (errors || []).forEach((e) => lines.push(`<div>&#10006; ${esc(e)}</div>`));
    (warnings || []).forEach((w) => lines.push(`<div>&#9888; ${esc(w)}</div>`));
    if (!lines.length) { box.classList.add("hidden"); box.innerHTML = ""; return; }
    box.className = `cfg-feedback ${ok ? (warnings.length ? "cfg-warn" : "cfg-ok") : "cfg-err"}`;
    box.innerHTML = lines.join("");
  }

  function populateCfgForm(d) {
    const data = d.data || {};
    const t = data.target || {};
    const c = data.capture || {};
    const ca = data.ctf_analysis || {};
    const p = data.probe || {};
    const ps = p.port_scan || {};
    const act = p.ctf_active || {};
    const udp = act.udp_probes || {};

    $("cfg-target-mode").value = t.mode || "wifi-open";
    $("cfg-target-profile").value = t.profile || "recon";
    $("cfg-target-iface").value = t.interface || "";
    $("cfg-target-ssid").value = t.target_ssid || "";
    $("cfg-target-bssid").value = t.target_bssid || "";
    $("cfg-target-psk").value = "";
    $("cfg-clear-psk").checked = false;
    $("cfg-psk-hint").textContent = d.has_wifi_psk ? "(gesetzt – leer lassen zum Behalten)" : "(nicht gesetzt)";

    $("cfg-cap-duration").value = c.duration_sec ?? 120;
    $("cfg-cap-backend").value = c.backend || "tshark";
    $("cfg-cap-maxpkts").value = c.max_packets ?? 0;
    $("cfg-cap-bpf").value = c.bpf_filter || "";
    $("cfg-rules-file").value = ca.rules_file || "";
    $("cfg-ssl-keylog").value = ca.ssl_keylog || "";
    $("cfg-export-objects").checked = ca.export_objects !== false;

    $("cfg-policy-routing").checked = p.use_policy_routing !== false;
    $("cfg-portscan-enabled").checked = ps.enabled !== false;
    $("cfg-portscan-ports").value = Array.isArray(ps.ports) ? ps.ports.join(", ") : "";
    $("cfg-ctf-banner").checked = act.banner_grab !== false;
    $("cfg-ctf-axfr").checked = act.dns_axfr !== false;
    $("cfg-ctf-traceroute").checked = act.traceroute !== false;
    $("cfg-ctf-udp").checked = udp.enabled !== false;
    $("cfg-yaml-editor").value = d.yaml_text || "";

    cfgState.writable = !!d.writable;
    cfgState.hasPsk = !!d.has_wifi_psk;
    cfgState.backupExists = !!d.backup_exists;
    cfgState.raw = data;

    const pill = $("cfg-mode-pill");
    if (!d.writable) {
      pill.textContent = "READ-ONLY MOUNT"; pill.className = "pill pill-warn";
    } else if (state.role !== "operator") {
      pill.textContent = "VIEWER (READ-ONLY)"; pill.className = "pill pill-warn";
    } else {
      pill.textContent = "READ-WRITE"; pill.className = "pill pill-up";
    }
    $("cfg-backup-pill").classList.toggle("hidden", !d.backup_exists);
    $("cfg-example-note").classList.toggle("hidden", !d.from_example);
    const canEdit = !!d.writable && state.role === "operator";
    $("cfg-save-btn").disabled = !canEdit;
    $("cfg-restore-btn").classList.toggle("hidden", !(canEdit && d.backup_exists));

    const v = d.validation || { valid: true, errors: [], warnings: [] };
    if (!v.valid || (v.warnings || []).length) {
      showCfgFeedback(v.valid, v.errors, v.warnings, v.valid ? "Geladen mit Hinweisen" : "Validierungsfehler in aktueller Datei");
    } else {
      showCfgFeedback(true, [], [], "");
    }
  }

  function buildCfgPayload() {
    const clearPsk = $("cfg-clear-psk").checked;
    if (cfgState.mode === "yaml") {
      return { yaml_text: $("cfg-yaml-editor").value, clear_wifi_psk: clearPsk };
    }
    const ports = $("cfg-portscan-ports").value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => Number(s));
    const target = {
      mode: $("cfg-target-mode").value,
      profile: $("cfg-target-profile").value,
      interface: $("cfg-target-iface").value.trim(),
      target_ssid: $("cfg-target-ssid").value.trim(),
      target_bssid: $("cfg-target-bssid").value.trim(),
    };
    const pskVal = $("cfg-target-psk").value;
    if (pskVal) target.wifi_psk = pskVal;
    return {
      clear_wifi_psk: clearPsk,
      data: {
        target,
        capture: {
          duration_sec: parseInt($("cfg-cap-duration").value, 10),
          backend: $("cfg-cap-backend").value,
          max_packets: parseInt($("cfg-cap-maxpkts").value, 10) || 0,
          bpf_filter: $("cfg-cap-bpf").value.trim(),
        },
        ctf_analysis: {
          rules_file: $("cfg-rules-file").value.trim(),
          ssl_keylog: $("cfg-ssl-keylog").value.trim(),
          export_objects: $("cfg-export-objects").checked,
        },
        probe: {
          use_policy_routing: $("cfg-policy-routing").checked,
          port_scan: {
            enabled: $("cfg-portscan-enabled").checked,
            ports,
          },
          ctf_active: {
            banner_grab: $("cfg-ctf-banner").checked,
            dns_axfr: $("cfg-ctf-axfr").checked,
            traceroute: $("cfg-ctf-traceroute").checked,
            udp_probes: { enabled: $("cfg-ctf-udp").checked },
          },
        },
      },
    };
  }

  async function loadConfig() {
    try {
      const d = await api("/api/config");
      populateCfgForm(d);
    } catch (err) {
      showCfgFeedback(false, [err.message], [], "Laden fehlgeschlagen");
    }
  }

  async function validateConfig() {
    try {
      const res = await api("/api/config/validate", { method: "POST", body: JSON.stringify(buildCfgPayload()) });
      showCfgFeedback(res.valid, res.errors, res.warnings, res.valid ? "Konfiguration ist gültig" : "Validierung fehlgeschlagen");
    } catch (err) {
      showCfgFeedback(false, [err.message], [], "Prüfung fehlgeschlagen");
    }
  }

  async function saveConfig() {
    try {
      const d = await api("/api/config", { method: "PUT", body: JSON.stringify(buildCfgPayload()) });
      populateCfgForm(d);
      const warns = (d.validation && d.validation.warnings) || [];
      showCfgFeedback(true, [], warns, "config/target.yaml gespeichert (Backup angelegt)");
      toast("target.yaml gespeichert");
    } catch (err) {
      showCfgFeedback(false, [err.message], [], "Speichern fehlgeschlagen");
      toast(`Fehler: ${err.message}`);
    }
  }

  async function restoreConfigBackup() {
    try {
      const d = await api("/api/config/restore-backup", { method: "POST" });
      populateCfgForm(d);
      showCfgFeedback(true, [], (d.validation && d.validation.warnings) || [], "Backup config/target.yaml.bak wiederhergestellt");
      toast("Backup wiederhergestellt");
    } catch (err) {
      showCfgFeedback(false, [err.message], [], "Wiederherstellung fehlgeschlagen");
    }
  }

  async function refreshAll() {
    try { await Promise.all([loadOverview(), loadModules(), loadJobs(), loadRuns(), loadReports()]); }
    catch (err) { if (err.message !== "Nicht authentifiziert") toast(`Fehler: ${err.message}`); }
  }

  // Upload handlers (#1)
  const dz = $("dropzone"), ui = $("upload-input"), usub = $("upload-submit");
  dz.onclick = () => ui.click();
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("drag"); };
  dz.ondragleave = () => dz.classList.remove("drag");
  dz.ondrop = (e) => { e.preventDefault(); dz.classList.remove("drag"); if (e.dataTransfer.files[0]) pickFile(e.dataTransfer.files[0]); };
  ui.onchange = () => { if (ui.files[0]) pickFile(ui.files[0]); };
  function pickFile(f) { state.selectedFile = f; $("upload-status").textContent = `Ausgewählt: ${f.name} (${fmtBytes(f.size)})`; usub.disabled = state.role !== "operator"; }
  usub.onclick = async () => {
    if (!state.selectedFile) return;
    const fd = new FormData();
    fd.append("file", state.selectedFile);
    fd.append("auto_analyze", $("upload-auto").checked ? "true" : "false");
    try {
      const r = await api("/api/uploads", { method: "POST", body: fd });
      $("upload-status").textContent = `Hochgeladen: ${r.filename} (${r.kind}, ${fmtBytes(r.size_bytes)})`;
      usub.disabled = true; state.selectedFile = null;
      if (r.job) { state.selectedJobId = r.job.job_id; switchTab("monitor"); await loadJobs(); await selectJob(r.job.job_id, true); toast(`Analyse gestartet: ${r.job.job_id}`); }
    } catch (err) { toast(`Upload fehlgeschlagen: ${err.message}`); }
  };

  // Schedule form (#5)
  $("schedule-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const [mid, aid] = $("sch-mod").value.split(":");
    const params = mid === "live-recon" ? { interface: $("sch-iface").value || "wlan0", duration: 60, port_profile: "standard", keep_link: true, use_hardware: true } : {};
    try {
      await api("/api/schedules", { method: "POST", body: JSON.stringify({ name: $("sch-name").value, module_id: mid, action_id: aid, params, interval_minutes: parseInt($("sch-interval").value, 10) || 60, webhook_url: $("sch-webhook").value || "" }) });
      $("sch-name").value = ""; toast("Schedule gespeichert"); loadSchedules();
    } catch (err) { toast(`Fehler: ${err.message}`); }
  };

  // Global bindings
  document.querySelectorAll(".nav-btn").forEach((b) => b.onclick = () => switchTab(b.dataset.tab));
  $("refresh-btn").onclick = refreshAll;
  $("profile-select").onchange = (e) => { state.profileOverride = e.target.value; saveUiState(); loadOverview(); loadModules(); };
  $("runs-filter").oninput = renderRunsTable;
  $("reports-filter").oninput = renderReportsTable;
  $("run-detail-close").onclick = () => {
    $("run-detail-card").classList.add("hidden");
    state.selectedRunId = null;
    document.querySelectorAll("#runs-tbody tr.clickable").forEach((tr) => tr.classList.remove("active"));
    saveUiState();
  };
  $("viewer-close").onclick = () => {
    $("viewer-card").classList.add("hidden");
    $("viewer-frame").removeAttribute("src");
    state.selectedReport = null;
    document.querySelectorAll("#reports-tbody tr").forEach((tr) => tr.classList.remove("active"));
    saveUiState();
  };
  $("modal-close").onclick = () => $("action-modal").classList.add("hidden");
  $("action-modal").addEventListener("click", (ev) => { if (ev.target === $("action-modal")) $("action-modal").classList.add("hidden"); });
  if ($("suite-install-btn")) $("suite-install-btn").onclick = openSuiteInstallModal;
  if ($("suite-install-all-btn")) $("suite-install-all-btn").onclick = () => triggerSuiteInstall("all");
  if ($("suite-install-cli-btn")) $("suite-install-cli-btn").onclick = () => triggerSuiteInstall("cli");
  if ($("suite-tools-refresh-btn")) $("suite-tools-refresh-btn").onclick = async () => { await loadOverview(); toast("Post-Capture Suite neu geprüft"); };
  if ($("suite-install-close")) $("suite-install-close").onclick = () => $("suite-install-modal").classList.add("hidden");
  if ($("suite-install-done")) $("suite-install-done").onclick = () => $("suite-install-modal").classList.add("hidden");
  if ($("suite-install-recheck")) $("suite-install-recheck").onclick = async () => { await loadOverview(); await openSuiteInstallModal(); toast("Status aktualisiert"); };
  if ($("suite-install-modal")) $("suite-install-modal").addEventListener("click", (ev) => { if (ev.target === $("suite-install-modal")) $("suite-install-modal").classList.add("hidden"); });
  document.querySelectorAll(".copy-cmd").forEach((b) => b.onclick = () => {
    const tgt = $(b.dataset.copyTarget);
    if (tgt) copyToClipboard(tgt.textContent || "", b);
  });
  $("diff-run-btn").onclick = runDiff;
  $("usb-check-btn").onclick = () => loadUsbHealth(false);
  $("usb-probe-btn").onclick = () => loadUsbHealth(true);
  $("cfg-view-form").onclick = () => setCfgView("form");
  $("cfg-view-yaml").onclick = () => setCfgView("yaml");
  $("cfg-reload-btn").onclick = loadConfig;
  $("cfg-validate-btn").onclick = validateConfig;
  $("cfg-save-btn").onclick = saveConfig;
  $("cfg-restore-btn").onclick = restoreConfigBackup;
  $("jobs-cleanup-btn").onclick = cleanupJobs;
  $("suite-engine-sel").onchange = () => { saveUiState(); loadSuiteLogs(); };
  $("suite-zeek-file").onchange = () => { saveUiState(); loadSuiteLogs(); };
  $("hide-offload-cb").onchange = () => { saveUiState(); loadSuiteLogs(); };

  window.addEventListener("hashchange", () => {
    const h = (location.hash || "").replace(/^#/, "");
    const [hTab, hSub] = h.split("/", 2);
    const sub = hSub ? decodeURIComponent(hSub) : null;
    if (VALID_TABS.has(hTab) && hTab !== state.tab) switchTab(hTab, true);
    if (hTab === "monitor" && sub && sub !== state.selectedJobId) selectJob(sub, true);
    else if (hTab === "runs" && sub && sub !== state.selectedRunId) openRunDetail(sub);
    else if (hTab === "reports" && sub && (!state.selectedReport || state.selectedReport.name !== sub)) {
      const rep = state.reports.find((r) => r.name === sub);
      if (rep) openReportPreview(rep);
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      if (!$("action-modal").classList.contains("hidden")) $("action-modal").classList.add("hidden");
      if ($("suite-install-modal") && !$("suite-install-modal").classList.contains("hidden")) $("suite-install-modal").classList.add("hidden");
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      const target = state.tab === "reports" ? $("reports-filter") : $("runs-filter");
      if (state.tab !== "reports" && state.tab !== "runs") switchTab("runs");
      setTimeout(() => target && target.focus(), 40);
    }
  });

  $("login-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const tok = $("token-input").value.trim();
    $("login-error").classList.add("hidden");
    try {
      const r = await api("/api/auth/login", { method: "POST", body: JSON.stringify({ token: tok }) });
      $("token-input").value = "";
      showApp(r.role);
    } catch (err) { $("login-error").textContent = err.message; $("login-error").classList.remove("hidden"); }
  };
  $("logout-btn").onclick = async () => { await api("/api/auth/logout", { method: "POST" }).catch(() => {}); showAuth(); };

  (async () => {
    try {
      const st = await fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => r.json());
      if (st.authenticated) showApp(st.role); else showAuth();
    } catch (_) { showAuth(); }
  })();
})();
