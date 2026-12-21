"""Interaktiver Single-File Offline-HTML-Explorer (`report_<ts>_interactive.html`).

Läuft 100 % offline ohne externe CDNs im Browser:
- Echtzeit-Such- & Filterleiste über Assets, Streams, Funde und Active Recon
- Tabs: Assets & Topologie (mit Zoom), CTF-Funde & Decoder, Streams & Wireshark-Filter
  (mit One-Click-Copy), Active Recon & Timeline sowie Raw JSON
"""

from __future__ import annotations

import html
import json
from typing import Any

from dlm_network import __version__
from dlm_network.correlator import build_dynamic_topology_svg


def render_interactive_html(data: dict[str, Any]) -> str:
    """Erzeugt eine eigenständige, interaktive Offline-HTML-Workbench aus `summary.json`."""
    meta = data.get("metadata", {})
    run_id = html.escape(str(meta.get("run_id", "unbekannt")))
    mode = html.escape(str(meta.get("mode", "recon")))
    profile = html.escape(str(meta.get("profile", "recon")))
    assets = data.get("correlated_assets", [])
    svg_graph = build_dynamic_topology_svg(data, assets) if assets else "<p class='muted'>Keine korrelierten Assets für Topologiegraph vorhanden.</p>"

    # Sichere Einbettung von JSON in <script type="application/json"> (verhindert </script>-Ausbruch)
    safe_json = json.dumps(data, ensure_ascii=False, default=str).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>dlm-network v{html.escape(__version__)} · Interactive Recon Explorer · {run_id}</title>
<style>
  :root {{
    --bg: #0b1120; --panel: #111827; --card: #1e293b; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --accent: #10b981; --blue: #38bdf8;
    --warn: #f59e0b; --danger: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); font-size: 13.5px; line-height: 1.45; }}
  header {{ background: linear-gradient(135deg, #0f172a, #1e293b); border-bottom: 3px solid var(--accent); padding: 14px 22px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
  header h1 {{ margin: 0; font-size: 18px; letter-spacing: -0.3px; }}
  header .sub {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }}
  .badge-warn {{ background: #451a03; color: #fcd34d; border-color: #f59e0b; }}
  .badge-err {{ background: #450a0a; color: #fca5a5; border-color: #ef4444; }}
  main {{ max-width: 1400px; margin: 0 auto; padding: 16px 20px 40px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 10px; margin-bottom: 16px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; }}
  .kpi .lbl {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; }}
  .kpi .val {{ font-size: 22px; font-weight: 800; color: var(--accent); margin-top: 2px; font-family: 'JetBrains Mono', monospace; }}
  .toolbar {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 14px; }}
  .tabs {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .tab-btn {{ background: var(--panel); color: var(--muted); border: 1px solid var(--border); padding: 7px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 12.5px; }}
  .tab-btn.active {{ background: var(--accent); color: #052e16; border-color: var(--accent); }}
  #searchBox {{ flex: 1; min-width: 220px; background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 13px; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; margin-bottom: 14px; overflow-x: auto; }}
  .panel h2 {{ margin: 0 0 10px 0; font-size: 14.5px; color: var(--blue); }}
  .tab-pane {{ display: none; }}
  .tab-pane.active {{ display: block; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 7px 9px; text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11.5px; text-transform: uppercase; background: #0f172a; position: sticky; top: 0; }}
  tr:hover td {{ background: #1e293b88; }}
  code {{ font-family: 'JetBrains Mono', monospace; font-size: 11.8px; background: #0f172a; padding: 2px 5px; border-radius: 4px; color: #7dd3fc; }}
  .copy-btn {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 4px; padding: 3px 8px; font-size: 11px; cursor: pointer; }}
  .copy-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
  .svg-wrap {{ background: #ffffff; border-radius: 8px; padding: 10px; overflow: auto; }}
  .svg-inner {{ transform-origin: top left; transition: transform 0.15s ease; }}
  .muted {{ color: var(--muted); font-style: italic; }}
  pre {{ background: #0f172a; padding: 12px; border-radius: 6px; overflow: auto; max-height: 560px; font-family: 'JetBrains Mono', monospace; font-size: 11.5px; color: #cbd5e1; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>dlm-network v{html.escape(__version__)} · Interactive Recon, Advisor &amp; CTF Forensics Explorer</h1>
    <div class="sub">Run-ID: <code>{run_id}</code> · Modus: <code>{mode}</code> · Profil: <code>{profile}</code></div>
  </div>
  <div><span class="badge">OFFLINE WORKBENCH</span></div>
</header>

<main>
  <div class="kpi-grid" id="kpiGrid"></div>

  <div class="toolbar">
    <div class="tabs">
      <button class="tab-btn active" data-tab="assets">Assets &amp; Topologie</button>
      <button class="tab-btn" data-tab="ctf">Advisor &amp; CTF-Funde</button>
      <button class="tab-btn" data-tab="streams">Streams &amp; Wireshark-Filter</button>
      <button class="tab-btn" data-tab="active">Active Recon &amp; Timeline</button>
      <button class="tab-btn" data-tab="raw">Raw JSON</button>
    </div>
    <input id="searchBox" type="search" placeholder="Live-Filter (IP, Port, Hostname, Flag, Protokoll, JA3 …)" />
  </div>

  <section id="tab-assets" class="tab-pane active">
    <div class="panel">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h2 style="margin:0;">Dynamische Asset-Topologie</h2>
        <div>
          <button class="copy-btn" data-zoom="0.15">Zoom +</button>
          <button class="copy-btn" data-zoom="-0.15">Zoom -</button>
          <button class="copy-btn" data-zoom="reset">100%</button>
        </div>
      </div>
      <div class="svg-wrap"><div id="svgInner" class="svg-inner">{svg_graph}</div></div>
    </div>
    <div class="panel">
      <h2>Korreliertes Asset-Inventar</h2>
      <div id="assetsTableWrap"></div>
    </div>
  </section>

  <section id="tab-ctf" class="tab-pane">
    <div class="panel"><h2>Recon-Advisor &amp; Priorisierte Findings</h2><div id="advisorWrap"></div></div>
    <div class="panel"><h2>Automatische Finding-Investigation &amp; Evidenz-Validierung</h2><div id="validationWrap"></div></div>
    <div class="panel"><h2>CTF-Flags &amp; Multi-Stage-Decoder</h2><div id="flagsWrap"></div></div>
    <div class="panel"><h2>Cleartext-Credentials &amp; Auth-Artefakte</h2><div id="credsWrap"></div></div>
    <div class="panel"><h2>Covert Channels, VoIP/RTP, VPN/IKE, Binary &amp; USB/BLE</h2><div id="forensicsWrap"></div></div>
  </section>

  <section id="tab-streams" class="tab-pane">
    <div class="panel"><h2>Wireshark-Display-Filter-Cheatsheet</h2><div id="wsFilterWrap"></div></div>
    <div class="panel"><h2>TCP-Konversationen (Follow Stream)</h2><div id="streamsWrap"></div></div>
  </section>

  <section id="tab-active" class="tab-pane">
    <div class="panel"><h2>Adaptive Orchestrierung &amp; Entscheidungs-Trace</h2><div id="orchWrap"></div></div>
    <div class="panel"><h2>Forensik- &amp; Recon-Timeline</h2><div id="timelineWrap"></div></div>
    <div class="panel"><h2>Active Service-Fingerprints, TLS-Audits, HTTP-Triage &amp; Egress</h2><div id="activeWrap"></div></div>
  </section>

  <section id="tab-raw" class="tab-pane">
    <div class="panel">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h2 style="margin:0;">Vollständige summary.json</h2>
        <button class="copy-btn" id="copyRawJsonBtn">JSON kopieren</button>
      </div>
      <pre id="rawJsonPre"></pre>
    </div>
  </section>
</main>

<script id="dlmData" type="application/json">{safe_json}</script>
<script>
const DATA = JSON.parse(document.getElementById('dlmData').textContent);
let svgScale = 1.0;

function esc(s) {{
  return String(s ?? '–').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}
function zoomSvg(delta) {{
  svgScale = Math.max(0.5, Math.min(2.5, svgScale + delta));
  document.getElementById('svgInner').style.transform = `scale(${{svgScale}})`;
}}
function resetSvg() {{ svgScale = 1.0; document.getElementById('svgInner').style.transform = 'scale(1)'; }}
function copyText(txt, btn) {{
  const done = () => {{
    if (!btn) return;
    const old = btn.textContent; btn.textContent = 'Kopiert!';
    setTimeout(() => btn.textContent = old, 1200);
  }};
  if (navigator.clipboard?.writeText) {{
    navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(txt, done));
  }} else {{
    fallbackCopy(txt, done);
  }}
}}
function fallbackCopy(txt, cb) {{
  const ta = document.createElement('textarea');
  ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try {{ document.execCommand('copy'); cb(); }} catch (_) {{}}
  ta.remove();
}}
function renderTable(headers, rows) {{
  if (!rows.length) return '<p class="muted">Keine Einträge vorhanden.</p>';
  const th = headers.map(h => `<th>${{esc(h)}}</th>`).join('');
  const tb = rows.map(r => `<tr class="filter-row">${{r.map(c => `<td>${{c}}</td>`).join('')}}</tr>`).join('');
  return `<table><thead><tr>${{th}}</tr></thead><tbody>${{tb}}</tbody></table>`;
}}

function init() {{
  const plugins = DATA.passive_capture?.ctf_plugins || {{}};
  const assets = DATA.correlated_assets || [];
  const flags = (plugins.flag_scanner?.matches || []).length + (plugins.decoder_chain?.decoded_findings || []).length;
  const creds = (plugins.credentials?.findings || []).length;
  const streams = plugins.stream_exporter?.total_tcp_streams || 0;
  const rtp = plugins.voip_rtp?.rtp_streams_count || 0;
  const anom = plugins.anomalies?.total_anomalies || 0;
  const hw = DATA.passive_capture?.hardware_sensors?.esp32_marauder || {{}};
  const rfAps = hw.ap_count || 0;
  const rfHid = hw.hidden_ap_count || 0;
  const rfBle = hw.ble_count || 0;
  const widsAlerts = (DATA.wids_mitm_detection?.total_alerts || 0)
    + (hw.deauth_alert_count || 0)
    + (hw.pwnagotchi_alerts || []).length
    + (hw.pineapple_alerts || []).length
    + (hw.multissid_alerts || []).length
    + (hw.skimmer_alerts || []).length;

  const adv = DATA.recon_advisor || {{}};
  const rScore = adv.risk_score ?? adv.overall_risk_score ?? 0;
  const riskLbl = adv.risk_level ? `${{adv.risk_level}} (${{rScore}})` : 'INFO (0)';
  const rawStats = DATA.passive_capture?.stats || {{}};
  let totalPkts = rawStats.packet_count ?? rawStats.total_packets ?? 0;
  if (!totalPkts && rawStats.protocol_hierarchy_raw) {{
    const mFrame = rawStats.protocol_hierarchy_raw.match(/^\\s*frame\\s+frames:(\\d+)/m);
    if (mFrame) {{
      totalPkts = parseInt(mFrame[1], 10) || 0;
    }} else {{
      const roots = [...rawStats.protocol_hierarchy_raw.matchAll(/^[^\\s=]+\\s+frames:(\\d+)/gm)];
      totalPkts = roots.reduce((acc, m) => acc + (parseInt(m[1], 10) || 0), 0);
    }}
  }}

  const kpiCards = [
    ['Risk-Score', riskLbl, 'Recon-Advisor Bewertung'],
    ['Assets', assets.length, 'korrelierte Hosts / IPs'],
    ['Pakete', totalPkts, `${{streams}} TCP-Streams`],
    ['RF / BLE (H1)', rfAps ? `${{rfAps}} / ${{rfBle}}` : '–', rfAps ? `${{rfHid}} hidden APs` : 'kein Hardware-Sensor'],
    ['Flags / Decoded', flags, flags ? 'Treffer gefunden' : 'kein CTF-Traffic'],
    ['Creds (Passiv)', creds, creds ? 'Klartext erkannt' : 'nur TLS / SSH'],
    ['VoIP / RTP', rtp, rtp ? 'Streams erkannt' : 'kein SIP/RTP im PCAP'],
    ['WIDS / Anomalien', widsAlerts + anom, (widsAlerts + anom) ? 'Alerts prüfen' : '0 Konflikte'],
  ];
  document.getElementById('kpiGrid').innerHTML = kpiCards
    .map(([l, v, sub]) => `<div class="kpi"><div class="lbl">${{l}}</div><div class="val">${{v}}</div><div style="font-size:10.5px;color:var(--muted);margin-top:2px;">${{esc(sub)}}</div></div>`)
    .join('');

  document.getElementById('advisorWrap').innerHTML = renderTable(
    ['Stufe', 'Kategorie', 'Ziel', 'Befund & Evidenz', 'Empfehlung'],
    (adv.findings || []).map(f => [
      `<span class="badge ${{f.severity === 'HIGH' ? 'badge-err' : (f.severity === 'MEDIUM' ? 'badge-warn' : '')}}">${{esc(f.severity)}}</span>`,
      esc(f.category),
      `<code>${{esc(f.target)}}</code>`,
      `<strong>${{esc(f.title)}}</strong><br><small class="muted">${{esc(f.evidence)}}</small>`,
      esc(f.recommendation)
    ])
  );

  const fv = DATA.finding_validation || {{}};
  const vCls = v => v === 'CONFIRMED' ? 'badge-err' : (v === 'NEEDS_MANUAL_REVIEW' ? 'badge-warn' : '');
  document.getElementById('validationWrap').innerHTML = renderTable(
    ['Urteil', 'Konf.', 'Finding / Ziel', 'Forensische Begründung', 'Read-Only Verifizierung'],
    (fv.results || []).map(r => [
      `<span class="badge ${{vCls(r.verdict)}}">${{esc(r.verdict)}}</span>`,
      `${{esc(r.confidence_pct)}}%`,
      `<code>${{esc(r.finding_id)}}</code><br><small class="muted">${{esc(r.target)}}</small>`,
      esc(r.rationale),
      `<code>${{esc(r.verification_cmd)}}</code> <button class="copy-btn" data-copy="${{esc(r.verification_cmd || '')}}">Copy</button>`
    ])
  );

  document.getElementById('assetsTableWrap').innerHTML = renderTable(
    ['IP / Klasse', 'MAC / Hersteller', 'OS-Schätzung', 'Rollen & Hostnamen', 'Ports & Anomalien'],
    assets.map(a => [
      `<code>${{esc(a.ip)}}</code><br><small class="muted">${{esc(a.ip_class)}}</small>`,
      `<code>${{esc((a.macs||[]).join(', '))}}</code><br><small class="muted">${{esc(a.vendor)}}</small>`,
      esc(a.os_guess),
      `${{esc((a.roles||[]).join(', '))}}<br><code>${{esc((a.hostnames||[]).join(', '))}}</code>`,
      `<code>${{esc((a.open_tcp_ports||[]).concat(a.open_udp_ports||[]).join(', ') || '–')}}</code>` +
      ((a.anomalies||[]).length ? `<br><span class="badge badge-err">${{esc(a.anomalies.join('; '))}}</span>` : '')
    ])
  );

  const flagRows = (plugins.flag_scanner?.matches || []).map(f => [`<code>${{esc(f.match)}}</code>`, esc(f.source), esc(f.encoding), esc(f.frame)])
    .concat((plugins.decoder_chain?.decoded_findings || []).map(d => [`<code>${{esc(d.decoded)}}</code>`, esc(d.source), `<code>${{esc(d.chain)}}</code>`, esc(d.frame)]));
  document.getElementById('flagsWrap').innerHTML = renderTable(['Flag / Fund', 'Quelle', 'Dekodier-Kette', 'Frame'], flagRows);

  document.getElementById('credsWrap').innerHTML = renderTable(
    ['Protokoll', 'Typ', 'Fluss', 'Detail'],
    (plugins.credentials?.findings || []).map(c => [esc(c.protocol), esc(c.kind), `<code>${{esc(c.src_ip)}} → ${{esc(c.dst_ip)}}</code>`, `<code>${{esc(c.detail)}}</code>`])
  );

  const forenRows = [];
  for (const d of (plugins.covert_channels?.dns_exfil_suspects || []))
    forenRows.push(['DNS-Exfil', esc(d.base_domain), `<code>${{esc(d.decoded_stream?.decoded || 'hohe Entropie')}}</code>`]);
  if (plugins.covert_channels?.icmp_reconstructed_ascii)
    forenRows.push(['ICMP-Covert', 'Echo Payload', `<code>${{esc(plugins.covert_channels.icmp_reconstructed_ascii)}}</code>`]);
  for (const r of (plugins.voip_rtp?.rtp_streams || []))
    forenRows.push(['VoIP / RTP', `${{esc(r.codec)}} (${{r.packet_count}} Pkts)`, `<code>${{esc(r.wav_path || r.ssrc)}}</code>`]);
  for (const c of (plugins.stream_carver?.carved_files || []))
    forenRows.push(['Carved File', esc(c.magic_type), `<code>${{esc(c.stream)}} (${{c.size_bytes}} B)</code>`]);
  if (plugins.usb_ble?.usb_decoded_text)
    forenRows.push(['USB-HID', 'Keystrokes', `<code>${{esc(plugins.usb_ble.usb_decoded_text)}}</code>`]);
  document.getElementById('forensicsWrap').innerHTML = renderTable(['Kategorie', 'Ziel / Typ', 'Ergebnis'], forenRows);

  const wsFilters = plugins.stream_exporter?.wireshark_cheatsheet || [];
  document.getElementById('wsFilterWrap').innerHTML = renderTable(
    ['Beschreibung', 'Wireshark-Filter', 'Aktion'],
    wsFilters.map(w => [esc(w.label), `<code>${{esc(w.filter)}}</code>`, `<button class="copy-btn" data-copy="${{esc(w.filter)}}">Filter kopieren</button>`])
  );

  document.getElementById('streamsWrap').innerHTML = renderTable(
    ['Stream', 'Endpoints', 'Protokoll', 'Bytes / Entropie', 'Vorschau'],
    (plugins.stream_exporter?.conversations || []).map(c => [
      `<code>#${{c.stream_id}}</code>`,
      `<code>${{esc(c.client)}} ↔ ${{esc(c.server)}}</code>`,
      esc(c.protocol),
      `${{c.bytes}} B / ${{c.entropy}}`,
      `<code>${{esc(c.preview)}}</code>`
    ])
  );

  document.getElementById('orchWrap').innerHTML = renderTable(
    ['Zweig', 'Phase', 'Status', 'Entscheidung & Begründung', 'Detail'],
    (DATA.orchestration?.decision_trace || []).map(s => [
      `<code>${{esc(s.branch_id)}}</code>`,
      esc(s.stage),
      `<span class="badge ${{s.status === 'ERROR' ? 'badge-err' : (s.status === 'ADVISORY' ? 'badge-warn' : '')}}">${{esc(s.status)}}</span>`,
      `<strong>${{esc(s.decision)}}</strong><br><small class="muted">${{esc(s.reason)}}</small>`,
      esc(s.detail || '–')
    ])
  );

  document.getElementById('timelineWrap').innerHTML = renderTable(
    ['Phase', 'Kategorie', 'Stufe', 'Ereignis'],
    (DATA.forensic_timeline || []).map(e => [esc(e.stage), esc(e.category), `<span class="badge">${{esc(e.severity)}}</span>`, esc(e.summary)])
  );

  const ca = DATA.metadata_probe?.ctf_active || {{}};
  const activeRows = [];
  for (const sf of (ca.service_fingerprints || []))
    activeRows.push(['Service-FP', `<code>${{esc(sf.ip)}}:${{sf.port}}</code>`, `${{esc(sf.detected_protocol)}} · <code>${{esc(sf.version)}}</code>`]);
  for (const ta of (ca.tls_audits || []))
    activeRows.push(['TLS/STARTTLS', `<code>${{esc(ta.ip)}}:${{ta.port}}</code>`, `Versions: ${{esc((ta.supported_versions||[]).join(', '))}} · ALPN: ${{esc(ta.alpn)}}`]);
  for (const ht of (ca.http_triage || []))
    activeRows.push(['HTTP-Triage', `<code>${{esc(ht.url)}}</code>`, `Status ${{ht.status}} · Title: ${{esc(ht.title)}} · MMH3=${{esc(ht.favicon_mmh3)}}`]);
  for (const eg of (ca.egress_matrix || []))
    activeRows.push(['Egress', `<code>${{esc(eg.target)}}:${{eg.port}}/${{eg.protocol}}</code>`, eg.reachable ? '<span class="badge">ERLAUBT</span>' : '<span class="badge badge-err">GEBLOCKT</span>']);
  document.getElementById('activeWrap').innerHTML = renderTable(['Typ', 'Ziel', 'Ergebnis'], activeRows);

  document.getElementById('rawJsonPre').textContent = JSON.stringify(DATA, null, 2);

  document.querySelectorAll('.tab-btn').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('.tab-btn, .tab-pane').forEach(el => el.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
    }});
  }});

  document.getElementById('searchBox').addEventListener('input', e => {{
    const q = e.target.value.trim().toLowerCase();
    document.querySelectorAll('.filter-row').forEach(tr => {{
      tr.style.display = (!q || tr.textContent.toLowerCase().includes(q)) ? '' : 'none';
    }});
  }});

  document.getElementById('copyRawJsonBtn')?.addEventListener('click', function() {{
    copyText(JSON.stringify(DATA, null, 2), this);
  }});

  document.querySelectorAll('[data-zoom]').forEach(btn => {{
    btn.addEventListener('click', () => {{
      const z = btn.dataset.zoom;
      if (z === 'reset') resetSvg(); else zoomSvg(parseFloat(z));
    }});
  }});

  document.addEventListener('click', ev => {{
    const btn = ev.target.closest('[data-copy]');
    if (btn) copyText(btn.getAttribute('data-copy') || '', btn);
  }});
}}
init();
</script>
</body>
</html>
"""
