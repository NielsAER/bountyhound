import json
import logging
from flask import Flask, jsonify, Response

logger = logging.getLogger("bountyhound.dashboard")

_db = None
_config = None


def create_app(db, config):
    global _db, _config
    _db = db
    _config = config

    app = Flask(__name__)

    @app.route("/")
    def index():
        return Response(DASHBOARD_HTML, content_type="text/html")

    @app.route("/api/stats")
    def api_stats():
        return jsonify(_db.get_stats())

    @app.route("/api/programs")
    def api_programs():
        return jsonify(_db.get_recent_programs(50))

    @app.route("/api/findings")
    def api_findings():
        return jsonify(_db.get_recent_findings(100))

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "scanner_available": True})

    return app


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BountyHound</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700;800&family=Inter:wght@400;500;600;700&display=swap');
  * { margin:0; padding:0; box-sizing:border-box; }
  body { background:#0a0a0f; color:#c9d1d9; font-family:'Inter',sans-serif; min-height:100vh;
    background-image: linear-gradient(rgba(127,255,0,0.02) 1px, transparent 1px), linear-gradient(90deg, rgba(127,255,0,0.02) 1px, transparent 1px);
    background-size: 40px 40px; }
  .mono { font-family:'JetBrains Mono',monospace; }
  header { border-bottom:1px solid rgba(127,255,0,0.1); padding:20px 24px;
    background:linear-gradient(180deg,rgba(127,255,0,0.04) 0%,transparent 100%); }
  .hdr { max-width:1200px; margin:0 auto; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  h1 { font-family:'JetBrains Mono',monospace; color:#7fff00; font-size:20px; font-weight:800;
    text-shadow:0 0 20px rgba(127,255,0,0.3); }
  .sub { font-family:'JetBrains Mono',monospace; color:#4b5563; font-size:11px; margin-top:4px; }
  .btn { font-family:'JetBrains Mono',monospace; font-size:12px; font-weight:600; padding:8px 16px;
    border-radius:6px; cursor:pointer; border:1px solid rgba(127,255,0,0.25);
    background:rgba(127,255,0,0.1); color:#7fff00; transition:all 0.2s; }
  .btn:hover { background:rgba(127,255,0,0.2); }
  .btn:disabled { opacity:0.5; cursor:wait; }
  .tabs { display:flex; gap:4px; margin-top:16px; max-width:1200px; margin-left:auto; margin-right:auto; }
  .tab { font-family:'JetBrains Mono',monospace; font-size:12px; padding:8px 16px; border-radius:6px;
    cursor:pointer; border:1px solid transparent; background:transparent; color:#6b7280; transition:all 0.2s; }
  .tab.active { background:rgba(127,255,0,0.1); color:#7fff00; border-color:rgba(127,255,0,0.25); font-weight:700; }
  main { max-width:1200px; margin:0 auto; padding:24px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:24px; }
  .card { background:rgba(255,255,255,0.02); border:1px solid rgba(255,255,255,0.06); border-radius:8px; padding:16px; }
  .card-label { font-family:'JetBrains Mono',monospace; font-size:11px; color:#6b7280; margin-bottom:4px; }
  .card-value { font-family:'JetBrains Mono',monospace; font-size:24px; font-weight:700; }
  .green { color:#7fff00; } .blue { color:#3b82f6; } .yellow { color:#f59e0b; } .red { color:#ef4444; }
  .finding-row { display:flex; align-items:center; justify-content:space-between; padding:12px 16px;
    background:rgba(255,255,255,0.02); border:1px solid rgba(255,255,255,0.06); border-radius:8px;
    margin-bottom:8px; cursor:pointer; transition:all 0.2s; flex-wrap:wrap; gap:8px; }
  .finding-row:hover { background:rgba(127,255,0,0.03); border-color:rgba(127,255,0,0.1); }
  .sev { font-family:'JetBrains Mono',monospace; font-size:11px; font-weight:700; padding:2px 8px;
    border-radius:4px; border:1px solid; }
  .sev-critical { color:#ef4444; background:rgba(239,68,68,0.12); border-color:rgba(239,68,68,0.3); }
  .sev-high { color:#f97316; background:rgba(249,115,22,0.12); border-color:rgba(249,115,22,0.3); }
  .sev-medium { color:#eab308; background:rgba(234,179,8,0.12); border-color:rgba(234,179,8,0.3); }
  .sev-low { color:#3b82f6; background:rgba(59,130,246,0.12); border-color:rgba(59,130,246,0.3); }
  .sev-info { color:#6b7280; background:rgba(107,114,128,0.12); border-color:rgba(107,114,128,0.3); }
  .fname { font-size:14px; font-weight:500; color:#e5e7eb; }
  .fmeta { font-family:'JetBrains Mono',monospace; font-size:11px; color:#6b7280; }
  .detail { background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.08); border-top:0;
    border-radius:0 0 8px 8px; padding:16px; margin-top:-8px; margin-bottom:8px; display:none; }
  .detail.open { display:block; }
  .detail p { font-size:13px; line-height:1.6; margin-bottom:12px; }
  .poc { font-family:'JetBrains Mono',monospace; font-size:12px; background:rgba(0,0,0,0.4);
    color:#7fff00; padding:12px; border-radius:6px; overflow-x:auto; white-space:pre-wrap; }
  .prog-row { display:flex; align-items:center; justify-content:space-between; padding:12px 16px;
    background:rgba(255,255,255,0.02); border:1px solid rgba(255,255,255,0.06); border-radius:8px;
    margin-bottom:8px; flex-wrap:wrap; gap:8px; }
  .pdot { width:10px; height:10px; border-radius:50%; flex-shrink:0; }
  .pname { font-size:14px; font-weight:600; color:#e5e7eb; }
  .pname a { color:inherit; text-decoration:none; } .pname a:hover { text-decoration:underline; }
  .scope-tag { font-family:'JetBrains Mono',monospace; font-size:11px; padding:2px 8px;
    background:rgba(255,255,255,0.04); border-radius:4px; color:#8b949e; }
  .status-badge { font-family:'JetBrains Mono',monospace; font-size:11px; padding:2px 8px; border-radius:4px; }
  .empty { text-align:center; padding:60px 20px; }
  .empty-icon { font-size:40px; margin-bottom:12px; }
  .empty-text { font-family:'JetBrains Mono',monospace; font-size:13px; color:#6b7280; }
  .last-run { font-family:'JetBrains Mono',monospace; font-size:11px; color:#4b5563; }
  @media(max-width:600px) { .grid { grid-template-columns:1fr 1fr; } }
</style>
</head>
<body>
<header>
  <div class="hdr">
    <div>
      <h1>&lt;/&gt; BOUNTYHOUND</h1>
      <div class="sub">standalone vps edition &bull; monitor &rarr; scan &rarr; report &rarr; profit</div>
    </div>
    <div style="display:flex;align-items:center;gap:12px;">
      <button class="btn" id="runBtn" onclick="triggerMonitor()">&#9889; RUN MONITOR</button>
      <div class="last-run" id="lastRun">Loading...</div>
    </div>
  </div>
  <div class="tabs">
    <button class="tab active" onclick="switchTab('overview',this)">&#128202; Overview</button>
    <button class="tab" onclick="switchTab('programs',this)">&#128225; Programs</button>
    <button class="tab" onclick="switchTab('findings',this)">&#127919; Findings</button>
  </div>
</header>

<main>
  <div id="overview"></div>
  <div id="programs" style="display:none"></div>
  <div id="findings" style="display:none"></div>
</main>

<script>
const PLAT_COLORS = {hackerone:'#494649',bugcrowd:'#F26822',yeswehack:'#2ACA6E',intigriti:'#3A7EFC'};

function timeAgo(d) {
  if (!d) return '—';
  const ms = Date.now() - new Date(d).getTime();
  const m = Math.floor(ms/60000);
  if (m < 1) return 'just now';
  if (m < 60) return m + 'm ago';
  const h = Math.floor(m/60);
  if (h < 24) return h + 'h ago';
  return Math.floor(h/24) + 'd ago';
}

let stats={}, programs=[], findings=[];

async function refresh() {
  try {
    const [s, p, f] = await Promise.all([
      fetch('/api/stats').then(r=>r.json()),
      fetch('/api/programs').then(r=>r.json()),
      fetch('/api/findings').then(r=>r.json()),
    ]);
    stats=s; programs=p; findings=f;
    renderOverview(); renderPrograms(); renderFindings();
  } catch(e) { console.error(e); }
}

function renderOverview() {
  const cards = [
    {l:'PROGRAMS TRACKED',v:stats.total_programs||0,c:'green'},
    {l:'SCANS COMPLETED',v:stats.total_scans||0,c:'blue'},
    {l:'TOTAL FINDINGS',v:stats.total_findings||0,c:'yellow'},
    {l:'EST. BOUNTY VALUE',v:'$'+(stats.estimated_bounty||0).toLocaleString(),c:'green'},
  ];
  let h = '<div class="grid">' + cards.map(c=>`
    <div class="card"><div class="card-label">${c.l}</div><div class="card-value ${c.c}">${c.v}</div></div>
  `).join('') + '</div>';

  // Severity bars
  h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;">';
  h += '<div class="card"><div class="card-label" style="margin-bottom:12px;font-size:13px;font-weight:600;color:#e5e7eb;">Findings by Severity</div>';
  for (const [sev,color] of [['critical','#ef4444'],['high','#f97316'],['medium','#eab308']]) {
    const count = stats[sev]||0;
    const pct = stats.total_findings ? Math.min(100, count/stats.total_findings*100) : 0;
    h += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;">
      <span class="mono" style="font-size:11px;width:60px;color:${color};">${sev}</span>
      <div style="flex:1;height:20px;background:rgba(255,255,255,0.04);border-radius:4px;overflow:hidden;">
        <div style="width:${pct}%;height:100%;background:${color}22;border-right:${count?'2':'0'}px solid ${color};min-width:${count?'20':'0'}px;border-radius:4px;"></div>
      </div>
      <span class="mono" style="font-size:13px;font-weight:600;width:30px;text-align:right;color:${color};">${count}</span>
    </div>`;
  }
  h += '</div>';

  // Platforms
  h += '<div class="card"><div class="card-label" style="margin-bottom:12px;font-size:13px;font-weight:600;color:#e5e7eb;">Programs by Platform</div>';
  const plats = stats.platforms || {};
  if (Object.keys(plats).length === 0) {
    h += '<div class="mono" style="font-size:11px;color:#4b5563;">No programs yet. Hit RUN MONITOR.</div>';
  } else {
    for (const [p,c] of Object.entries(plats)) {
      h += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;">
        <div class="pdot" style="background:${PLAT_COLORS[p]||'#6b7280'}"></div>
        <span class="mono" style="font-size:12px;flex:1;text-transform:capitalize;">${p}</span>
        <span class="mono" style="font-size:13px;font-weight:600;">${c}</span>
      </div>`;
    }
  }
  h += '</div></div>';

  // Recent findings
  h += '<div class="card"><div class="card-label" style="margin-bottom:12px;font-size:13px;font-weight:600;color:#e5e7eb;">Recent Findings</div>';
  if (!findings.length) {
    h += '<div class="mono" style="font-size:11px;color:#4b5563;">No findings yet.</div>';
  } else {
    for (const f of findings.slice(0,8)) {
      h += findingRow(f);
    }
  }
  h += '</div>';
  document.getElementById('overview').innerHTML = h;
}

function renderPrograms() {
  if (!programs.length) {
    document.getElementById('programs').innerHTML = '<div class="empty"><div class="empty-icon">&#128225;</div><div class="empty-text">No programs. Click RUN MONITOR.</div></div>';
    return;
  }
  let h = '';
  for (const p of programs) {
    const scope = JSON.parse(p.scope || '[]');
    const eligible = scope.filter(s=>s.eligible);
    const statusColor = p.status==='scanned'?'#7fff00':p.status==='scanning'?'#3b82f6':'#6b7280';
    h += `<div class="prog-row">
      <div style="display:flex;align-items:center;gap:10px;">
        <div class="pdot" style="background:${PLAT_COLORS[p.platform]||'#6b7280'}"></div>
        <div>
          <div class="pname"><a href="${p.url}" target="_blank">${p.name}</a></div>
          <div class="fmeta">${p.platform} &bull; ${eligible.length} targets &bull; ${timeAgo(p.launched_at)}</div>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="status-badge" style="background:${statusColor}15;color:${statusColor};">${(p.status||'new').toUpperCase()}</span>
        <span class="mono green" style="font-size:14px;font-weight:700;">$${(p.max_bounty||0).toLocaleString()}</span>
      </div>
    </div>`;
  }
  document.getElementById('programs').innerHTML = h;
}

function renderFindings() {
  if (!findings.length) {
    document.getElementById('findings').innerHTML = '<div class="empty"><div class="empty-icon">&#127919;</div><div class="empty-text">No findings yet.</div></div>';
    return;
  }
  let h = '';
  for (const f of findings) {
    h += `<div onclick="toggleDetail('d${f.id}')">${findingRow(f)}</div>
    <div class="detail" id="d${f.id}">
      <p>${f.description||''}</p>
      ${f.poc ? '<div class="mono" style="font-size:11px;font-weight:600;color:#7fff00;margin-bottom:4px;">PoC:</div><div class="poc">'+f.poc+'</div>' : ''}
    </div>`;
  }
  document.getElementById('findings').innerHTML = h;
}

function findingRow(f) {
  return `<div class="finding-row">
    <div style="display:flex;align-items:center;gap:10px;">
      <span class="sev sev-${f.severity||'info'}">${(f.severity||'info').toUpperCase()}</span>
      <span class="fname">${f.name||'?'}</span>
    </div>
    <div class="fmeta">${(f.host||f.url||'').replace(/https?:\\/\\//,'')} &bull; ${timeAgo(f.created_at)}</div>
  </div>`;
}

function toggleDetail(id) {
  const el = document.getElementById(id);
  if (el) el.classList.toggle('open');
}

function switchTab(name, btn) {
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  btn.classList.add('active');
  ['overview','programs','findings'].forEach(t=>{
    document.getElementById(t).style.display = t===name ? '' : 'none';
  });
}

async function triggerMonitor() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true; btn.textContent = '⏳ SCANNING...';
  try { await fetch('/api/stats'); } catch {}
  setTimeout(()=>{ btn.disabled=false; btn.textContent='⚡ RUN MONITOR'; refresh(); }, 5000);
}

refresh();
setInterval(refresh, 15000);
</script>
</body>
</html>"""
