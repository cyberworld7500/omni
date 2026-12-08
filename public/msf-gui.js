// ── Metasploit Index GUI — recherche vulnérabilités, corrélation, exécution live ──
(function() {
'use strict';

const RANK_COLORS = { excellent: '#00e676', great: '#69f0ae', good: '#00b0ff', average: '#ffc400', normal: '#b0bec5', low: '#78909c', manual: '#90a4ae' };
const RANK_ORDER = { manual: 0, low: 1, normal: 2, average: 3, good: 4, great: 5, excellent: 6 };
const TYPE_LABELS = { exploit: '💥 Exploit', auxiliary: '🧪 Auxiliary', payload: '📦 Payload', encoder: '🔧 Encoder', nop: '🧊 Nop', post: '🛠️ Post', evasion: '🕳️ Evasion' };

let msfActiveRunId = null;

function $(id) { return document.getElementById(id); }
function esc(s) { return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
function toast(msg, type) { if (typeof window.toast === 'function') window.toast(msg, type); }
function fmtTs(ts) { if (!ts) return '--'; return new Date(ts).toLocaleTimeString(); }
function fmtDur(a, b) { if (!a) return '--'; const d = Math.round(((b || Date.now()) - a) / 1000); return d + 's'; }

function rankBadge(rank, score) {
  const c = RANK_COLORS[rank] || '#b0bec5';
  const n = RANK_ORDER[rank] || 0;
  const stars = '★'.repeat(Math.max(0, n - 2));
  return '<span class="msf-rank" style="background:' + c + '22;color:' + c + ';border:1px solid ' + c + '55">' + esc(rank) + ' ' + stars + (score ? ' <b>' + score + '</b>' : '') + '</span>';
}
function typeBadge(type) { return '<span class="msf-type">' + (TYPE_LABELS[type] || esc(type)) + '</span>'; }
function cveChips(cves) {
  if (!cves || !cves.length) return '<span class="msf-dim">—</span>';
  return cves.slice(0, 6).map(c => '<span class="msf-cve">CVE-' + esc(c) + '</span>').join('') + (cves.length > 6 ? '<span class="msf-dim"> +' + (cves.length - 6) + '</span>' : '');
}

// ── Tabs ──────────────────────────────────────────────────────────────
function msfTab(name) {
  document.querySelectorAll('[data-action="msf-tab"]').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.msf-tab-pane').forEach(p => { p.style.display = p.id === 'msf-tab-' + name ? '' : 'none'; });
}

// ── Stats / Index ─────────────────────────────────────────────────────
async function msfLoadStats(forceRefresh) {
  try {
    const url = '/api/msf/stats' + (forceRefresh ? '?refresh=1' : '');
    const d = await (await fetch(url)).json();
    if (!d.ok) { toast('Index MSF : ' + (d.error || 'erreur'), 'error'); return; }
    const badge = $('msf-total-badge');
    if (badge) badge.textContent = d.total + ' modules · ' + d.unique_cves + ' CVEs';
    const pill = $('msf-msfconsole-pill');
    if (pill) { pill.className = 'status-pill ' + (d.msfconsole ? 'status-run' : 'status-idle'); pill.innerHTML = '<span>&#9679;</span> msfconsole ' + (d.msfconsole ? 'OK' : 'ABSENT'); }
    // grid stats
    const grid = $('msf-stats-grid');
    if (grid) {
      const cards = [];
      cards.push({ k: 'Modules indexés', v: d.total, i: '📦' });
      cards.push({ k: 'CVEs uniques', v: d.unique_cves, i: '🛡️' });
      cards.push({ k: 'Types', v: Object.entries(d.by_type || {}).map(([t, n]) => esc(t) + ' <b>' + n + '</b>').join(' · '), i: '🧩' });
      cards.push({ k: 'Rangs', v: Object.entries(d.by_rank || {}).sort((a, b) => (RANK_ORDER[b[0]] || 0) - (RANK_ORDER[a[0]] || 0)).map(([r, n]) => '<span style="color:' + (RANK_COLORS[r] || '#ccc') + '">' + esc(r) + ' <b>' + n + '</b></span>').join(' · '), i: '⭐' });
      cards.push({ k: 'Services couverts (top)', v: (d.top_services || []).slice(0, 12).map(s => esc(s.service) + ' <b>' + s.count + '</b>').join(' · '), i: '🔌' });
      cards.push({ k: 'Index construit le', v: esc((d.built_at || '').replace('T', ' ').slice(0, 19)), i: '⏱️' });
      grid.innerHTML = cards.map(c => '<div class="glass msf-stat-card"><div class="msf-stat-icon">' + c.i + '</div><div class="msf-stat-body"><div class="msf-stat-key">' + c.k + '</div><div class="msf-stat-val">' + c.v + '</div></div></div>').join('');
    }
    // service dropdowns
    const svcOpts = '<option value="">Tous services</option>' + (d.top_services || []).map(s => '<option value="' + esc(s.service) + '">' + esc(s.service) + ' (' + s.count + ')</option>').join('');
    const selSvc = $('msf-service'); if (selSvc) selSvc.innerHTML = svcOpts;
    const selCorr = $('msf-corr-service'); if (selCorr) selCorr.innerHTML = '<option value="">Sélectionner...</option>' + svcOpts.replace('<option value="">Tous services</option>', '');
  } catch (e) { toast('Erreur stats MSF : ' + e.message, 'error'); }
}

// ── Recherche ─────────────────────────────────────────────────────────
async function msfSearch() {
  const q = $('msf-q')?.value.trim() || '';
  const type = $('msf-type')?.value || 'all';
  const service = $('msf-service')?.value || '';
  const rankMin = $('msf-rank')?.value || '0';
  const res = $('msf-search-result');
  if (!res) return;
  res.innerHTML = '<div class="empty-state">Recherche en cours…</div>';
  try {
    const params = new URLSearchParams({ q, type, service, rankMin, limit: '50' });
    const d = await (await fetch('/api/msf/search?' + params.toString())).json();
    if (!d.ok) { res.innerHTML = '<div class="empty-state">' + esc(d.error || 'Erreur') + '</div>'; return; }
    if (!d.modules.length) { res.innerHTML = '<div class="empty-state">Aucun module pour « ' + esc(q) + ' »</div>'; return; }
    res.innerHTML = d.modules.map(msfRenderModuleCard).join('');
    res.querySelectorAll('[data-action="msf-open"]').forEach(b => b.addEventListener('click', () => msfOpenModule(b.dataset.fullname)));
  } catch (e) { res.innerHTML = '<div class="empty-state">Erreur : ' + esc(e.message) + '</div>'; }
}

function msfRenderModuleCard(m) {
  const rel = m.relevance ? '<span class="msf-rel">relevance ' + m.relevance + '</span>' : '';
  const ports = m.default_port ? '<span class="msf-port">:' + m.default_port + '</span>' : '';
  const plat = (m.platforms || []).slice(0, 4).map(p => '<span class="msf-plat">' + esc(p) + '</span>').join('');
  return '<div class="glass msf-mod-card">' +
    '<div class="msf-mod-head">' +
      '<div class="msf-mod-title">' + typeBadge(m.type) + ' <span class="msf-mod-full">' + esc(m.fullname) + '</span>' + ports + '</div>' +
      '<div class="msf-mod-actions">' + rankBadge(m.rank, m.rank_score) + rel + '</div>' +
    '</div>' +
    '<div class="msf-mod-name">' + esc(m.name) + '</div>' +
    (m.description ? '<div class="msf-mod-desc">' + esc(String(m.description).slice(0, 220)) + (m.description.length > 220 ? '…' : '') + '</div>' : '') +
    '<div class="msf-mod-meta">' + cveChips(m.cves) + plat +
      ((m.services || []).length ? '<span class="msf-dim">svc: ' + m.services.slice(0, 6).map(esc).join(', ') + '</span>' : '') +
    '</div>' +
    '<button class="btn btn-primary btn-sm" data-action="msf-open" data-fullname="' + esc(m.fullname) + '" style="margin-top:10px">▶ Détail &amp; Exécuter</button>' +
  '</div>';
}

// ── Détail module + exécution ─────────────────────────────────────────
async function msfOpenModule(fullname) {
  try {
    const d = await (await fetch('/api/msf/module/' + encodeURIComponent(fullname))).json();
    if (!d.ok || !d.module) { toast(d.error || 'Module introuvable', 'error'); return; }
    const m = d.module;
    $('msf-exec-title').textContent = '⚡ ' + m.fullname;
    $('msf-exec-info').innerHTML =
      '<b>' + esc(m.name) + '</b>\n' +
      (m.rank ? 'Rank : ' + esc(m.rank) + ' (' + m.rank_score + ')\n' : '') +
      (m.default_port ? 'Port défaut : ' + m.default_port + '\n' : '') +
      (m.cves && m.cves.length ? 'CVEs : ' + m.cves.map(c => 'CVE-' + c).join(', ') + '\n' : '') +
      (m.services && m.services.length ? 'Services : ' + m.services.join(', ') + '\n' : '') +
      (m.platforms && m.platforms.length ? 'Plateformes : ' + m.platforms.join(', ') + '\n' : '') +
      (m.description ? '\n' + esc(String(m.description).slice(0, 300)) + (m.description.length > 300 ? '…' : '') : '');
    $('msf-exec-modal').style.display = 'flex';
    $('msf-exec-live').style.display = 'none';
    $('msf-exec-live').textContent = '';
    msfActiveRunId = null;
  } catch (e) { toast('Erreur détail module : ' + e.message, 'error'); }
}

function msfCloseModal() { $('msf-exec-modal').style.display = 'none'; }

async function msfExecGo() {
  const fullname = $('msf-exec-title').textContent.replace(/^⚡ /, '');
  const options = {};
  const rhosts = $('msf-exec-rhosts').value.trim();
  if (rhosts) options.rhosts = rhosts;
  const rport = $('msf-exec-rport').value.trim(); if (rport) options.rport = rport;
  const lhost = $('msf-exec-lhost').value.trim(); if (lhost) options.lhost = lhost;
  const lport = $('msf-exec-lport').value.trim(); if (lport) options.lport = lport;
  const targeturi = $('msf-exec-targeturi').value.trim(); if (targeturi) options.targeturi = targeturi;
  const extra = $('msf-exec-extra').value.trim();
  if (extra) { try { Object.assign(options, JSON.parse(extra)); } catch (e) { toast('Options JSON invalide : ' + e.message, 'error'); return; } }
  const live = $('msf-exec-live');
  live.style.display = 'block';
  live.textContent = '[>] Lancement ' + fullname + (rhosts ? ' → ' + rhosts : '') + '…\n';
  try {
    const d = await (await fetch('/api/msf/execute', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fullname, options }) })).json();
    if (!d.ok) { live.textContent += '[✗] ' + (d.error || 'échec lancement') + '\n'; toast(d.error || 'Échec lancement', 'error'); return; }
    msfActiveRunId = d.id;
    live.textContent += '[+] Lancé (id ' + d.id + ') — sortie en direct via WebSocket\n';
    msfLoadRuns();
    toast('Module lancé : ' + d.id, 'success');
  } catch (e) { live.textContent += '[✗] ' + e.message + '\n'; }
}

function msfAppendLive(data) {
  const live = $('msf-exec-live');
  if (!live) return;
  live.textContent += data;
  live.scrollTop = live.scrollHeight;
}

// ── Corrélation service / dernier nmap ────────────────────────────────
async function msfCorrelate() {
  const svc = $('msf-corr-service')?.value;
  const version = $('msf-corr-version')?.value.trim() || '';
  const res = $('msf-correlate-result');
  if (!res) return;
  if (!svc) { toast('Choisissez un service ou lancez la corrélation depuis le dernier nmap', 'warning'); return; }
  res.innerHTML = '<div class="empty-state">Corrélation « ' + esc(svc) + (version ? ' ' + esc(version) : '') + ' »…</div>';
  try {
    const params = new URLSearchParams({ version });
    const d = await (await fetch('/api/msf/service/' + encodeURIComponent(svc) + (version ? '?' + params.toString() : ''))).json();
    msfRenderCorrResult(res, d, svc + (version ? ' ' + version : ''));
  } catch (e) { res.innerHTML = '<div class="empty-state">Erreur : ' + esc(e.message) + '</div>'; }
}

async function msfCorrelateLastNmap() {
  const res = $('msf-correlate-result');
  if (!res) return;
  res.innerHTML = '<div class="empty-state">Analyse du dernier scan nmap + corrélation Metasploit…</div>';
  try {
    const d = await (await fetch('/api/nmap/analyze-last')).json();
    if (!d.ok || !d.found) { res.innerHTML = '<div class="empty-state">' + esc(d.message || 'Aucun résultat') + '</div>'; return; }
    let html = '<div class="msf-nmap-head">📄 ' + esc(d.file) + ' · ' + (d.hosts || []).length + ' hôtes · tri automatique</div>';
    for (const h of d.hosts || []) {
      const risky = (h.ports || []).filter(p => p.vulns && p.vulns.length);
      html += '<div class="glass msf-nmap-host">' +
        '<div class="msf-mod-title">🖥️ ' + esc(h.ip || h.addr || '?') + (h.mac ? ' · ' + esc(h.mac) : '') + (h.vendor ? ' · ' + esc(h.vendor) : '') +
        (h.hostname ? ' · ' + esc(h.hostname) : '') + '</div>';
      if (!risky.length) { html += '<div class="msf-dim">Aucun service corrélé à un module Metasploit</div></div>'; continue; }
      for (const p of risky) {
        html += '<div class="msf-nmap-port"><span class="msf-port">' + p.port + '/' + esc(p.protocol || 'tcp') + '</span> ' +
          '<b>' + esc(p.service || '?') + '</b> ' + (p.version ? '<span class="msf-dim">' + esc(p.version) + '</span>' : '') +
          '<div class="msf-vuln-list">' + p.vulns.map(v => {
            const cve = v.cve ? 'CVE-' + esc(v.cve) : '';
            return '<div class="msf-vuln-row"><span class="msf-cve">' + (cve || '—') + '</span>' +
              '<span class="msf-mod-full">' + esc(v.module) + '</span>' + rankBadge(v.rank, v.rank_score || v.score) +
              '<button class="btn btn-ghost btn-sm" data-action="msf-open" data-fullname="' + esc(v.module) + '" style="margin-left:auto">▶</button></div>';
          }).join('') + '</div></div>';
      }
      html += '</div>';
    }
    res.innerHTML = html;
    res.querySelectorAll('[data-action="msf-open"]').forEach(b => b.addEventListener('click', () => msfOpenModule(b.dataset.fullname)));
  } catch (e) { res.innerHTML = '<div class="empty-state">Erreur : ' + esc(e.message) + '</div>'; }
}

function msfRenderCorrResult(res, d, label) {
  if (!d.ok) { res.innerHTML = '<div class="empty-state">' + esc(d.error || 'Erreur') + '</div>'; return; }
  if (!d.modules.length) { res.innerHTML = '<div class="empty-state">Aucun module pour « ' + esc(label) + ' »</div>'; return; }
  res.innerHTML = '<div class="msf-nmap-head">🔌 ' + esc(label) + ' → ' + d.count + ' modules exploitables</div>' + d.modules.map(msfRenderModuleCard).join('');
  res.querySelectorAll('[data-action="msf-open"]').forEach(b => b.addEventListener('click', () => msfOpenModule(b.dataset.fullname)));
}

// ── Exécutions live ───────────────────────────────────────────────────
async function msfLoadRuns() {
  try {
    const d = await (await fetch('/api/msf/runs')).json();
    if (!d.ok) return;
    const list = $('msf-runs-list');
    if (!list) return;
    const count = $('msf-runs-count'); if (count) count.textContent = d.runs.length;
    if (!d.runs.length) { list.innerHTML = '<div class="empty-state">Aucune exécution.</div>'; return; }
    list.innerHTML = d.runs.map(r => {
      const statusCls = r.status === 'running' ? 'status-run' : (r.status === 'error' ? 'status-err' : 'status-idle');
      const sess = (r.sessions || []).length ? ' · <b style="color:#00e676">' + r.sessions.length + ' session(s)</b>' : '';
      const tail = (r.stdout || '').split('\n').filter(Boolean).slice(-2).join('\n');
      return '<div class="glass msf-run-card">' +
        '<div class="msf-mod-title">' + esc(r.fullname) + ' <span class="msf-port">' + esc(r.rhosts || '') + '</span></div>' +
        '<div class="msf-mod-meta"><span class="status-pill ' + statusCls + '"><span>&#9679;</span> ' + esc(r.status) + '</span>' +
        ' <span class="msf-dim">' + fmtTs(r.startedAt) + ' · ' + fmtDur(r.startedAt, r.endedAt) + '</span>' +
        (r.exitCode !== null ? ' · exit ' + r.exitCode : '') + sess + '</div>' +
        (tail ? '<pre class="msf-run-tail">' + esc(tail) + '</pre>' : '') +
        (r.status === 'running' ? '<button class="btn btn-danger btn-sm" data-action="msf-stop" data-id="' + r.id + '" style="margin-top:8px">⏹ Stop</button>' : '') +
      '</div>';
    }).join('');
    list.querySelectorAll('[data-action="msf-stop"]').forEach(b => b.addEventListener('click', () => msfStopRun(b.dataset.id)));
  } catch (e) { /* silencieux */ }
}

async function msfStopRun(id) {
  try { const d = await (await fetch('/api/msf/stop/' + id, { method: 'POST' })).json(); toast(d.ok ? 'Exécution arrêtée' : (d.error || 'Erreur stop'), d.ok ? 'success' : 'error'); msfLoadRuns(); } catch (e) { toast(e.message, 'error'); }
}

// ── WebSocket events ──────────────────────────────────────────────────
window._msfWsHandler = function(msg) {
  if (!msg || msg.type !== 'msf-event') return;
  const evt = msg;
  const id = evt.id || '';
  if (id && msfActiveRunId && id !== msfActiveRunId) return;
  if (evt.type === 'output') {
    msfAppendLive(evt.data || '');
  } else if (evt.type === 'session') {
    msfAppendLive('\n[+] 🏆 Mètrepreter session ' + evt.session + ' ouverte !\n');
    if (typeof toast === 'function') toast('Session MSF ouverte : ' + evt.session, 'success');
  } else if (evt.type === 'complete') {
    msfAppendLive('\n[=] Terminé (code ' + evt.code + ', statut ' + evt.status + ')' + (evt.sessions && evt.sessions.length ? ' — ' + evt.sessions.length + ' session(s)' : '') + '\n');
    if (id === msfActiveRunId) msfActiveRunId = null;
    msfLoadRuns();
  } else if (evt.type === 'error') {
    msfAppendLive('\n[✗] ' + evt.error + '\n');
    toast('Erreur MSF : ' + evt.error, 'error');
  }
};

// ── Wiring ────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('[data-action="msf-tab"]').forEach(b => b.addEventListener('click', () => msfTab(b.dataset.tab)));
  $('btn-msf-search')?.addEventListener('click', msfSearch);
  $('msf-q')?.addEventListener('keydown', e => { if (e.key === 'Enter') msfSearch(); });
  $('btn-msf-refresh')?.addEventListener('click', () => { toast('Re-indexation des modules Metasploit…', 'info'); msfLoadStats(true); });
  $('btn-msf-correlate')?.addEventListener('click', msfCorrelate);
  $('btn-msf-corr-lastnmap')?.addEventListener('click', msfCorrelateLastNmap);
  $('btn-msf-runs-refresh')?.addEventListener('click', msfLoadRuns);
  $('btn-msf-exec-go')?.addEventListener('click', msfExecGo);
  document.querySelectorAll('[data-action="close-msf-modal"]').forEach(b => b.addEventListener('click', msfCloseModal));
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && $('msf-exec-modal')?.style.display === 'flex') msfCloseModal(); });
  msfTab('search');
  msfLoadStats(false);
  msfLoadRuns();
});

// Lifecycle — refresh au changement de vue
if (window.viewLifecycle) {
  window.viewLifecycle.msf = {
    onEnter: function() { msfTab('search'); msfLoadStats(false); msfLoadRuns(); }
  };
}

})();

