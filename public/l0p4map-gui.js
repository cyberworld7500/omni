// ── L0p4Map Network Map GUI ─────────────────────────────────────────────
(function() {
'use strict';

let l0p4Hosts = [];
let l0p4SelectedIp = null;
let l0p4Scanning = false;
let l0p4Topo = null;
let l0p4Layout = 'hier';
let l0p4Canvas = null;

const ROLE_ICONS = { gateway: '🌐', router: '📡', ap: '📶', switch: '🔀', server: '🖥️', pc: '💻', apple: '🍎', mobile: '📱', raspberry_pi: '🍓', vm: '📦', network_device: '🔌', unknown: '❔' };
const ROLE_COLORS = { gateway: '#00f0ff', router: '#ffcc00', ap: '#ff9f43', switch: '#a29bfe', server: '#ff6b81', pc: '#7bed9f', apple: '#f8f8f8', mobile: '#70a1ff', raspberry_pi: '#ff4757', vm: '#dfe4ea', network_device: '#eccc68', unknown: '#94a3b8' };

function $(id) { return document.getElementById(id); }
function esc(s) { return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function escAttr(s) { return esc(s); }

async function l0p4LoadInterfaces() {
  try {
    const res = await fetch('/api/l0p4/interfaces');
    const d = await res.json();
    if (!d.ok) return;
    const sel = $('l0p4-iface');
    if (!sel) return;
    sel.innerHTML = '';
    d.interfaces.forEach(i => {
      const opt = document.createElement('option');
      opt.value = i.name;
      opt.textContent = i.name + ' — ' + i.ip + ' (' + i.subnet + ')' + (i.isDefault ? ' ⭐' : '');
      sel.appendChild(opt);
    });
    if (d.defaultSubnet) $('l0p4-subnet').value = d.defaultSubnet;
    l0p4LoadState();
  } catch (e) { console.error('l0p4 ifaces', e); }
}

async function l0p4LoadState() {
  try {
    const res = await fetch('/api/l0p4/state');
    const d = await res.json();
    if (!d.ok || !d.state) return;
    const st = d.state;
    if (st.hosts && st.hosts.length && !l0p4Hosts.length) {
      l0p4Hosts = st.hosts;
      $('l0p4-subnet').value = st.subnet || $('l0p4-subnet').value;
      l0p4RenderHosts();
      l0p4RenderTopology();
      l0p4RenderHistory();
    }
    l0p4SetScanning(!!st.running, st.phase);
  } catch (e) {}
}

function l0p4SetScanning(running, phase) {
  l0p4Scanning = running;
  const pill = $('l0p4-pill');
  if (pill) {
    pill.className = 'status-pill ' + (running ? 'status-run' : 'status-idle');
    pill.innerHTML = '<span>&#9679;</span> ' + (running ? String(phase || 'RUNNING').slice(0, 30).toUpperCase() : 'IDLE');
  }
  const btn = $('btn-l0p4-scan');
  if (btn) btn.disabled = running;
  const stop = $('btn-l0p4-stop');
  if (stop) stop.disabled = !running;
}

async function l0p4LaunchScan() {
  const subnet = ($('l0p4-subnet').value || '').trim();
  const iface = $('l0p4-iface').value;
  if (l0p4Scanning) return;
  l0p4SetScanning(true, 'START');
  try {
    const res = await fetch('/api/l0p4/discover', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subnet: subnet || undefined, iface: iface || undefined, probePorts: true })
    });
    const d = await res.json();
    if (!d.ok) { toast(d.error || 'Scan failed', 'error'); l0p4SetScanning(false); return; }
    l0p4Hosts = d.hosts || [];
    $('l0p4-subnet').value = d.subnet || subnet;
    l0p4RenderHosts();
    l0p4RenderTopology();
    l0p4RenderHistory();
    l0p4SetScanning(false);
  } catch (e) {
    toast('Scan error: ' + e.message, 'error');
    l0p4SetScanning(false);
  }
}

function l0p4RenderHosts() {
  const body = $('l0p4-hosts-body');
  if (!body) return;
  const filter = ($('l0p4-filter')?.value || '').toLowerCase();
  const roleF = $('l0p4-role-filter')?.value || '';
  const hosts = l0p4Hosts.filter(h => {
    if (roleF && h.role !== roleF) return false;
    if (filter) {
      const hay = (h.ip + ' ' + (h.vendor || '') + ' ' + (h.hostname || '') + ' ' + (h.mac || '') + ' ' + (h.role || '')).toLowerCase();
      if (!hay.includes(filter)) return false;
    }
    return true;
  });
  const cnt = $('l0p4-host-count');
  if (cnt) cnt.textContent = hosts.length;
  if (!hosts.length) {
    body.innerHTML = '<tr><td colspan="9" class="empty-state">Aucun hôte' + (filter ? ' correspondant au filtre' : ' — lancez un scan') + '</td></tr>';
    return;
  }
  body.innerHTML = hosts.map(h => {
    const sev = h.risk_severity || 'info';
    const sevBadge = { critical: 'badge-danger', high: 'badge-critical', medium: 'badge-warning', low: 'badge-info', info: 'badge' }[sev] || 'badge';
    const ports = (h.open_ports || []).map(p => `<span style="font-family:var(--mono);font-size:10px;color:#00f0ff;background:rgba(0,240,255,0.06);padding:1px 5px;border-radius:4px;margin-right:3px">${p}</span>`).join('') || '<span style="color:#475569">—</span>';
    const sel = h.ip === l0p4SelectedIp ? 'style="background:rgba(0,240,255,0.06)"' : '';
    return `<tr ${sel} data-ip="${escAttr(h.ip)}" class="l0p4-host-row" style="cursor:pointer">
      <td><span class="badge ${sevBadge}">${sev}</span> <span style="font-family:var(--mono);font-size:10px;color:var(--dim)">${h.risk_score || 0}</span></td>
      <td style="font-family:var(--mono);color:#00f0ff">${esc(h.ip)}</td>
      <td style="font-size:10.5px">${h.mac ? `<span style="font-family:var(--mono);color:#94a3b8">${esc(h.mac)}</span><br><span style="color:var(--dim)">${esc(h.vendor || '')}</span>` : '—'}</td>
      <td style="font-size:10.5px">${esc(h.hostname || '')}</td>
      <td><span style="color:${ROLE_COLORS[h.role] || '#94a3b8'}">${ROLE_ICONS[h.role] || '❔'} ${esc(h.role || 'unknown')}</span></td>
      <td style="font-size:10.5px">${esc(h.os_hint || 'unknown')}</td>
      <td style="font-family:var(--mono);font-size:10.5px;color:var(--dim)">${h.ttl ?? '—'}</td>
      <td>${ports}</td>
      <td><button class="btn btn-ghost btn-sm l0p4-view-btn" data-ip="${escAttr(h.ip)}">Détail</button></td>
    </tr>`;
  }).join('');
  body.querySelectorAll('.l0p4-host-row').forEach(tr => {
    tr.addEventListener('click', () => l0p4SelectHost(tr.dataset.ip));
  });
  body.querySelectorAll('.l0p4-view-btn').forEach(b => {
    b.addEventListener('click', (e) => { e.stopPropagation(); l0p4SelectHost(b.dataset.ip); l0p4Tab('detail'); });
  });
}

function l0p4SelectHost(ip) {
  l0p4SelectedIp = ip;
  const host = l0p4Hosts.find(h => h.ip === ip);
  l0p4RenderHosts();
  if (host) l0p4RenderDetail(host);
}

function l0p4RenderDetail(host) {
  const body = $('l0p4-detail-body');
  if (!body) return;
  body.innerHTML = `
    <div style="font-size:16px;font-weight:800;color:#00f0ff;font-family:var(--mono)">${esc(host.ip)}</div>
    <div style="margin-top:6px">${ROLE_ICONS[host.role] || ''} <b>${esc(host.role || 'unknown')}</b> &nbsp;·&nbsp; OS: ${esc(host.os_hint || 'unknown')} &nbsp;·&nbsp; TTL: ${host.ttl ?? '—'}</div>
    <div style="margin-top:6px;font-size:10.5px"><b>MAC:</b> <span style="font-family:var(--mono)">${esc(host.mac || '—')}</span></div>
    <div style="font-size:10.5px"><b>Vendeur:</b> ${esc(host.vendor || '—')}</div>
    <div style="font-size:10.5px"><b>Hostname:</b> ${esc(host.hostname || '—')}</div>
    <div style="font-size:10.5px"><b>Gateway:</b> <span style="font-family:var(--mono)">${esc(host.gateway || '—')}</span></div>
    <div style="font-size:10.5px;margin-top:4px"><b>Source:</b> ${esc(host.source || '—')}</div>
    <div style="margin-top:10px"><b>Ports ouverts (${(host.open_ports || []).length}):</b></div>
    <div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px">${(host.ports || []).map(p => `<span style="font-family:var(--mono);font-size:10px;background:rgba(0,240,255,0.07);border:1px solid rgba(0,240,255,0.15);padding:2px 6px;border-radius:5px">${p.port}/${p.protocol} <span style="color:var(--dim)">${esc(p.service)}</span></span>`).join('') || '<span style="color:#475569">Aucun port détecté</span>'}</div>
    <div style="margin-top:12px;display:flex;gap:8px">
      <button class="btn btn-ghost btn-sm l0p4-tr-btn" data-ip="${escAttr(host.ip)}">&#128270; Traceroute</button>
      <button class="btn btn-accent btn-sm l0p4-as-btn" data-ip="${escAttr(host.ip)}">&#9889; Attack Surface</button>
    </div>
    <div id="l0p4-traceroute-result" style="margin-top:8px;font-family:var(--mono);font-size:10px;color:#7bed9f"></div>`;
  body.querySelector('.l0p4-tr-btn').addEventListener('click', (e) => l0p4Traceroute(e.target.dataset.ip));
  body.querySelector('.l0p4-as-btn').addEventListener('click', (e) => l0p4RunAttackSurface(e.target.dataset.ip));
  const asOut = $('l0p4-as-result');
  if (asOut) asOut.innerHTML = '<div class="empty-state">Hôte sélectionné : ' + esc(host.ip) + '. Lancez l\'attack surface nmap.</div>';
}

async function l0p4Traceroute(ip) {
  const el = $('l0p4-traceroute-result');
  if (el) el.textContent = 'Traceroute ' + ip + '...';
  try {
    const res = await fetch('/api/l0p4/traceroute', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip }) });
    const d = await res.json();
    if (!el) return;
    if (!d.ok) { el.textContent = 'Erreur: ' + (d.error || ''); return; }
    el.innerHTML = (d.hops || []).map(h => `<div>${String(h.hop).padStart(2, ' ')}. ${esc(h.ip)}</div>`).join('') || 'Aucun hop';
  } catch (e) { if (el) el.textContent = 'Erreur: ' + e.message; }
}

async function l0p4RunAttackSurface(ip) {
  const out = $('l0p4-as-result');
  if (!out) return;
  const ports = $('l0p4-as-ports')?.value?.trim() || '1-1000';
  out.innerHTML = '<div class="empty-state" style="padding:30px">&#9889; Attack surface sur <b>' + esc(ip) + '</b> (nmap -sV -sC -O -p ' + esc(ports) + ')...<br><small>Corrélation CVE avec l\'index Metasploit à la fin.</small></div>';
  try {
    const res = await fetch('/api/l0p4/attack-surface', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip, ports }) });
    const d = await res.json();
    if (!d.ok) { out.innerHTML = '<div class="empty-state">Erreur: ' + esc(d.error || '') + '</div>'; return; }
    l0p4RenderAttackSurface(out, d);
  } catch (e) { out.innerHTML = '<div class="empty-state">Erreur: ' + esc(e.message) + '</div>'; }
}

function l0p4RenderAttackSurface(el, data) {
  const host = (data.hosts || [])[0];
  if (!host) { el.innerHTML = '<div class="empty-state">Aucun hôte analysé.</div>'; return; }
  const sev = data.severity || 'info';
  const sevBadge = { critical: 'badge-danger', high: 'badge-critical', medium: 'badge-warning', low: 'badge-info', info: 'badge' }[sev] || 'badge';
  let html = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
    <div style="font-family:var(--mono);color:#00f0ff;font-size:12px;font-weight:800">${esc(host.ip)}</div>
    <div><span class="badge ${sevBadge}">${sev} ${data.riskScore || 0}</span></div></div>
    <div style="margin-bottom:8px;font-size:10.5px;color:var(--dim)">${esc(host.os || 'OS inconnu')} · ${(host.open_ports || []).length} ports ouverts</div>`;
  const ports = host.ports || [];
  if (!ports.length) html += '<div class="empty-state">Aucun port ouvert détecté sur 1-1000.</div>';
  ports.forEach(p => {
    const vulnCount = (p.vulns || []).length;
    html += `<div style="border:1px solid rgba(255,255,255,0.07);border-radius:8px;padding:8px;margin-bottom:6px;background:rgba(0,0,0,0.2)">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px">
        <span style="font-family:var(--mono);color:#00f0ff;font-size:11px;font-weight:700">${p.port}/${p.protocol}</span>
        <span style="font-size:10px;color:#7bed9f">${esc(p.service || 'unknown')} ${esc(p.product || '')} ${esc(p.version || '')}</span>
        ${vulnCount ? `<span class="badge badge-danger">${vulnCount} CVE corrélés</span>` : ''}
      </div>
      ${p.vulners ? `<div style="margin-top:5px;font-family:var(--mono);font-size:9.5px;color:#ff9f43;white-space:pre-wrap;max-height:80px;overflow:auto">${esc(p.vulners)}</div>` : ''}
      ${(p.vulns || []).slice(0, 4).map(v => `<div style="margin-top:4px;font-size:10px;font-family:var(--mono)">
        <span class="badge ${v.rank === 'excellent' || v.rank === 'great' ? 'badge-danger' : 'badge-warning'}" style="font-size:9px">${esc(v.rank || '')}</span>
        ${v.cve ? `<span style="color:#ff6b81">CVE-${esc(v.cve)}</span> ` : ''}<span style="color:#94a3b8">${esc(v.module)}</span></div>`).join('')}
    </div>`;
  });
  el.innerHTML = html;
}

function l0p4RenderHistory() {
  const list = $('l0p4-history-list');
  if (!list) return;
  fetch('/api/l0p4/history').then(r => r.json()).then(d => {
    const hist = d.history || [];
    if (!hist.length) { list.innerHTML = '<div class="empty-state">Aucun scan effectué</div>'; return; }
    list.innerHTML = hist.map(h => {
      const crit = h.hosts.filter(x => x.risk_severity === 'critical').length;
      const high = h.hosts.filter(x => x.risk_severity === 'high').length;
      return `<div style="border:1px solid rgba(255,255,255,0.08);border-radius:8px;padding:10px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;cursor:pointer" data-hist-id="${escAttr(h.id)}">
        <div><span style="font-family:var(--mono);color:#00f0ff;font-size:11px">${esc(h.subnet)}</span>
        <div style="font-size:10px;color:var(--dim);margin-top:2px">${new Date(h.timestamp).toLocaleString()} · ${(h.elapsed / 1000).toFixed(1)}s</div></div>
        <div style="display:flex;gap:6px;align-items:center">
          <span class="badge badge-info">${h.hosts.length} hôtes</span>
          ${crit ? `<span class="badge badge-danger">${crit} crit</span>` : ''}
          ${high ? `<span class="badge badge-critical">${high} high</span>` : ''}
        </div></div>`;
    }).join('');
    list.querySelectorAll('[data-hist-id]').forEach(el => el.addEventListener('click', () => {
      const rec = hist.find(h => h.id === el.dataset.histId);
      if (rec) { l0p4Hosts = rec.hosts; $('l0p4-subnet').value = rec.subnet; l0p4RenderHosts(); l0p4RenderTopology(); l0p4Tab('hosts'); }
    }));
  }).catch(() => {});
}

// ── Topologie Canvas ────────────────────────────────────────────────────
function l0p4RenderTopology() {
  const empty = $('l0p4-topo-empty');
  const canvas = $('l0p4-canvas');
  if (!canvas) return;
  if (!l0p4Hosts.length) { if (empty) empty.style.display = 'flex'; return; }
  if (empty) empty.style.display = 'none';
  const gw = l0p4Hosts[0]?.gateway || null;
  l0p4Topo = buildTopo(l0p4Hosts, gw);
  const sub = $('l0p4-topo-subnet');
  if (sub) sub.textContent = $('l0p4-subnet').value || '—';
  l0p4StartCanvas();
}

function buildTopo(hosts, gw) {
  const nodes = hosts.map(h => ({ ...h }));
  const edges = [];
  const tier1 = nodes.filter(h => ['router', 'ap', 'switch', 'network_device'].includes(h.role) && h.ip !== gw);
  const tier2 = nodes.filter(h => h.ip !== gw && !tier1.includes(h));
  let gwNode = nodes.find(h => h.ip === gw);
  if (!gwNode && gw) { gwNode = { ip: gw, mac: null, vendor: '', hostname: 'gateway', role: 'gateway', risk_severity: 'info', open_ports: [] }; nodes.unshift(gwNode); }
  if (gwNode) {
    for (const t of tier1) edges.push({ source: gw, target: t.ip });
    if (!tier1.length) { for (const t of tier2) edges.push({ source: gw, target: t.ip }); }
    else tier2.forEach((t, i) => edges.push({ source: tier1[i % tier1.length].ip, target: t.ip }));
  }
  return { gateway: gw, nodes, edges };
}

function l0p4StartCanvas() {
  const canvas = $('l0p4-canvas');
  if (!canvas || !l0p4Topo) return;
  if (l0p4Canvas) { l0p4Canvas.refresh(); return; }
  l0p4Canvas = new L0p4TopoCanvas(canvas, l0p4Topo);
  l0p4Canvas.start();
  l0p4Canvas.onSelect = (ip) => l0p4SelectHost(ip);
}

class L0p4TopoCanvas {
  constructor(canvas, topo) {
    this.c = canvas;
    this.ctx = canvas.getContext('2d');
    this.topo = topo;
    this.nodes = [];
    this.edges = topo.edges;
    this.layout = l0p4Layout;
    this.running = false;
    this.scale = 1; this.offX = 0; this.offY = 0;
    this.dragging = false; this.dragNode = null; this.dragStartX = 0; this.dragStartY = 0;
    this.hover = null;
    this.onSelect = null;
    this._initNodes();
    this._bindEvents();
    window.addEventListener('resize', () => this._resize());
  }
  _initNodes() {
    const W = this.c.parentElement.clientWidth || 800;
    const H = this.c.parentElement.clientHeight || 430;
    const gw = this.topo.gateway;
    this.nodes = this.topo.nodes.map((h, i) => {
      let x, y;
      if (h.ip === gw) { x = W / 2; y = 60; }
      else if (['router', 'ap', 'switch', 'network_device'].includes(h.role)) { x = W / 2 + (i - this.topo.nodes.length / 2) * 130; y = 170; }
      else { x = W / 2 + (i - this.topo.nodes.length / 2) * 110; y = H - 90; }
      x += (Math.random() - 0.5) * 60; y += (Math.random() - 0.5) * 40;
      return { ...h, x, y, vx: 0, vy: 0, r: 16 };
    });
  }
  _resize() {
    const rect = this.c.parentElement.getBoundingClientRect();
    this.c.width = rect.width; this.c.height = rect.height;
  }
  _bindEvents() {
    const c = this.c;
    c.addEventListener('mousedown', (e) => {
      const p = this._toWorld(e);
      const n = this._nodeAt(p);
      if (n) { this.dragNode = n; this.dragging = true; }
      else { this.dragging = true; this.dragStartX = e.clientX; this.dragStartY = e.clientY; }
    });
    c.addEventListener('mousemove', (e) => {
      const p = this._toWorld(e);
      this.hover = this._nodeAt(p);
      if (!this.dragging) return;
      if (this.dragNode) { this.dragNode.x = p.x; this.dragNode.y = p.y; this.dragNode.vx = 0; this.dragNode.vy = 0; }
      else { this.offX += e.clientX - this.dragStartX; this.offY += e.clientY - this.dragStartY; this.dragStartX = e.clientX; this.dragStartY = e.clientY; }
    });
    c.addEventListener('mouseup', (e) => {
      const wasDrag = this.dragNode;
      this.dragging = false; this.dragNode = null;
      if (!wasDrag && this.hover && this.onSelect) this.onSelect(this.hover.ip);
    });
    c.addEventListener('wheel', (e) => {
      e.preventDefault();
      const delta = e.deltaY > 0 ? 0.88 : 1.12;
      this.scale = Math.max(0.15, Math.min(4, this.scale * delta));
    }, { passive: false });
  }
  _toWorld(e) {
    const rect = this.c.getBoundingClientRect();
    return { x: (e.clientX - rect.left - this.offX) / this.scale, y: (e.clientY - rect.top - this.offY) / this.scale };
  }
  _nodeAt(p) {
    for (let i = this.nodes.length - 1; i >= 0; i--) {
      const n = this.nodes[i];
      const dx = p.x - n.x, dy = p.y - n.y;
      if (dx * dx + dy * dy < (n.r + 8) * (n.r + 8)) return n;
    }
    return null;
  }
  setLayout(l) { this.layout = l; this._initNodes(); }
  refresh() { this._initNodes(); }
  start() {
    if (this.running) return;
    this.running = true;
    this._resize();
    const tick = () => {
      if (!this.running) return;
      this._tick();
      requestAnimationFrame(tick);
    };
    tick();
  }
  stop() { this.running = false; }
  _tick() {
    const ctx = this.ctx;
    ctx.clearRect(0, 0, this.c.width, this.c.height);
    ctx.save();
    ctx.translate(this.offX, this.offY);
    ctx.scale(this.scale, this.scale);

    if (this.layout === 'force') {
      const rep = 7000, attr = 0.004, damp = 0.82;
      for (let i = 0; i < this.nodes.length; i++) {
        for (let j = i + 1; j < this.nodes.length; j++) {
          const a = this.nodes[i], b = this.nodes[j];
          const dx = a.x - b.x, dy = a.y - b.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const f = rep / (dist * dist);
          a.vx += (dx / dist) * f; a.vy += (dy / dist) * f;
          b.vx -= (dx / dist) * f; b.vy -= (dy / dist) * f;
        }
      }
      this.edges.forEach(ed => {
        const s = this.nodes.find(n => n.ip === ed.source);
        const t = this.nodes.find(n => n.ip === ed.target);
        if (!s || !t) return;
        const dx = t.x - s.x, dy = t.y - s.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = attr * dist;
        s.vx += (dx / dist) * f; s.vy += (dy / dist) * f;
        t.vx -= (dx / dist) * f; t.vy -= (dy / dist) * f;
      });
      this.nodes.forEach(n => {
        n.vx *= damp; n.vy *= damp;
        n.x += n.vx; n.y += n.vy;
      });
    }

    ctx.strokeStyle = 'rgba(148,163,184,0.35)';
    ctx.lineWidth = 1.2;
    this.edges.forEach(ed => {
      const s = this.nodes.find(n => n.ip === ed.source);
      const t = this.nodes.find(n => n.ip === ed.target);
      if (!s || !t) return;
      ctx.beginPath();
      ctx.moveTo(s.x, s.y);
      ctx.lineTo(t.x, t.y);
      ctx.stroke();
    });

    this.nodes.forEach(n => {
      const color = ROLE_COLORS[n.role] || '#94a3b8';
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = color + '22';
      ctx.fill();
      ctx.strokeStyle = this.hover === n ? '#ffffff' : color;
      ctx.lineWidth = this.hover === n ? 2.5 : 1.5;
      ctx.stroke();
      if (n.risk_severity === 'critical' || n.risk_severity === 'high') {
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 4, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(255,107,129,0.5)';
        ctx.lineWidth = 1; ctx.stroke();
      }
      ctx.fillStyle = '#e2e8f0';
      ctx.font = '10px JetBrains Mono, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(n.ip, n.x, n.y + n.r + 14);
      const vendor = (n.vendor || '').split(',')[0].slice(0, 16);
      if (vendor) { ctx.fillStyle = 'rgba(148,163,184,0.8)'; ctx.font = '8.5px Inter, sans-serif'; ctx.fillText(vendor, n.x, n.y + n.r + 26); }
      if ((n.open_ports || []).length) {
        ctx.fillStyle = '#00f0ff';
        ctx.font = '8px JetBrains Mono, monospace';
        ctx.fillText((n.open_ports || []).slice(0, 5).join(','), n.x, n.y - n.r - 6);
      }
    });
    ctx.restore();

    ctx.fillStyle = 'rgba(148,163,184,0.7)';
    ctx.font = '9px Inter, sans-serif';
    ctx.textAlign = 'left';
    let lx = 10, ly = 18;
    Object.entries(ROLE_ICONS).slice(0, 6).forEach(([role, icon]) => {
      ctx.fillText(icon + ' ' + role, lx, ly);
      lx += 90;
    });
    ctx.fillText('🔴 bord = risque high/crit', this.c.width - 150, 18);
  }
}

function l0p4Tab(tab) {
  document.querySelectorAll('.l0p4-tab-pane').forEach(p => p.style.display = 'none');
  document.querySelectorAll('[data-action="l0p4-tab"]').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  const pane = $('l0p4-tab-' + tab);
  if (pane) pane.style.display = '';
  if (tab === 'topology' && l0p4Canvas) l0p4Canvas.refresh();
  if (tab === 'detail' && l0p4SelectedIp) {
    const h = l0p4Hosts.find(x => x.ip === l0p4SelectedIp);
    if (h) l0p4RenderDetail(h);
  }
}

function l0p4ExportCsv() {
  if (!l0p4Hosts.length) return;
  const rows = [['ip', 'mac', 'vendor', 'hostname', 'role', 'os_hint', 'ttl', 'risk_score', 'risk_severity', 'open_ports']];
  l0p4Hosts.forEach(h => rows.push([h.ip, h.mac || '', (h.vendor || '').replace(/,/g, ' '), h.hostname || '', h.role || '', h.os_hint || '', h.ttl ?? '', h.risk_score || 0, h.risk_severity || 'info', (h.open_ports || []).join(' ')]));
  const csv = rows.map(r => r.map(c => '"' + String(c).replace(/"/g, '""') + '"').join(',')).join('\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = 'l0p4map_hosts_' + Date.now() + '.csv';
  a.click();
}

// ── WS events ───────────────────────────────────────────────────────────
window._l0p4WsHandler = function(msg) {
  if (msg.type === 'l0p4-progress') {
    const pill = $('l0p4-pill');
    if (pill) { pill.className = 'status-pill status-run'; pill.innerHTML = '<span>&#9679;</span> ' + esc(String(msg.message || msg.phase || '').slice(0, 50)).toUpperCase(); }
  }
  if (msg.type === 'l0p4-done') {
    l0p4SetScanning(false);
    l0p4LoadState();
    if (typeof toast === 'function') toast('Scan terminé : ' + msg.count + ' hôtes', 'success');
  }
};

// ── Wiring ──────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  $('btn-l0p4-scan')?.addEventListener('click', l0p4LaunchScan);
  $('btn-l0p4-stop')?.addEventListener('click', async () => {
    try {
      await fetch('/api/l0p4/stop', { method: 'POST' });
      l0p4SetScanning(false, 'IDLE');
      l0p4LoadState();
      if (typeof toast === 'function') toast('Scan arrêté', 'info');
    } catch (e) {}
  });
  $('l0p4-iface')?.addEventListener('change', () => {
    const iface = $('l0p4-iface').value;
    fetch('/api/l0p4/interfaces').then(r => r.json()).then(d => {
      const f = d.interfaces.find(i => i.name === iface);
      if (f) $('l0p4-subnet').value = f.subnet;
    });
  });
  $('l0p4-filter')?.addEventListener('input', l0p4RenderHosts);
  $('l0p4-role-filter')?.addEventListener('change', l0p4RenderHosts);
  $('btn-l0p4-as')?.addEventListener('click', () => {
    if (l0p4SelectedIp) l0p4RunAttackSurface(l0p4SelectedIp);
    else if (typeof toast === 'function') toast('Sélectionnez un hôte d\'abord', 'warning');
  });
  document.querySelectorAll('[data-action="l0p4-tab"]').forEach(b => b.addEventListener('click', () => l0p4Tab(b.dataset.tab)));
  document.querySelectorAll('[data-action="l0p4-layout-hier"]').forEach(b => b.addEventListener('click', () => { l0p4Layout = 'hier'; if (l0p4Canvas) l0p4Canvas.setLayout('hier'); }));
  document.querySelectorAll('[data-action="l0p4-layout-force"]').forEach(b => b.addEventListener('click', () => { l0p4Layout = 'force'; if (l0p4Canvas) l0p4Canvas.setLayout('force'); }));
  document.querySelectorAll('[data-action="l0p4-topo-export"]').forEach(b => b.addEventListener('click', () => {
    const c = $('l0p4-canvas');
    if (!c) return;
    const a = document.createElement('a');
    a.href = c.toDataURL('image/png');
    a.download = 'l0p4map_topology_' + Date.now() + '.png';
    a.click();
  }));
  document.querySelectorAll('[data-action="l0p4-export-csv"]').forEach(b => b.addEventListener('click', l0p4ExportCsv));
  l0p4LoadInterfaces();
});

// Lifecycle — refresh au changement de vue
if (window.viewLifecycle) {
  window.viewLifecycle.l0p4 = {
    onEnter: function() { l0p4LoadInterfaces(); l0p4LoadState(); }
  };
}

})();

