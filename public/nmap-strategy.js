// ── NMAP Scanner Pro ──────────────────────────────────────────────────────
(function() {
'use strict';

const nmapHistory = [];
let nmapRunId = null;
let nmapTimer = null;

const NMAP_PROFILES = {
  quick:       'nmap -T4 -F --open TARGET',
  comprehensive:'nmap -sV -sC -O -p- --min-rate 5000 -T4 --open TARGET',
  stealth:     'nmap -sS -T2 -f --randomize-hosts --data-length 15 TARGET',
  aggressive:  'nmap -A -T5 -p- TARGET',
  udp:         'nmap -sU -T4 --top-ports 200 TARGET',
  vuln:        'nmap -sV --script=vuln TARGET',
  web:         'nmap -sV -p 80,443,8080,8443,3000,5000,8000,8888 --script=http-* TARGET',
  smb:         'nmap -p 445,139 --script smb-vuln-*,smb-enum-* TARGET',
  firewall_bypass:'nmap -f -D RND:10 -sS --source-port 53 TARGET',
  os_detect:   'nmap -O --osscan-guess -sV -T4 TARGET',
  network:     'nmap -sn --traceroute TARGET',
  full_tcp:    'nmap -sT -p- --min-rate 10000 TARGET',
};

function nmapUpdatePreview() {
  const tgt = document.getElementById('nmap-target');
  const prof = document.getElementById('nmap-profile');
  const preview = document.getElementById('nmap-cmd-preview');
  if (!tgt || !prof || !preview) return;
  const t = tgt.value.trim() || 'TARGET';
  const p = prof.value;
  let cmd = (NMAP_PROFILES[p] || NMAP_PROFILES.comprehensive).replace('TARGET', t);
  const ports = document.getElementById('nmap-ports')?.value?.trim();
  const scripts = document.getElementById('nmap-scripts')?.value?.trim();
  const flags = document.getElementById('nmap-flags')?.value?.trim();
  if (ports) cmd += ` -p ${ports}`;
  if (scripts) cmd += ` --script ${scripts}`;
  if (flags) cmd += ` ${flags}`;
  preview.textContent = cmd;
}

function nmapAppendOutput(text) {
  const out = document.getElementById('nmap-output');
  if (!out) return;
  const el = document.createElement('div');
  el.style.cssText = 'font-family:var(--mono,monospace);font-size:11px;line-height:1.5;color:#a0f0a0;white-space:pre-wrap';
  el.textContent = text;
  out.appendChild(el);
  out.scrollTop = out.scrollHeight;
  // Parse ports
  const portMatch = text.match(/(\d+)\/(tcp|udp)\s+open\s+(\S+)\s*(.*)/);
  if (portMatch) {
    const tb = document.getElementById('nmap-ports-body');
    if (tb) {
      const existing = tb.querySelector('.empty-state');
      if (existing) existing.parentElement.remove();
      const tr = document.createElement('tr');
      tr.innerHTML = `<td><span style="color:#00f0ff;font-family:var(--mono)">${portMatch[1]}/${portMatch[2]}</span></td><td><span class="badge badge-success">open</span></td><td>${portMatch[3]}</td><td style="font-size:10px;color:#94a3b8">${portMatch[4]||''}</td><td></td>`;
      tb.appendChild(tr);
    }
  }
}

async function nmapLaunch() {
  const target = document.getElementById('nmap-target')?.value?.trim();
  if (!target) { alert('Enter a target first'); return; }
  const scanType = document.getElementById('nmap-profile')?.value || 'comprehensive';
  const ports = document.getElementById('nmap-ports')?.value?.trim();
  const scripts = document.getElementById('nmap-scripts')?.value?.trim();
  const flags = document.getElementById('nmap-flags')?.value?.trim();
  const outputFormat = document.getElementById('nmap-output-format')?.value || 'txt';

  const out = document.getElementById('nmap-output');
  if (out) out.innerHTML = '';
  const pill = document.getElementById('nmap-run-pill');
  if (pill) { pill.className = 'status-pill status-running'; pill.innerHTML = '<span>&#9679;</span> RUNNING'; }
  document.getElementById('btn-nmap-stop-all').disabled = false;
  document.getElementById('btn-nmap-launch').disabled = true;

  const startTime = Date.now();
  nmapTimer = setInterval(() => {
    const el = document.getElementById('nmap-elapsed');
    if (el) el.textContent = `${Math.floor((Date.now()-startTime)/1000)}s elapsed`;
  }, 1000);

  try {
    const res = await fetch('/api/nmap/scan', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ target, scanType, ports, scripts, flags, outputFormat })
    });
    const data = await res.json();
    if (data.ok) {
      nmapRunId = data.id;
      nmapAppendOutput(`[NMAP] Started: ${data.args.join(' ')}\n`);
      nmapHistory.unshift({ id: data.id, target, scanType, time: Date.now() });
      nmapRenderHistory();
    } else {
      nmapAppendOutput(`[ERROR] ${data.error}`);
      nmapResetUI();
    }
  } catch(e) {
    nmapAppendOutput(`[ERROR] ${e.message}`);
    nmapResetUI();
  }
}

function nmapResetUI() {
  clearInterval(nmapTimer);
  const pill = document.getElementById('nmap-run-pill');
  if (pill) { pill.className = 'status-pill status-idle'; pill.innerHTML = '<span>&#9679;</span> IDLE'; }
  document.getElementById('btn-nmap-stop-all').disabled = true;
  document.getElementById('btn-nmap-launch').disabled = false;
}

function nmapRenderHistory() {
  const c = document.getElementById('nmap-history-list');
  if (!c || !nmapHistory.length) return;
  c.innerHTML = nmapHistory.map(h => `
    <div style="padding:10px 14px;border-bottom:1px solid var(--border,#1e293b);display:flex;justify-content:space-between;align-items:center">
      <div>
        <span style="font-family:monospace;color:#00f0ff">${h.target}</span>
        <span style="font-size:10px;color:#64748b;margin-left:8px">${h.scanType}</span>
      </div>
      <span style="font-size:10px;color:#64748b">${new Date(h.time).toLocaleTimeString()}</span>
    </div>`).join('');
}

async function nmapLoadProfiles() {
  const grid = document.getElementById('nmap-profiles-grid');
  if (!grid) return;
  try {
    const res = await fetch('/api/nmap/profiles');
    const data = await res.json();
    const risk = { low:'#10b981', medium:'#f59e0b', high:'#ef4444' };
    grid.innerHTML = (data.profiles||[]).map(p => `
      <div class="glass" style="padding:14px;cursor:pointer;border-top:2px solid ${risk[p.risk]||'#334155'}" onclick="document.getElementById('nmap-profile').value='${p.id}';nmapUpdatePreview()">
        <div style="font-size:12px;font-weight:700;margin-bottom:4px">${p.name}</div>
        <div style="font-size:10px;color:#94a3b8;margin-bottom:8px">${p.desc}</div>
        <div style="font-family:monospace;font-size:9px;color:#00f0ff;background:rgba(0,0,0,0.3);padding:6px;border-radius:4px;white-space:pre-wrap">${p.cmd}</div>
        <div style="display:flex;gap:8px;margin-top:8px">
          <span style="font-size:9px;color:#64748b">⏱ ${p.time}</span>
          <span style="font-size:9px;color:${risk[p.risk]};text-transform:uppercase">● ${p.risk}</span>
        </div>
      </div>`).join('');
  } catch(e) {}
}

async function nmapCheck() {
  try {
    const res = await fetch('/api/nmap/check');
    const d = await res.json();
    const badge = document.getElementById('nmap-version-badge');
    if (badge) {
      badge.textContent = d.installed ? (d.version||'Installed') : 'NOT INSTALLED';
      badge.className = d.installed ? 'badge badge-success' : 'badge badge-danger';
    }
  } catch(e) {}
}

window.nmapUpdatePreview = nmapUpdatePreview;

// ── Strategy Agent ────────────────────────────────────────────────────────
let currentStrategyId = null;

async function strategyGenerate() {
  const target = document.getElementById('strat-target')?.value?.trim();
  if (!target) { alert('Entrez une cible'); return; }
  const btn = document.getElementById('btn-strategy-generate');
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Génération...'; }
  const profile = {
    os: document.getElementById('strat-os')?.value,
    cms: document.getElementById('strat-cms')?.value || null,
    waf: document.getElementById('strat-waf')?.value || null,
    cloudProvider: document.getElementById('strat-cloud')?.value || null,
    ports: (document.getElementById('strat-ports')?.value||'').split(',').map(p=>parseInt(p.trim())).filter(Boolean),
    services: (document.getElementById('strat-services')?.value||'').split(',').map(s=>s.trim()).filter(Boolean),
  };
  try {
    const res = await fetch('/api/strategy/generate', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ target, profile })
    });
    const d = await res.json();
    if (d.ok) {
      currentStrategyId = d.strategy.id;
      strategyRenderDetail(d.strategy);
      strategyLoadList();
      if (window.showToast) window.showToast('Stratégie générée!', 'success');
    }
  } catch(e) { if (window.showToast) window.showToast('Erreur: '+e.message, 'error'); }
  finally { if(btn) { btn.disabled=false; btn.textContent='🧠 GÉNÉRER LA STRATÉGIE'; } }
}

async function strategyLoadList() {
  try {
    const res = await fetch('/api/strategy/list');
    const d = await res.json();
    const c = document.getElementById('strategy-list');
    if (!c) return;
    const priorityColor = { 'P1-CRITICAL':'#ef4444', 'P2-HIGH':'#f97316', 'P3-MEDIUM':'#eab308', 'P4-LOW':'#22c55e' };
    c.innerHTML = (d.strategies||[]).map(s => `
      <div onclick="strategySelectById('${s.id}')" style="padding:10px 14px;border-bottom:1px solid #1e293b;cursor:pointer;hover:background:rgba(255,255,255,0.03)">
        <div style="font-family:monospace;font-size:11px;color:#00f0ff">${s.target}</div>
        <div style="display:flex;gap:8px;margin-top:4px">
          <span style="font-size:9px;color:${priorityColor[s.priority]||'#64748b'}">${s.priority}</span>
          <span style="font-size:9px;color:#64748b">${s.difficulty}</span>
          <span style="font-size:9px;color:#64748b">${new Date(s.timestamp).toLocaleString()}</span>
        </div>
      </div>`).join('') || '<div class="empty-state">Aucune stratégie</div>';
  } catch(e) {}
}

window.strategySelectById = async function(id) {
  try {
    const res = await fetch('/api/strategy/'+id);
    const d = await res.json();
    if (d.ok) strategyRenderDetail(d.strategy);
  } catch(e) {}
};

function strategyRenderDetail(s) {
  document.getElementById('strategy-empty-state').style.display = 'none';
  document.getElementById('strategy-detail').style.display = 'block';
  currentStrategyId = s.id;

  // Phases
  const pc = document.getElementById('strategy-phases-content');
  if (pc) {
    pc.innerHTML = (s.phases||[]).map(ph => `
      <div class="glass" style="margin-bottom:12px;border-left:3px solid ${ph.priority==='critical'?'#ef4444':ph.priority==='high'?'#f97316':'#64748b'}">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">
          <span style="font-size:20px">${ph.icon}</span>
          <div>
            <div style="font-size:13px;font-weight:700">Phase ${ph.phase}: ${ph.name}</div>
            <div style="font-size:10px;color:#64748b">${ph.priority.toUpperCase()} PRIORITY</div>
          </div>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px">
          ${(ph.steps||[]).map(st=>`
            <div style="background:rgba(0,0,0,0.3);border-radius:6px;padding:8px 10px">
              <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">
                <span style="font-size:9px;text-transform:uppercase;color:#00f0ff;font-weight:700">${st.tool}</span>
                <span style="font-size:10px;color:#94a3b8">${st.desc}</span>
              </div>
              <pre style="font-family:monospace;font-size:9px;color:#a0f0a0;white-space:pre-wrap;margin:0;overflow-x:auto">${st.cmd}</pre>
            </div>`).join('')}
        </div>
      </div>`).join('');
  }

  // Scripts
  const sc = document.getElementById('strategy-scripts-content');
  if (sc && s.scripts) {
    sc.innerHTML = Object.entries(s.scripts).map(([k,v])=>`
      <div style="margin-bottom:12px;padding:12px;background:rgba(0,0,0,0.2);border-radius:8px;border:1px solid #1e293b">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <div>
            <span style="font-size:12px;font-weight:700">${v.name}</span>
            <span style="font-size:10px;color:#64748b;margin-left:8px">${v.description}</span>
          </div>
          <a href="/api/strategy/${s.id}/script/${k}" download="${v.name}" class="btn btn-sm btn-ghost">⬇ Download</a>
        </div>
        <pre style="font-family:monospace;font-size:9px;color:#a0f0a0;background:rgba(0,0,0,0.4);padding:10px;border-radius:6px;max-height:200px;overflow:auto;white-space:pre">${v.content.substring(0,600)}...</pre>
      </div>`).join('');
  }

  // Tools
  const tc = document.getElementById('strategy-tools-content');
  if (tc && s.tools) {
    const cats = {};
    s.tools.forEach(t => { if(!cats[t.category]) cats[t.category]=[]; cats[t.category].push(t); });
    tc.innerHTML = Object.entries(cats).map(([cat,tools])=>`
      <div style="margin-bottom:12px">
        <div style="font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:6px">${cat}</div>
        <div style="display:flex;flex-wrap:wrap;gap:6px">
          ${tools.map(t=>`<span class="badge badge-info" title="${t.desc}">${t.name}</span>`).join('')}
        </div>
      </div>`).join('');
  }

  // Chain
  const cc = document.getElementById('strategy-chain-content');
  if (cc && s.chainOfAttack) {
    cc.innerHTML = s.chainOfAttack.map(c=>`
      <div style="display:flex;align-items:center;gap:12px;padding:10px 14px;border-bottom:1px solid #1e293b">
        <span style="font-size:20px;min-width:30px;text-align:center">${c.icon||'⚡'}</span>
        <div style="flex:1">
          <div style="font-size:11px;font-weight:600">${c.phase||c.action}</div>
          <div style="font-size:10px;color:#64748b">${c.conditions||''}</div>
        </div>
        ${c.automated?'<span class="badge badge-success">Auto</span>':''}
      </div>`).join('');
  }

  // OPSEC
  const oc = document.getElementById('strategy-opsec-content');
  if (oc && s.opsec) {
    oc.innerHTML = `
      <div style="margin-bottom:12px">
        <div style="font-size:10px;font-weight:700;color:#f59e0b;text-transform:uppercase;margin-bottom:6px">🔒 Proxy Chain</div>
        <div style="display:flex;gap:6px">${(s.opsec.proxyChain||[]).map(p=>`<span class="badge badge-info">${p}</span>`).join('')}</div>
      </div>
      <div style="margin-bottom:12px">
        <div style="font-size:10px;font-weight:700;color:#f59e0b;text-transform:uppercase;margin-bottom:6px">🛡️ Techniques OPSEC</div>
        ${(s.opsec.techniques||[]).map(t=>`<div style="padding:4px 0;font-size:11px;color:#94a3b8;border-bottom:1px solid #0f172a">• ${t}</div>`).join('')}
      </div>
      <div>
        <div style="font-size:10px;font-weight:700;color:#ef4444;text-transform:uppercase;margin-bottom:6px">🔥 Anti-Forensics</div>
        ${(s.opsec.antiForensics||[]).map(c=>`<pre style="font-family:monospace;font-size:9px;color:#a0f0a0;background:rgba(0,0,0,0.3);padding:6px;border-radius:4px;margin-bottom:4px">${c}</pre>`).join('')}
      </div>`;
  }
}

// Tab switching for NMAP
document.addEventListener('click', e => {
  const nmapTab = e.target.closest('[data-action="nmap-tab"]');
  if (nmapTab) {
    const tab = nmapTab.dataset.tab;
    document.querySelectorAll('.nmap-tab-pane').forEach(p => p.style.display = 'none');
    document.querySelectorAll('[data-action="nmap-tab"]').forEach(b => b.classList.remove('active'));
    const pane = document.getElementById('nmap-tab-'+tab);
    if (pane) pane.style.display = '';
    nmapTab.classList.add('active');
    if (tab === 'profiles') nmapLoadProfiles();
    return;
  }

  const stratTab = e.target.closest('[data-action="strat-tab"]');
  if (stratTab) {
    const tab = stratTab.dataset.tab;
    document.querySelectorAll('.strat-tab-pane').forEach(p => p.style.display = 'none');
    document.querySelectorAll('[data-action="strat-tab"]').forEach(b => b.classList.remove('active'));
    const pane = document.getElementById('strat-tab-'+tab);
    if (pane) pane.style.display = '';
    stratTab.classList.add('active');
    return;
  }
});

// Button wiring
document.addEventListener('DOMContentLoaded', () => {
  // NMAP
  document.getElementById('btn-nmap-launch')?.addEventListener('click', nmapLaunch);
  document.getElementById('btn-nmap-check')?.addEventListener('click', nmapCheck);
  document.getElementById('btn-nmap-auto')?.addEventListener('click', nmapAutoScan);
  document.getElementById('btn-nmap-stop-all')?.addEventListener('click', async () => {
    if (nmapRunId) { await fetch(`/api/nmap/stop/${nmapRunId}`, {method:'POST'}); nmapRunId=null; }
    nmapResetUI();
  });
  document.getElementById('nmap-profile')?.addEventListener('change', nmapUpdatePreview);
  document.getElementById('nmap-target')?.addEventListener('input', nmapUpdatePreview);
  document.getElementById('nmap-ports')?.addEventListener('input', nmapUpdatePreview);

  // Strategy
  document.getElementById('btn-strategy-generate')?.addEventListener('click', strategyGenerate);
  document.getElementById('btn-strategy-refresh')?.addEventListener('click', strategyLoadList);

  // AWS
  document.getElementById('btn-aws-validate')?.addEventListener('click', async () => {
    const ak = document.getElementById('aws-access-key')?.value?.trim();
    const sk = document.getElementById('aws-secret-key')?.value?.trim();
    if (!ak||!sk) return;
    const res = await fetch('/api/aws/validate-keys', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({accessKey:ak,secretKey:sk})});
    const d = await res.json();
    document.getElementById('aws-key-result').textContent = JSON.stringify(d, null, 2);
  });

  document.getElementById('btn-aws-prowler')?.addEventListener('click', async () => {
    const res = await fetch('/api/aws/prowler');
    const d = await res.json();
    document.getElementById('aws-key-result').textContent = JSON.stringify(d, null, 2);
  });

  // Breach
  document.getElementById('btn-breach-check')?.addEventListener('click', async () => {
    const email = document.getElementById('breach-email')?.value?.trim();
    if (!email) return;
    const el = document.getElementById('breach-result');
    el.textContent = 'Checking HIBP...';
    try {
      const res = await fetch(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}`,
        {headers:{'hibp-api-key': '', 'User-Agent':'OMNI-Agent'}});
      if (res.status === 404) { el.textContent = '✅ No breaches found for this email'; return; }
      if (res.status === 401) { el.textContent = '❌ HIBP API key required — set HIBP_API_KEY in .env'; return; }
      const d = await res.json();
      el.textContent = `⚠️ Found in ${d.length} breach(es):\n\n` + d.map(b=>`• ${b.Name} (${b.BreachDate}) — ${b.DataClasses?.join(', ')}`).join('\n');
      document.getElementById('breach-count').textContent = d.length;
    } catch(e) { el.textContent = 'Error: '+e.message; }
  });

  document.getElementById('btn-secrets-trufflehog')?.addEventListener('click', async () => {
    const target = document.getElementById('breach-target')?.value?.trim();
    if (!target) return;
    const res = await fetch('/api/tool/stream/launch', {
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({tool:'trufflehog',args:[target,'--json']})
    });
    const d = await res.json();
    document.getElementById('secrets-result').textContent = d.ok ? `TruffleHog launched (id: ${d.id}) — output in terminal` : d.error;
  });

  // Init
  nmapUpdatePreview();
  nmapCheck();
  strategyLoadList();
});

// WebSocket events for NMAP
const origWsOnMsg = window._omniWsHandlers || [];
if (!window._nmapWsRegistered) {
  window._nmapWsRegistered = true;
  const origSetup = window.setupWsHandlers;
  window._nmapWsHandler = function(msg) {
    if (msg.type === 'terminal-output' && msg.toolRunId === nmapRunId) {
      nmapAppendOutput(msg.data);
    }
    if (msg.type === 'tool-complete' && msg.toolRunId === nmapRunId) {
      nmapAppendOutput(`\n[NMAP] Completed (exit code: ${msg.code})\n`);
      nmapRunId = null;
      nmapResetUI();
    }
    if (msg.type === 'tool-error' && msg.toolRunId === nmapRunId) {
      nmapAppendOutput(`\n[NMAP ERROR] ${msg.error}\n`);
      nmapResetUI();
    }
  };
}


// ── SCAN AUTO : stratégie IA → profil nmap → lancement automatique ─────────
async function nmapAutoScan() {
  const target = document.getElementById('nmap-target')?.value?.trim();
  if (!target) { alert('Entrez une cible d\'abord'); return; }
  const btn = document.getElementById('btn-nmap-auto');
  if (btn) { btn.disabled = true; btn.textContent = '⏳ IA + SCAN…'; }
  try {
    const res = await fetch('/api/strategy/generate', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, profile: { os: 'unknown' } })
    });
    const d = await res.json();
    if (!d.ok || !d.strategy) throw new Error((d && d.error) || 'échec stratégie');
    const s = d.strategy;
    // Commande nmap recommandée (première trouvée dans les phases)
    let nmapCmd = null;
    (s.phases || []).forEach(ph => (ph.steps || []).forEach(st => {
      if (!nmapCmd && st.tool === 'nmap' && st.cmd) nmapCmd = st.cmd;
    }));
    // Dérivation du profil nmap
    let profileId = 'comprehensive';
    if (nmapCmd) {
      if (nmapCmd.includes('-sU') || nmapCmd.includes('--top-ports')) profileId = 'udp';
      else if (nmapCmd.includes('-sS') && nmapCmd.includes('-T2')) profileId = 'stealth';
      else if (nmapCmd.includes('-A ')) profileId = 'aggressive';
      else if (nmapCmd.includes('-sV -sC -O')) profileId = 'comprehensive';
      else if (nmapCmd.includes('-sn ')) profileId = 'network';
      else if (nmapCmd.includes('--script=vuln') || nmapCmd.includes('--script vuln')) profileId = 'vuln';
    }
    const prof = document.getElementById('nmap-profile');
    if (prof) prof.value = profileId;
    // Ports détectés dans la stratégie
    const ports = (s.profile && s.profile.ports && s.profile.ports.length) ? s.profile.ports.join(',') : '';
    const pEl = document.getElementById('nmap-ports');
    if (pEl && ports) pEl.value = ports;
    if (window.nmapUpdatePreview) nmapUpdatePreview();
    const toastFn = window.showToast || window.toast || function(){};
    toastFn('Stratégie ' + s.priority + ' générée — scan ' + profileId + ' lancé', 'success');
    nmapLaunch();
  } catch (e) {
    const toastFn = window.showToast || window.toast || function(){};
    toastFn('Scan auto: ' + e.message, 'error');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '⚡ SCAN AUTO'; }
  }
}
window.nmapAutoScan = nmapAutoScan;

})();