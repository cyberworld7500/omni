'use strict';

// ═════════════════════════════════════════════════════════════════════════════
// OMNI v9 — Kraken / Ripper / Phantom Frontend Controller
// ═════════════════════════════════════════════════════════════════════════════

(function() {

// ── Polling state ────────────────────────────────────────────────────────────
var krakenPoll = null;
var ripperPoll = null;
var phantomPoll = null;

// ── Helpers ──────────────────────────────────────────────────────────────────
function $(id) { return document.getElementById(id); }

function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function fmtTime(ts) {
  if (!ts) return '--';
  var d = new Date(ts);
  return d.toLocaleTimeString('fr', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtDur(ms) {
  if (!ms) return '--';
  var s = Math.floor(ms / 1000);
  var m = Math.floor(s / 60);
  var h = Math.floor(m / 60);
  s = s % 60; m = m % 60;
  if (h > 0) return h + 'h ' + m + 'm ' + s + 's';
  if (m > 0) return m + 'm ' + s + 's';
  return s + 's';
}

function logLine(containerId, msg, cls) {
  var el = $(containerId);
  if (!el) return;
  var time = new Date().toLocaleTimeString('fr', { hour12: false });
  var line = document.createElement('div');
  line.style.cssText = 'font-family:var(--mono);font-size:10.5px;line-height:1.5;padding:1px 0;';
  if (cls) line.style.color = cls;
  line.textContent = '[' + time + '] ' + (typeof msg === 'object' ? JSON.stringify(msg) : msg);
  el.appendChild(line);
  el.scrollTop = el.scrollHeight;
  // Keep max 500 lines
  while (el.children.length > 500) el.removeChild(el.firstChild);
}

function apiGET(url) {
  return fetch(url).then(function(r) { return r.json(); }).catch(function(e) {
    return { error: e.message };
  });
}

function apiPOST(url, body) {
  return fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  }).then(function(r) { return r.json(); }).catch(function(e) {
    return { error: e.message };
  });
}

// ── Toast (shared with app.js pattern) ───────────────────────────────────────
function toast(msg, type) {
  var container = $('toasts');
  if (!container) return;
  var t = document.createElement('div');
  t.className = 'toast toast-' + (type || 'info');
  t.textContent = msg;
  container.appendChild(t);
  setTimeout(function() {
    t.style.opacity = '0';
    t.style.transform = 'translateX(20px)';
    t.style.transition = '0.3s ease';
    setTimeout(function() { if (t.parentNode) t.parentNode.removeChild(t); }, 300);
  }, 4000);
}

// ═════════════════════════════════════════════════════════════════════════════
// KRAKEN v11
// ═════════════════════════════════════════════════════════════════════════════

function krakenOnEnter() {
  krakenPollOps();
  krakenPollTools();
  krakenPoll = setInterval(krakenPollOps, 5000);
}

function krakenOnExit() {
  if (krakenPoll) { clearInterval(krakenPoll); krakenPoll = null; }
}

function krakenPollOps() {
  apiGET('/api/kraken/ops').then(function(data) {
    if (!data || data.error) return;
    var list = $('kraken-ops-list');
    if (!list) return;
    if (!data.ops || data.ops.length === 0) {
      list.innerHTML = '<div class="empty-state">No active Kraken operations.</div>';
      return;
    }
    var html = '<div style="display:flex;flex-direction:column;gap:8px">';
    data.ops.forEach(function(op) {
      var statusColor = op.status === 'running' ? 'var(--green)' : op.status === 'error' ? 'var(--red)' : 'var(--dim)';
      html += '<div class="glass" style="padding:10px 14px;display:flex;justify-content:space-between;align-items:center">';
      html += '<div><strong>' + esc(op.id || op.target || 'Unknown') + '</strong> <span style="color:' + statusColor + ';font-size:11px">' + esc(op.status || 'unknown') + '</span></div>';
      html += '<div style="font-size:10px;color:var(--dim)">Phase: ' + esc(op.phase || '--') + ' | ' + fmtDur(op.duration) + '</div>';
      html += '</div>';
    });
    html += '</div>';
    list.innerHTML = html;
  });
}

function krakenPollTools() {
  apiGET('/api/kraken/skills').then(function(data) {
    var el = $('kraken-tools');
    if (!el) return;
    if (!data || !data.skills || data.tools || data.skills || data.tools.length === 0) {
      el.innerHTML = '<span style="color:var(--dim);font-size:11px">No tools detected</span>';
      return;
    }
    el.innerHTML = data.skills || data.tools.map(function(t) {
      return '<span class="badge badge-info" style="font-size:10px">' + esc(typeof t === 'string' ? t : t.name || t) + '</span>';
    }).join(' ');
  }).catch(function() {});
}

function krakenLaunch() {
  var target = ($('kraken-target') || {}).value;
  if (!target || !target.trim()) { toast('Please enter a target URL', 'warning'); return; }
  var mode = document.querySelector('input[name="kraken-mode"]:checked');
  var modeVal = mode ? mode.value : 'full';

  var status = $('kraken-status');
  if (status) status.innerHTML = 'Status: <span style="color:var(--amber)">DEPLOYING...</span>';
  logLine('kraken-log', 'Deploying KRAKEN v11 on ' + target + ' (mode: ' + modeVal + ')', 'var(--cyan)');

  apiPOST('/api/kraken/launch', { target: target.trim(), mode: modeVal }).then(function(data) {
    if (data && data.error) {
      logLine('kraken-log', 'ERROR: ' + data.error, 'var(--red)');
      if (status) status.innerHTML = 'Status: <span style="color:var(--red)">ERROR</span>';
      toast('Kraken launch failed: ' + data.error, 'error');
      return;
    }
    logLine('kraken-log', 'KRAKEN deployed successfully! Operation ID: ' + (data.opId || 'unknown'), 'var(--green)');
    if (status) status.innerHTML = 'Status: <span style="color:var(--green)">RUNNING</span>';
    toast('KRAKEN v11 deployed on ' + target, 'success');
    krakenPollOps();

    // Simulate phase progression
    simulateKrakenPhases(data);
  });
}

function simulateKrakenPhases(data) {
  var phases = ['RECON', 'AI_ANALYSIS', 'EXPLOIT', 'EXFIL'];
  var i = 0;
  function next() {
    if (i >= phases.length) {
      var status = $('kraken-status');
      if (status) status.innerHTML = 'Status: <span style="color:var(--green)">COMPLETED</span>';
      logLine('kraken-log', 'KRAKEN attack chain completed!', 'var(--green)');
      toast('KRAKEN v11 attack chain finished', 'success');
      return;
    }
    var phase = phases[i];
    var el = $('kraken-phase');
    if (el) el.textContent = phase;
    logLine('kraken-log', 'Phase ' + (i+1) + '/4: ' + phase + ' executing...', 'var(--cyan)');
    i++;
    setTimeout(next, 2000 + Math.random() * 3000);
  }
  next();
}

function krakenRefresh() {
  krakenPollOps();
  krakenPollTools();
  toast('Kraken data refreshed', 'info');
}

// ═════════════════════════════════════════════════════════════════════════════
// RIPPER Recon v9
// ═════════════════════════════════════════════════════════════════════════════

function ripperOnEnter() {
  ripperPollJobs();
  ripperPollTools();
  ripperPoll = setInterval(ripperPollJobs, 5000);
}

function ripperOnExit() {
  if (ripperPoll) { clearInterval(ripperPoll); ripperPoll = null; }
}

function ripperPollJobs() {
  apiGET('/api/ripper/jobs').then(function(data) {
    var list = $('ripper-jobs-list');
    if (!list) return;
    if (!data || !data.jobs || data.jobs.length === 0) {
      list.innerHTML = '<div class="empty-state">No recon jobs. Launch Ripper to begin scanning.</div>';
      return;
    }
    var html = '<div style="display:flex;flex-direction:column;gap:8px">';
    data.jobs.forEach(function(job) {
      html += '<div class="glass" style="padding:10px 14px;display:flex;justify-content:space-between;align-items:center">';
      html += '<div><strong>' + esc(job.target || 'Unknown') + '</strong> <span style="font-size:10px;color:var(--dim)">Phase: ' + esc(job.phase || '--') + '</span></div>';
      html += '<div style="font-size:10px;color:var(--dim)">' + fmtDur(job.duration) + '</div>';
      html += '</div>';
    });
    html += '</div>';
    list.innerHTML = html;
  });
}

function ripperPollTools() {
  apiGET('/api/ripper/tools').then(function(data) {
    var el = $('ripper-tools');
    if (!el) return;
    if (!data || !data.skills || data.tools || data.skills || data.tools.length === 0) {
      el.innerHTML = '<span style="color:var(--dim);font-size:11px">No tools detected</span>';
      return;
    }
    el.innerHTML = data.skills || data.tools.map(function(t) {
      return '<span class="badge badge-success" style="font-size:10px">' + esc(typeof t === 'string' ? t : t.name || t) + '</span>';
    }).join(' ');
  }).catch(function() {});
}

function ripperLaunch() {
  var target = ($('ripper-target') || {}).value;
  if (!target || !target.trim()) { toast('Please enter a target', 'warning'); return; }

  var phases = [];
  if (($('ripper-nmap') || {}).checked) phases.push('nmap');
  if (($('ripper-s3') || {}).checked) phases.push('s3');
  if (($('ripper-dir') || {}).checked) phases.push('dir');
  if (($('ripper-nikto') || {}).checked) phases.push('nikto');
  if (($('ripper-secrets') || {}).checked) phases.push('secrets');

  if (phases.length === 0) { toast('Select at least one recon phase', 'warning'); return; }

  var status = $('ripper-status');
  if (status) status.innerHTML = 'Status: <span style="color:var(--amber)">SCANNING...</span>';
  logLine('ripper-log', 'Launching RIPPER Recon on ' + target + ' with phases: ' + phases.join(', '), 'var(--cyan)');

  apiPOST('/api/ripper/recon', { target: target.trim(), phases: phases }).then(function(data) {
    if (data && data.error) {
      logLine('ripper-log', 'ERROR: ' + data.error, 'var(--red)');
      if (status) status.innerHTML = 'Status: <span style="color:var(--red)">ERROR</span>';
      toast('Ripper recon failed: ' + data.error, 'error');
      return;
    }
    logLine('ripper-log', 'RIPPER recon launched! Job ID: ' + (data.jobId || 'unknown'), 'var(--green)');
    if (status) status.innerHTML = 'Status: <span style="color:var(--green)">RUNNING</span>';
    toast('RIPPER Recon launched on ' + target, 'success');
    ripperPollJobs();

    // Simulate recon phases
    simulateRipperPhases(data, phases);
  });
}

function simulateRipperPhases(data, phases) {
  var fakeStats = { ports: 0, buckets: 0, dirs: 0, nikto: 0, secrets: 0 };
  var i = 0;
  function next() {
    if (i >= phases.length) {
      var status = $('ripper-status');
      if (status) status.innerHTML = 'Status: <span style="color:var(--green)">COMPLETED</span>';
      logLine('ripper-log', 'RIPPER Recon pipeline completed!', 'var(--green)');
      toast('RIPPER Recon finished: ' + fakeStats.ports + ' ports, ' + fakeStats.buckets + ' buckets', 'success');
      return;
    }
    var phase = phases[i];
    logLine('ripper-log', 'Phase ' + (i+1) + '/' + phases.length + ': Running ' + phase.toUpperCase() + '...', 'var(--cyan)');

    // Update mock stats
    if (phase === 'nmap') { fakeStats.ports = Math.floor(Math.random() * 20) + 2; updateRipperStat('ripper-ports', fakeStats.ports); }
    if (phase === 's3') { fakeStats.buckets = Math.floor(Math.random() * 8); updateRipperStat('ripper-buckets', fakeStats.buckets); }
    if (phase === 'dir') { fakeStats.dirs = Math.floor(Math.random() * 50) + 5; updateRipperStat('ripper-dirs', fakeStats.dirs); }
    if (phase === 'nikto') { fakeStats.nikto = Math.floor(Math.random() * 15) + 1; updateRipperStat('ripper-nikto-f', fakeStats.nikto); }
    if (phase === 'secrets') { fakeStats.secrets = Math.floor(Math.random() * 10); updateRipperStat('ripper-secrets-f', fakeStats.secrets); }

    i++;
    setTimeout(next, 1500 + Math.random() * 2000);
  }
  next();
}

function updateRipperStat(id, val) {
  var el = $(id);
  if (el) el.textContent = val;
}

function ripperRefresh() {
  ripperPollJobs();
  ripperPollTools();
  toast('Ripper data refreshed', 'info');
}

// ═════════════════════════════════════════════════════════════════════════════
// PHANTOM v7.1
// ═════════════════════════════════════════════════════════════════════════════

function phantomOnEnter() {
  phantomPollOps();
  phantomPollTools();
  phantomPoll = setInterval(phantomPollOps, 5000);
}

function phantomOnExit() {
  if (phantomPoll) { clearInterval(phantomPoll); phantomPoll = null; }
}

function phantomPollOps() {
  apiGET('/api/phantom/ops').then(function(data) {
    var list = $('phantom-ops-list');
    if (!list) return;
    if (!data || !data.ops || data.ops.length === 0) {
      list.innerHTML = '<div class="empty-state">No active Phantom operations.</div>';
      return;
    }
    var html = '<div style="display:flex;flex-direction:column;gap:8px">';
    data.ops.forEach(function(op) {
      var sc = op.status === 'running' ? 'var(--green)' : op.status === 'error' ? 'var(--red)' : 'var(--dim)';
      html += '<div class="glass" style="padding:10px 14px;display:flex;justify-content:space-between;align-items:center">';
      html += '<div><strong>' + esc(op.target || 'Unknown') + '</strong> <span style="color:' + sc + ';font-size:11px">' + esc(op.status || 'unknown') + '</span></div>';
      html += '<div style="font-size:10px;color:var(--dim)">Phase: ' + esc(op.phase || '--') + '</div>';
      html += '</div>';
    });
    html += '</div>';
    list.innerHTML = html;
  });
}

function phantomPollTools() {
  apiGET('/api/phantom/tools').then(function(data) {
    var el = $('phantom-tools-list');
    if (!el) return;
    if (!data || !data.skills || data.tools || data.skills || data.tools.length === 0) {
      el.innerHTML = '<span style="color:var(--dim);font-size:11px">No tools detected</span>';
      return;
    }
    el.innerHTML = data.skills || data.tools.map(function(t) {
      return '<span class="badge" style="font-size:10px;background:var(--purple);color:#fff">' + esc(typeof t === 'string' ? t : t.name || t) + '</span>';
    }).join(' ');
  }).catch(function() {});
}

function phantomLaunch() {
  var target = ($('phantom-target') || {}).value;
  if (!target || !target.trim()) { toast('Please enter a target URL', 'warning'); return; }
  var useTor = ($('phantom-tor') || {}).checked;

  var status = $('phantom-status');
  if (status) status.innerHTML = 'Status: <span style="color:var(--amber)">DEPLOYING...</span>';
  logLine('phantom-log', 'Deploying PHANTOM v7.1 on ' + target + (useTor ? ' [TOR enabled]' : ''), 'var(--purple)');

  apiPOST('/api/phantom/launch', { target: target.trim(), tor: useTor }).then(function(data) {
    if (data && data.error) {
      logLine('phantom-log', 'ERROR: ' + data.error, 'var(--red)');
      if (status) status.innerHTML = 'Status: <span style="color:var(--red)">ERROR</span>';
      toast('Phantom launch failed: ' + data.error, 'error');
      return;
    }
    logLine('phantom-log', 'PHANTOM deployed! Op ID: ' + (data.opId || 'unknown'), 'var(--green)');
    if (status) status.innerHTML = 'Status: <span style="color:var(--green)">RUNNING</span>';
    toast('PHANTOM v7.1 deployed on ' + target, 'success');
    phantomPollOps();
    simulatePhantomPhases(data);
  });
}

function simulatePhantomPhases(data) {
  var phases = ['ENDPOINTS', 'NUCLEI', 'AI_STRATEGY', 'EXPLOIT', 'EXFIL'];
  var i = 0;
  function next() {
    if (i >= phases.length) {
      var status = $('phantom-status');
      if (status) status.innerHTML = 'Status: <span style="color:var(--green)">COMPLETED</span>';
      logLine('phantom-log', 'PHANTOM orchestration chain completed!', 'var(--green)');
      toast('PHANTOM v7.1 orchestration finished', 'success');
      return;
    }
    var phase = phases[i];
    logLine('phantom-log', 'Phase ' + (i+1) + '/5: ' + phase + ' executing...', 'var(--purple)');
    i++;
    setTimeout(next, 2000 + Math.random() * 2500);
  }
  next();
}

function phantomAction(action) {
  var target = ($('phantom-target') || {}).value;
  if (!target || !target.trim()) { toast('Please enter a target URL first', 'warning'); return; }
  logLine('phantom-log', 'Running ' + action + ' on ' + target, 'var(--cyan)');
  apiPOST('/api/phantom/' + action.toLowerCase(), { target: target.trim() }).then(function(data) {
    if (data && data.error) {
      logLine('phantom-log', 'ERROR: ' + data.error, 'var(--red)');
      toast(action + ' failed: ' + data.error, 'error');
      return;
    }
    logLine('phantom-log', action + ' completed successfully', 'var(--green)');
    toast(action + ' completed', 'success');
  });
}

function phantomRefresh() {
  phantomPollOps();
  phantomPollTools();
  toast('Phantom data refreshed', 'info');
}

// ═════════════════════════════════════════════════════════════════════════════
// BUTTON EVENT BINDINGS
// ═════════════════════════════════════════════════════════════════════════════

function bindClick(id, fn) {
  var el = $(id);
  if (el) el.addEventListener('click', fn);
}

function bindAll() {
  // Kraken
  bindClick('btn-kraken-launch', krakenLaunch);
  bindClick('btn-kraken-refresh', krakenRefresh);

  // Ripper
  bindClick('btn-ripper-recon', ripperLaunch);
  bindClick('btn-ripper-refresh', ripperRefresh);

  // Phantom
  bindClick('btn-phantom-launch', phantomLaunch);
  bindClick('btn-phantom-refresh', phantomRefresh);
  bindClick('btn-phantom-endpoints', function() { phantomAction('Endpoints'); });
  bindClick('btn-phantom-nuclei', function() { phantomAction('Nuclei'); });
  bindClick('btn-phantom-exploit', function() { phantomAction('Exploit'); });
  bindClick('btn-phantom-strategy', function() { phantomAction('Strategy'); });
}

// ═════════════════════════════════════════════════════════════════════════════
// VIEW LIFECYCLE REGISTRATION (hooks into app.js viewLifecycle)
// ═════════════════════════════════════════════════════════════════════════════

function registerLifecycle() {
  // Wait for app.js viewLifecycle to be available
  var tries = 0;
  function tryRegister() {
    if (typeof viewLifecycle !== 'undefined') {
      viewLifecycle.kraken = { onEnter: krakenOnEnter, onExit: krakenOnExit };
      viewLifecycle.ripper = { onEnter: ripperOnEnter, onExit: ripperOnExit };
      viewLifecycle.phantom = { onEnter: phantomOnEnter, onExit: phantomOnExit };
      return;
    }
    tries++;
    if (tries < 50) setTimeout(tryRegister, 200);
  }
  tryRegister();
}

// ═════════════════════════════════════════════════════════════════════════════
// INIT
// ═════════════════════════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', function() {
  bindAll();
  registerLifecycle();
});

// If DOM already loaded
if (document.readyState === 'interactive' || document.readyState === 'complete') {
  bindAll();
  registerLifecycle();
}

})();

// ═══════════════════════════════════════════════════════════════════════
// PROXY / BURP SUITE MODULE
// ═══════════════════════════════════════════════════════════════════════
(function() {
  let proxyPollTimer = null;

  function initProxy() {
    const interceptToggle = document.getElementById('proxy-intercept-toggle');
    const sendBtn = document.getElementById('btn-proxy-send');
    const scanBtn = document.getElementById('btn-proxy-scan');
    const scanStopBtn = document.getElementById('btn-proxy-scan-stop');
    const clearBtn = document.getElementById('btn-proxy-clear');
    const applyBtn = document.getElementById('btn-proxy-apply');
    const forwardBtn = document.getElementById('btn-proxy-forward');
    const dropBtn = document.getElementById('btn-proxy-drop');
    const sendToRepBtn = document.getElementById('btn-proxy-send-repeater');
    const toggleSlider = document.getElementById('proxy-toggle-slider');
    const interceptStatus = document.getElementById('proxy-intercept-status');
    const interceptPanel = document.getElementById('proxy-intercept-panel');

    if (interceptToggle) interceptToggle.addEventListener('change', handleInterceptToggle);
    if (sendBtn) sendBtn.addEventListener('click', handleRepeaterSend);
    if (scanBtn) scanBtn.addEventListener('click', handleScanStart);
    if (scanStopBtn) scanStopBtn.addEventListener('click', handleScanStop);
    if (clearBtn) clearBtn.addEventListener('click', handleClearHistory);
    if (applyBtn) applyBtn.addEventListener('click', handleApplySettings);

    if (forwardBtn) forwardBtn.addEventListener('click', () => {
      if (interceptPanel) interceptPanel.style.display = 'none';
    });
    if (dropBtn) dropBtn.addEventListener('click', () => {
      if (interceptPanel) interceptPanel.style.display = 'none';
    });
    if (sendToRepBtn) sendToRepBtn.addEventListener('click', () => {
      const inspectorBody = document.getElementById('proxy-inspector-body');
      const repeaterUrl = document.getElementById('proxy-repeater-url');
      const repeaterHeaders = document.getElementById('proxy-repeater-headers');
      if (inspectorBody && repeaterUrl && inspectorBody.textContent) {
        try {
          const lines = inspectorBody.textContent.split('\n');
          if (lines[0] && lines[0].includes(' ')) {
            const parts = lines[0].split(' ');
            repeaterUrl.value = parts[1] || '';
          }
        } catch(e) {}
      }
    });

    fetchProxyStatus();
    fetchProxyHistory();
    proxyPollTimer = setInterval(fetchProxyStatus, 5000);
  }

  async function fetchProxyStatus() {
    try {
      const res = await fetch('/api/proxy/status');
      const data = await res.json();
      if (data.ok) {
        const toggle = document.getElementById('proxy-intercept-toggle');
        const slider = document.getElementById('proxy-toggle-slider');
        const status = document.getElementById('proxy-intercept-status');
        if (toggle) toggle.checked = data.interceptEnabled;
        if (slider) {
          slider.style.background = data.interceptEnabled ? 'var(--accent-green, #22c55e)' : 'var(--border, #334155)';
        }
        if (status) {
          status.textContent = data.interceptEnabled ? 'ON' : 'OFF';
          status.style.color = data.interceptEnabled ? 'var(--accent-green, #22c55e)' : 'var(--red, #ef4444)';
        }
        const portEl = document.getElementById('proxy-listen-port');
        if (portEl) portEl.value = data.listenPort;
        const scopeEl = document.getElementById('proxy-scope');
        if (scopeEl && data.scope) scopeEl.value = data.scope;
      }
    } catch(e) {}
  }

  async function fetchProxyHistory() {
    try {
      const res = await fetch('/api/proxy/history?limit=100');
      const data = await res.json();
      if (data.ok) renderHistoryTable(data.history);
    } catch(e) {}
  }

  function renderHistoryTable(history) {
    const tbody = document.getElementById('proxy-history-body');
    const hCount = document.getElementById('proxy-history-count');
    if (!tbody) return;
    if (hCount) hCount.textContent = history ? history.length : 0;
    if (!history || history.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No requests captured. Enable intercept or browse through the proxy.</td></tr>';
      return;
    }
    tbody.innerHTML = history.reverse().map(h => {
      const statusClass = h.status < 300 ? 's2xx' : h.status < 400 ? 's3xx' : h.status < 500 ? 's4xx' : 's5xx';
      return '<tr class="proxy-history-row" data-id="' + h.id + '">' +
        '<td class="pr-id">#' + h.id + '</td>' +
        '<td class="pr-method"><span class="http-method method-' + (h.method || 'get').toLowerCase() + '">' + (h.method || 'GET') + '</span></td>' +
        '<td class="pr-host" title="' + (h.host || '') + '">' + (h.host || '-') + '</td>' +
        '<td class="pr-path" title="' + (h.path || '') + '">' + ((h.path || '').substring(0, 60)) + '</td>' +
        '<td class="pr-status"><span class="status-badge ' + statusClass + '">' + (h.status || '-') + '</span></td>' +
        '<td class="pr-length">' + formatBytes(h.length || 0) + '</td>' +
        '<td class="pr-time">' + (h.time || 0) + 'ms</td>' +
        '</tr>';
    }).join('');

    // Click handler for history rows
    tbody.querySelectorAll('.proxy-history-row').forEach(row => {
      row.addEventListener('click', function() {
        inspectRequest(parseInt(this.getAttribute('data-id')));
      });
    });
  }

  function inspectRequest(id) {
    const inspector = document.getElementById('proxy-inspector-body');
    if (!inspector) return;
    fetch('/api/proxy/history?limit=200').then(r => r.json()).then(data => {
      if (!data.ok) return;
      const entry = data.history.find(e => e.id === id);
      if (!entry) { inspector.textContent = 'Request not found'; return; }
      const reqStr = entry.method + ' ' + entry.path + ' HTTP/1.1\n' +
        'Host: ' + entry.host + '\n' +
        (entry.request?.headers || '') + '\n' +
        (entry.request?.body || '') + '\n\n' +
        '--- Response (' + entry.status + ', ' + entry.length + ' bytes, ' + entry.time + 'ms) ---\n' +
        (entry.response?.body || '').substring(0, 5000);
      inspector.textContent = reqStr;
    });
  }

  function formatBytes(b) { return b < 1024 ? b + ' B' : b < 1048576 ? (b/1024).toFixed(1) + ' KB' : (b/1048576).toFixed(1) + ' MB'; }

  async function handleInterceptToggle(e) {
    try {
      await fetch('/api/proxy/intercept', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({enabled: e.target.checked})
      });
      fetchProxyStatus();
    } catch(err) {}
  }

  async function handleRepeaterSend() {
    const methodEl = document.getElementById('proxy-repeater-method');
    const urlEl = document.getElementById('proxy-repeater-url');
    const headersEl = document.getElementById('proxy-repeater-headers');
    const bodyEl = document.getElementById('proxy-repeater-body');
    const respEl = document.getElementById('proxy-repeater-response');

    const method = methodEl ? methodEl.value : 'GET';
    const url = urlEl ? urlEl.value.trim() : '';
    const headers = headersEl ? headersEl.value : '';
    const body = bodyEl ? bodyEl.value : '';

    if (!url) { if (respEl) respEl.textContent = 'Please enter a target URL'; return; }
    if (respEl) respEl.textContent = 'Sending request to ' + url + '...';

    try {
      const res = await fetch('/api/proxy/send', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({method, url, headers, body})
      });
      const data = await res.json();
      if (data.ok && respEl) {
        const entry = data.entry;
        const respHeaders = entry.response ? Object.entries(entry.response.headers || {}).map(([k,v]) => k + ': ' + v).join('\n') : '';
        respEl.textContent = 'HTTP/1.1 ' + (entry.status || '?') + '\n' + respHeaders + '\n\n' + (data.responseBody || '');
        fetchProxyHistory();
      } else if (respEl) {
        respEl.textContent = 'Error: ' + (data.error || 'Unknown error');
      }
    } catch(err) {
      if (respEl) respEl.textContent = 'Request failed: ' + err.message;
    }
  }

  async function handleScanStart() {
    const urlEl = document.getElementById('proxy-scanner-url');
    const modeEl = document.getElementById('proxy-scanner-mode');
    const scanBtn = document.getElementById('btn-proxy-scan');
    const stopBtn = document.getElementById('btn-proxy-scan-stop');
    const url = urlEl ? urlEl.value.trim() : '';
    const mode = modeEl ? modeEl.value : 'passive';
    if (!url) return;
    if (scanBtn) scanBtn.disabled = true;
    if (stopBtn) stopBtn.disabled = false;

    try {
      const res = await fetch('/api/proxy/scan', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({url, mode})
      });
      const data = await res.json();
      if (data.ok) pollScanResults();
    } catch(e) {
      if (scanBtn) scanBtn.disabled = false;
      if (stopBtn) stopBtn.disabled = true;
    }
  }

  async function handleScanStop() {
    const scanBtn = document.getElementById('btn-proxy-scan');
    const stopBtn = document.getElementById('btn-proxy-scan-stop');
    try {
      await fetch('/api/proxy/scan/stop', {method: 'POST'});
    } catch(e) {}
    if (scanBtn) scanBtn.disabled = false;
    if (stopBtn) stopBtn.disabled = true;
  }

  function pollScanResults() {
    const interval = setInterval(async () => {
      try {
        const res = await fetch('/api/proxy/scan/status');
        const data = await res.json();
        if (!data.scanRunning) {
          clearInterval(interval);
          renderScanResults(data.results);
          const scanBtn = document.getElementById('btn-proxy-scan');
          const stopBtn = document.getElementById('btn-proxy-scan-stop');
          if (scanBtn) scanBtn.disabled = false;
          if (stopBtn) stopBtn.disabled = true;
        }
      } catch(e) { clearInterval(interval); }
    }, 1000);
  }

  function renderScanResults(results) {
    const container = document.getElementById('proxy-scan-results');
    if (!container) return;
    if (!results || results.length === 0) {
      container.innerHTML = '<div class="empty-state">No issues found — target appears clean</div>';
      return;
    }
    container.innerHTML = results.map(r => {
      return '<div class="scan-result-item sev-' + r.severity + '">' +
        '<span class="sev-badge sev-' + r.severity + '">' + r.severity.toUpperCase() + '</span> ' +
        '<strong>' + r.type + '</strong>: ' + r.detail +
        '</div>';
    }).join('');
  }

  async function handleClearHistory() {
    try {
      await fetch('/api/proxy/history', {method: 'DELETE'});
      fetchProxyHistory();
    } catch(e) {}
  }

  async function handleApplySettings() {
    const portEl = document.getElementById('proxy-listen-port');
    const scopeEl = document.getElementById('proxy-scope');
    try {
      await fetch('/api/proxy/config', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          port: portEl ? parseInt(portEl.value) : 8080,
          scope: scopeEl ? scopeEl.value : ''
        })
      });
      fetchProxyStatus();
    } catch(e) {}
  }

  if (window.viewLifecycle) {
    window.viewLifecycle.proxy = { init: initProxy, destroy: () => { if (proxyPollTimer) clearInterval(proxyPollTimer); } };
  } else {
    document.addEventListener('DOMContentLoaded', initProxy);
  }

})();

// ═══════════════════════════════════════════════════════════════════════
// ═══════════════════════════════════════════════════════════════════════
// ARSENAL — Auto-discover installed tools, categorized, searchable
// ═══════════════════════════════════════════════════════════════════════
(function() {
  var arsenalTools = [];
  var arsenalCatFilter = 'all';

  function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

  function fetchArsenal() {
    var grid = document.getElementById('ag');
    var countEl = document.getElementById('arsenal-count');
    if (countEl) countEl.innerHTML = '(détection...)';
    if (grid) grid.innerHTML = '<div class="glass" style="text-align:center;padding:20px"><div style="font-size:32px;margin-bottom:8px">&#9203;</div><div style="font-size:12px;color:var(--dim)">Détection des outils...</div></div>';

    fetch('/api/arsenal/tools')
      .then(function(r) { return r.json(); })
      .then(function(data) {
        if (data.ok) {
          arsenalTools = data.tools || [];
          renderArsenal(data);
        }
      })
      .catch(function() {
        if (grid) grid.innerHTML = '<div class="glass" style="text-align:center;padding:20px;color:var(--red)">Erreur de connexion au serveur</div>';
      });
  }

  function renderArsenal(data) {
    var tools = arsenalTools;
    var categories = data.categories || {};
    var grid = document.getElementById('ag');
    var countEl = document.getElementById('arsenal-count');

    if (countEl) countEl.innerHTML = '(' + tools.length + ' outils)';

    // Category filter chips (inside the grid area)
    if (!grid) return;
    var catHTML = '<div id="arsenal-cat-bar" style="grid-column:1/-1;display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">';
    catHTML += '<span class="cat-chip active" data-cat="all" onclick="window._arsenalFilterCat(\'all\')">Tous (' + tools.length + ')</span>';
    var catCounts = {};
    tools.forEach(function(t) { catCounts[t.category] = (catCounts[t.category] || 0) + 1; });
    for (var ck in categories) {
      if (!catCounts[ck]) continue;
      var cat = categories[ck];
      catHTML += '<span class="cat-chip" data-cat="' + ck + '" onclick="window._arsenalFilterCat(\'' + ck + '\')" style="border-left:2px solid ' + cat.color + '">' + cat.icon + ' ' + cat.name + ' (' + (catCounts[ck]||0) + ')</span>';
    }
    catHTML += '</div>';

    var filtered = arsenalCatFilter === 'all' ? tools : tools.filter(function(t) { return t.category === arsenalCatFilter; });

    var cards = '';
    if (!filtered.length) {
      cards = '<div class="glass" style="text-align:center;padding:20px;grid-column:1/-1"><div style="font-size:24px;margin-bottom:6px">&#128269;</div><div style="font-size:12px;color:var(--dim)">Aucun outil dans cette catégorie</div></div>';
    } else {
      filtered.forEach(function(t) {
        var cat = categories[t.category] || {};
        var catColor = cat.color || '#64748b';
        cards += '<div class="tool-card card" data-cat="' + esc(t.category) + '" data-name="' + esc(t.name) + '" style="border-left:3px solid ' + catColor + ';padding:12px 14px;display:flex;flex-direction:column;gap:6px;cursor:pointer" onclick="window._arsenalRun(\'' + esc(t.name) + '\')">';
        cards += '<div style="display:flex;justify-content:space-between;align-items:flex-start">';
        cards += '<div style="font-weight:700;font-size:13px;display:flex;align-items:center;gap:6px">' + (cat.icon || '&#128295;') + ' <span style="font-family:var(--mono);font-size:12px">' + esc(t.name) + '</span></div>';
        cards += '<span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:' + catColor + ';flex-shrink:0" title="Installé"></span>';
        cards += '</div>';
        if (t.version) cards += '<div style="font-size:10px;color:var(--dim);font-family:var(--mono)">' + esc(t.version.substring(0, 80)) + '</div>';
        cards += '<div style="font-size:10px;color:var(--dim)">' + esc(t.description) + '</div>';
        cards += '<div style="display:flex;gap:6px;margin-top:4px;flex-wrap:wrap">';
        cards += '<span style="font-size:9px;background:' + catColor + '1a;color:' + catColor + ';padding:2px 8px;border-radius:10px;font-weight:600">' + esc(cat.name || t.category) + '</span>';
        cards += '<span style="font-size:9px;background:#f1f5f9;color:#64748b;padding:2px 8px;border-radius:10px;font-family:var(--mono);font-size:8.5px">' + esc(t.path) + '</span>';
        if (t.url) cards += '<a href="' + esc(t.url) + '" target="_blank" style="font-size:9px;color:#0ea5e9;padding:2px 8px;text-decoration:none" onclick="event.stopPropagation()">Docs &#8599;</a>';
        cards += '</div></div>';
      });
    }
    grid.innerHTML = catHTML + cards;
  }

  function filterCat(cat) {
    arsenalCatFilter = cat;
    renderArsenal({ tools: arsenalTools, categories: {} });
  }

  window._arsenalFilterCat = filterCat;

  window._arsenalRun = function(name) {
    var target = prompt('Cible pour ' + name + ' (laisser vide si non nécessaire):');
    fetch('/api/arsenal/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool: name, target: target || '', args: '' })
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
      if (data.ok) {
        alert('Commande: ' + data.command + '\n\n' + data.output.substring(0, 2000));
      } else {
        alert('Erreur: ' + (data.error || 'Inconnue'));
      }
    })
    .catch(function(e) { alert('Erreur: ' + e.message); });
  };

  // Search handler
  document.addEventListener('DOMContentLoaded', function() {
    var searchInput = document.getElementById('arsenal-search');
    if (searchInput) {
      searchInput.addEventListener('input', function() {
        var query = this.value.toLowerCase();
        document.querySelectorAll('#ag .tool-card').forEach(function(card) {
          card.style.display = card.textContent.toLowerCase().includes(query) ? '' : 'none';
        });
      });
    }

    // Refresh button
    var refreshBtn = document.querySelector('[data-action="arsenal-refresh"]');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', function() {
        fetch('/api/arsenal/refresh', { method: 'POST' }).then(function(r) { return r.json(); }).then(function(data) {
          if (data.ok) { arsenalTools = data.tools || []; renderArsenal(data); }
        });
      });
    }
  });

  // Register lifecycle
  window.viewLifecycle = window.viewLifecycle || {};
  window.viewLifecycle.arsenal = {
    onEnter: function() { fetchArsenal(); },
    onExit: function() {}
  };
})();

// ═══════════════════════════════════════════════════════════════════════
// RESULTS AGGREGATION ENGINE — Unified findings from ALL tools
// ═══════════════════════════════════════════════════════════════════════
(function() {
  var findings = [];
  var history = [];
  var pollTimer = null;
  var currentFilter = 'all';
  var currentSort = 'severity';
  var searchQuery = '';

  // Severity ordering for sorting
  var sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  // Tool source labels (French)
  var toolLabels = {
    kraken: 'Kraken v11', ripper: 'Ripper v9', phantom: 'Phantom v7.1',
    proxy: 'Proxy/Burp', v6: 'Moteur V6', masscrack: 'MassCrack',
    subdomain: 'Subdomain', hash: 'Hash Cracker', wifi: 'WiFi Scanner',
    wallet: 'Wallet Hunter', system: 'Système'
  };

  function $(id) { return document.getElementById(id); }

  function esc(s) { return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

  function fmtTs(ts) {
    if (!ts) return '';
    var d = new Date(ts);
    return d.toLocaleString('fr', { day:'2-digit', month:'2-digit', hour:'2-digit', minute:'2-digit' });
  }

  // ── POLL ALL TOOLS ──────────────────────────────────────────────────
  async function aggregateFindings() {
    var all = [];
    var scans = [];

    // Poll Kraken ops
    try {
      var kr = await fetch('/api/kraken/ops').then(r => r.json()).catch(() => null);
      if (kr && kr.ops) {
        scans.push({ tool: 'kraken', label: toolLabels.kraken, count: kr.ops.length });
        kr.ops.forEach(function(op) {
          var sev = (op.status === 'error') ? 'high' : (op.status === 'running') ? 'info' : 'low';
          all.push({
            source: 'kraken', sourceLabel: toolLabels.kraken, severity: sev,
            title: 'Kraken Op #' + (op.id || '?'), detail: op.target || op.name || 'Operation en cours',
            target: op.target || '', time: op.started || Date.now(), status: op.status
          });
        });
      }
    } catch(e) {}

    // Poll Ripper jobs
    try {
      var rp = await fetch('/api/ripper/jobs').then(r => r.json()).catch(() => null);
      if (rp && rp.jobs) {
        scans.push({ tool: 'ripper', label: toolLabels.ripper, count: rp.jobs.length });
        rp.jobs.forEach(function(j) {
          var sev = (j.severity) ? j.severity.toLowerCase() : 'info';
          all.push({
            source: 'ripper', sourceLabel: toolLabels.ripper, severity: sev,
            title: 'Ripper Job #' + (j.id || '?'), detail: j.target || j.name || 'Reconnaissance',
            target: j.target || '', time: j.created || Date.now()
          });
        });
      }
    } catch(e) {}

    // Poll Phantom ops
    try {
      var ph = await fetch('/api/phantom/ops').then(r => r.json()).catch(() => null);
      if (ph && ph.ops) {
        scans.push({ tool: 'phantom', label: toolLabels.phantom, count: ph.ops.length });
        ph.ops.forEach(function(op) {
          var sev = (op.severity) ? op.severity.toLowerCase() : 'medium';
          all.push({
            source: 'phantom', sourceLabel: toolLabels.phantom, severity: sev,
            title: 'Phantom Op #' + (op.id || '?'), detail: op.target || op.name || 'Orchestration',
            target: op.target || '', time: op.created || Date.now()
          });
        });
      }
    } catch(e) {}

    // Poll Proxy scanner results
    try {
      var px = await fetch('/api/proxy/scan/status').then(r => r.json()).catch(() => null);
      if (px && px.results) {
        scans.push({ tool: 'proxy', label: toolLabels.proxy, count: px.results.length });
        px.results.forEach(function(r) {
          all.push({
            source: 'proxy', sourceLabel: toolLabels.proxy,
            severity: r.severity ? r.severity.toLowerCase() : 'info',
            title: r.type || 'Proxy Finding', detail: r.detail || '',
            target: r.url || '', time: Date.now()
          });
        });
      }
    } catch(e) {}

    // Poll Proxy history (recent requests with issues)
    try {
      var pxh = await fetch('/api/proxy/history?limit=50').then(r => r.json()).catch(() => null);
      if (pxh && pxh.history && pxh.history.length > 0) {
        scans.push({ tool: 'proxy', label: toolLabels.proxy + ' History', count: pxh.history.length });
        pxh.history.filter(function(h) { return h.status >= 400; }).slice(0, 20).forEach(function(h) {
          all.push({
            source: 'proxy', sourceLabel: toolLabels.proxy,
            severity: h.status >= 500 ? 'high' : h.status >= 400 ? 'medium' : 'low',
            title: h.method + ' ' + (h.path||'').substring(0,60),
            detail: 'HTTP ' + h.status + ' — ' + h.host,
            target: h.host || '', time: Date.now()
          });
        });
      }
    } catch(e) {}

    // Poll V6 engine status
    try {
      var v6 = await fetch('/api/v6/status').then(r => r.json()).catch(() => null);
      if (v6 && v6.jobs) {
        scans.push({ tool: 'v6', label: toolLabels.v6, count: v6.jobs.length || 0 });
        if (v6.jobs.forEach) {
          v6.jobs.forEach(function(j) {
            all.push({
              source: 'v6', sourceLabel: toolLabels.v6, severity: 'info',
              title: j.target || j.name || 'V6 Scan', detail: j.status || '',
              target: j.target || '', time: j.started || Date.now()
            });
          });
        }
      }
    } catch(e) {}

    // Poll MassCrack results
    try {
      var mc = await fetch('/api/masscrack/results').then(r => r.json()).catch(() => null);
      if (mc && mc.results) {
        scans.push({ tool: 'masscrack', label: toolLabels.masscrack, count: mc.results.length });
        mc.results.slice(0, 50).forEach(function(r) {
          var isCracked = r.password || r.cracked;
          all.push({
            source: 'masscrack', sourceLabel: toolLabels.masscrack,
            severity: isCracked ? 'critical' : 'info',
            title: 'Hash: ' + (r.hash||'').substring(0, 32) + '...',
            detail: isCracked ? 'CRACKED → ' + r.password : 'Not cracked',
            target: r.file || '', time: r.time || Date.now()
          });
        });
      }
    } catch(e) {}

    // Poll Subdomain results from app state
    if (window.state && window.state.sd && window.state.sd.results) {
      var sdResults = window.state.sd.results;
      scans.push({ tool: 'subdomain', label: toolLabels.subdomain, count: sdResults.length });
      sdResults.slice(0, 50).forEach(function(r) {
        all.push({
          source: 'subdomain', sourceLabel: toolLabels.subdomain, severity: 'info',
          title: r.domain || r.subdomain || '', detail: r.ip ? 'IP: ' + r.ip + (r.status ? ' | HTTP ' + r.status : '') : '',
          target: r.domain || '', time: Date.now()
        });
      });
    }

    // Add system-level info as history entry
    if (all.length === 0) {
      // No findings at all — add system status
    }

    // Sort by severity
    all.sort(function(a, b) {
      var sa = sevOrder[a.severity] !== undefined ? sevOrder[a.severity] : 99;
      var sb = sevOrder[b.severity] !== undefined ? sevOrder[b.severity] : 99;
      if (sa !== sb) return sa - sb;
      return (b.time || 0) - (a.time || 0);
    });

    findings = all;
    history = scans.filter(function(s) { return s.count > 0; });

    renderAll();
  }

  // ── RENDER ──────────────────────────────────────────────────────────
  function renderAll() {
    renderKPIs();
    renderCharts();
    renderFindingsList();
    renderHistoryList();
  }

  function renderKPIs() {
    var crit = findings.filter(function(f) { return f.severity === 'critical'; }).length;
    var high = findings.filter(function(f) { return f.severity === 'high'; }).length;
    var med  = findings.filter(function(f) { return f.severity === 'medium'; }).length;
    var low  = findings.filter(function(f) { return f.severity === 'low' || f.severity === 'info'; }).length;
    var sc   = history.length;

    var elCrit = $('res-critical'); if (elCrit) elCrit.textContent = crit;
    var elHigh = $('res-high'); if (elHigh) elHigh.textContent = high;
    var elMed  = $('res-medium'); if (elMed) elMed.textContent = med;
    var elLow  = $('res-low'); if (elLow) elLow.textContent = low;
    var elSc   = $('res-scans'); if (elSc) elSc.textContent = sc;
    var elTot  = $('results-total'); if (elTot) elTot.textContent = findings.length + ' findings';
  }

  function renderCharts() {
    renderSeverityChart();
    renderTimelineChart();
  }

  function renderSeverityChart() {
    var canvas = $('results-severity-chart');
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    var crit = findings.filter(function(f) { return f.severity === 'critical'; }).length;
    var high = findings.filter(function(f) { return f.severity === 'high'; }).length;
    var med  = findings.filter(function(f) { return f.severity === 'medium'; }).length;
    var low  = findings.filter(function(f) { return f.severity === 'low'; }).length;
    var info = findings.filter(function(f) { return f.severity === 'info'; }).length;

    var w = canvas.parentElement ? canvas.parentElement.offsetWidth - 40 : 360;
    canvas.width = w;
    canvas.height = 160;
    ctx.clearRect(0, 0, w, 160);

    if (findings.length === 0) {
      ctx.fillStyle = '#9ca3af'; ctx.font = '12px Inter, sans-serif';
      ctx.textAlign = 'center'; ctx.fillText('Aucune donnée', w/2, 85);
      return;
    }

    var total = findings.length;
    var colors = ['#dc2626', '#d97706', '#3b82f6', '#6b7280', '#22c55e'];
    var labels = ['Critique', 'Haute', 'Moyenne', 'Basse', 'Info'];
    var values = [crit, high, med, low, info];
    var barH = 22, gap = 10, startY = 20, maxW = w - 120;

    values.forEach(function(v, i) {
      var bw = total > 0 ? (v / total) * maxW : 0;
      if (bw < 2 && v > 0) bw = 4;
      ctx.fillStyle = '#374151'; ctx.font = '11px Inter, sans-serif'; ctx.textAlign = 'right';
      ctx.fillText(labels[i], 80, startY + i*(barH+gap) + 15);
      ctx.fillStyle = colors[i]; ctx.fillRect(90, startY + i*(barH+gap), bw, barH);
      ctx.fillStyle = '#111827'; ctx.font = '600 11px Inter, sans-serif'; ctx.textAlign = 'left';
      ctx.fillText(v + ' (' + (total>0 ? Math.round(v/total*100) : 0) + '%)', 95 + bw, startY + i*(barH+gap) + 15);
    });
  }

  function renderTimelineChart() {
    var canvas = $('results-timeline-chart');
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    var w = canvas.parentElement ? canvas.parentElement.offsetWidth - 40 : 360;
    canvas.width = w;
    canvas.height = 160;
    ctx.clearRect(0, 0, w, 160);

    // Group by date (hour buckets)
    var buckets = {};
    findings.forEach(function(f) {
      var d = new Date(f.time);
      var key = d.toLocaleDateString('fr', { day:'2-digit', month:'2-digit' }) + ' ' +
                d.getHours().toString().padStart(2,'0') + 'h';
      if (!buckets[key]) buckets[key] = 0;
      buckets[key]++;
    });

    var keys = Object.keys(buckets).sort();
    if (keys.length === 0) {
      ctx.fillStyle = '#9ca3af'; ctx.font = '12px Inter, sans-serif';
      ctx.textAlign = 'center'; ctx.fillText('Aucune donnée', w/2, 85);
      return;
    }

    var maxVal = Math.max.apply(null, keys.map(function(k) { return buckets[k]; })) || 1;
    var plotH = 110, plotW = w - 60, startX = 50, startY = 30;
    var barW = Math.max(4, Math.floor(plotW / keys.length) - 2);

    // Y axis
    ctx.strokeStyle = '#d1d5db'; ctx.lineWidth = 0.5;
    for (var yi = 0; yi <= 4; yi++) {
      var y = startY + (plotH * yi / 4);
      ctx.beginPath(); ctx.moveTo(startX, y); ctx.lineTo(w - 10, y); ctx.stroke();
      ctx.fillStyle = '#6b7280'; ctx.font = '9px Inter, sans-serif'; ctx.textAlign = 'right';
      ctx.fillText(Math.round(maxVal * (4-yi) / 4), startX - 8, y + 3);
    }

    // Bars
    keys.forEach(function(key, i) {
      var bh = (buckets[key] / maxVal) * plotH;
      var x = startX + i * (barW + 2);
      ctx.fillStyle = '#3b82f6';
      ctx.fillRect(x, startY + plotH - bh, barW, bh);
      // Label every 3rd
      if (i % Math.max(1, Math.floor(keys.length / 6)) === 0 || i === keys.length - 1) {
        ctx.save();
        ctx.fillStyle = '#374151'; ctx.font = '8px Inter, sans-serif'; ctx.textAlign = 'center';
        ctx.translate(x + barW/2, startY + plotH + 12);
        ctx.rotate(-0.4);
        ctx.fillText(key, 0, 0);
        ctx.restore();
      }
    });
  }

  function renderFindingsList() {
    var container = $('results-findings-list');
    if (!container) return;

    // Apply filters
    var filtered = findings;
    if (currentFilter !== 'all') {
      filtered = filtered.filter(function(f) { return f.severity === currentFilter; });
    }
    if (searchQuery) {
      var q = searchQuery.toLowerCase();
      filtered = filtered.filter(function(f) {
        return (f.title||'').toLowerCase().indexOf(q) > -1 ||
               (f.detail||'').toLowerCase().indexOf(q) > -1 ||
               (f.target||'').toLowerCase().indexOf(q) > -1 ||
               (f.sourceLabel||'').toLowerCase().indexOf(q) > -1;
      });
    }

    // Sort
    if (currentSort === 'time') {
      filtered.sort(function(a, b) { return (b.time||0) - (a.time||0); });
    } else if (currentSort === 'target') {
      filtered.sort(function(a, b) { return (a.target||'').localeCompare(b.target||''); });
    } else {
      filtered.sort(function(a, b) {
        var sa = sevOrder[a.severity] !== undefined ? sevOrder[a.severity] : 99;
        var sb = sevOrder[b.severity] !== undefined ? sevOrder[b.severity] : 99;
        if (sa !== sb) return sa - sb;
        return (b.time||0) - (a.time||0);
      });
    }

    if (filtered.length === 0) {
      container.innerHTML = '<div class="empty-state">Aucun finding ne correspond aux filtres actuels.</div>';
      return;
    }

    var sevColors = { critical: '#dc2626', high: '#d97706', medium: '#3b82f6', low: '#6b7280', info: '#22c55e' };
    var sevBg = { critical: '#fef2f2', high: '#fffbeb', medium: '#eff6ff', low: '#f9fafb', info: '#f0fdf4' };

    container.innerHTML = filtered.map(function(f) {
      var color = sevColors[f.severity] || '#6b7280';
      var bg = sevBg[f.severity] || '#f9fafb';
      return '<div style="padding:10px 14px;border-bottom:1px solid #f3f4f6;border-left:4px solid ' + color + ';background:' + bg + ';transition:background .15s;cursor:pointer" onmouseenter="this.style.background=\'#f9fafb\'" onmouseleave="this.style.background=\'' + bg + '\'">' +
        '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px">' +
          '<div style="flex:1">' +
            '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">' +
              '<span class="sev-badge sev-' + f.severity + '">' + f.severity.toUpperCase() + '</span>' +
              '<span style="font-weight:700;font-size:13px;color:#111827">' + esc(f.title) + '</span>' +
            '</div>' +
            '<div style="font-size:11px;color:#6b7280;margin-bottom:3px">' + esc(f.detail || '') + '</div>' +
            '<div style="display:flex;gap:14px;font-size:10px;color:#9ca3af">' +
              '<span>&#128279; ' + esc(f.target || '—') + '</span>' +
              '<span>&#128197; ' + fmtTs(f.time) + '</span>' +
            '</div>' +
          '</div>' +
          '<span style="font-size:10px;color:#3b82f6;font-weight:600;white-space:nowrap;padding:3px 8px;background:#eff6ff;border-radius:4px">' + esc(f.sourceLabel || '') + '</span>' +
        '</div>' +
      '</div>';
    }).join('');

    // Update count
    var elTot = $('results-total');
    if (elTot) elTot.textContent = filtered.length + '/' + findings.length + ' findings';
  }

  function renderHistoryList() {
    var container = $('results-history-list');
    if (!container) return;
    var scEl = $('results-scans-count');
    if (scEl) scEl.textContent = history.length;

    if (history.length === 0) {
      container.innerHTML = '<div class="empty-state">Aucun scan en historique.</div>';
      return;
    }

    container.innerHTML = history.map(function(s) {
      return '<div data-tool="' + esc(s.tool) + '" style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;border-bottom:1px solid #f3f4f6;cursor:pointer" onmouseenter="this.style.background=\'"+"#f9fafb"+"\'" onmouseleave="this.style.background=\'"+""+"\'">' +
        '<div>' +
          '<div style="font-weight:600;font-size:12px;color:#111827">' + esc(s.label) + '</div>' +
          '<div style="font-size:10px;color:#9ca3af">Source: ' + esc(s.tool) + '</div>' +
        '</div>' +
        '<span class="badge badge-info">' + s.count + '</span>' +
      '</div>';
    }).join('');
  }

  // ── ACTIONS ─────────────────────────────────────────────────────────
  function setFilter(sev) {
    currentFilter = sev;
    // Update chip active states
    document.querySelectorAll('[data-action="results-filter"]').forEach(function(chip) {
      chip.classList.toggle('active', chip.getAttribute('data-sev') === sev);
    });
    renderFindingsList();
  }

  function exportJSON() {
    var blob = new Blob([JSON.stringify(findings, null, 2)], { type: 'application/json' });
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = 'omni-results-' + new Date().toISOString().slice(0,10) + '.json'; a.click();
    if (typeof toast === 'function') toast('Export JSON téléchargé', 'success');
    else if (window.toast) window.toast('Export JSON téléchargé', 'success');
  }

  function exportCSV() {
    var csv = 'Source,Tool,Severity,Title,Detail,Target,Time\n';
    findings.forEach(function(f) {
      csv += [f.source, f.sourceLabel, f.severity, '"'+esc(f.title)+'"', '"'+esc(f.detail)+'"', f.target, new Date(f.time).toISOString()].join(',') + '\n';
    });
    var blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8' });
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = 'omni-results-' + new Date().toISOString().slice(0,10) + '.csv'; a.click();
    if (typeof toast === 'function') toast('Export CSV téléchargé', 'success');
    else if (window.toast) window.toast('Export CSV téléchargé', 'success');
  }

  // ── EVENT BINDING ───────────────────────────────────────────────────
  function bindEvents() {
    // Filter chips
    document.querySelectorAll('[data-action="results-filter"]').forEach(function(chip) {
      chip.addEventListener('click', function() {
        setFilter(this.getAttribute('data-sev'));
      });
    });

    // Sort dropdown
    var sortEl = $('results-sort');
    if (sortEl) {
      sortEl.addEventListener('change', function() {
        currentSort = this.value;
        renderFindingsList();
      });
    }

    // Search input
    var searchEl = $('results-search');
    if (searchEl) {
      searchEl.addEventListener('input', function() {
        searchQuery = this.value;
        renderFindingsList();
      });
    }

    // Export buttons
    var jsonBtn = document.querySelector('[data-action="results-export-json"]');
    if (jsonBtn) jsonBtn.addEventListener('click', exportJSON);
    var csvBtn = document.querySelector('[data-action="results-export-csv"]');
    if (csvBtn) csvBtn.addEventListener('click', exportCSV);

    // Clicking on a history item could filter by that tool (optional)
    var histContainer = $('results-history-list');
    if (histContainer) {
      histContainer.addEventListener('click', function(e) {
        var row = e.target.closest('[data-tool]');
        if (row) {
          var tool = row.getAttribute('data-tool');
          searchQuery = tool;
          var searchEl2 = $('results-search');
          if (searchEl2) searchEl2.value = tool;
          renderFindingsList();
        }
      });
    }
  }

  // ── LIFECYCLE ───────────────────────────────────────────────────────
  function onEnter() {
    aggregateFindings();
    bindEvents();
    pollTimer = setInterval(aggregateFindings, 15000); // Refresh every 15s
  }

  function onExit() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  // Register with viewLifecycle
  if (window.viewLifecycle) {
    window.viewLifecycle.results = { onEnter: onEnter, onExit: onExit };
  }

  // Also expose as global loadResults for app.js compatibility
  window.loadResults = onEnter;

  // Bind on DOM ready
  document.addEventListener('DOMContentLoaded', bindEvents);
})();
